package yun139

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sync"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/boolset"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/driver"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/fs"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
)

// Driver 中国移动云盘（139）适配器。
//
// 该网盘的接口以 fileId 为主键而非路径，因此驱动内部维护"路径 → fileId"
// 的逐级解析；写入时按需创建缺失目录。
type (
	Driver struct {
		policy *ent.StoragePolicy
		client *Client
		l      logging.Logger

		// store 覆盖令牌回写目标，仅用于测试；为 nil 时从请求上下文的依赖中取。
		store policyTokenStore
	}

	// policyTokenStore 是入口续期需要的最小持久化能力，
	// 生产环境由 inventory.StoragePolicyClient 实现。
	policyTokenStore interface {
		GetPolicyByID(ctx context.Context, id int) (*ent.StoragePolicy, error)
		UpdateSecretKey(ctx context.Context, policy *ent.StoragePolicy, secret string) error
	}

	ListPathRealRootCtx struct{}
)

// features 声明驱动的静态能力。
// 直传在回调之前就在云盘创建了文件，会话过期后由哨兵调用 CancelToken 清掉。
var features = &boolset.BooleanSet{}

func init() {
	// 直传在回调之前就在云盘创建了文件，会话过期后必须由哨兵清掉，
	// 否则目录里会留下无法覆盖的 0 字节同名文件。
	boolset.Sets(map[driver.HandlerCapability]bool{
		driver.HandlerCapabilityUploadSentinelRequired: true,
	}, features)
}

const (
	// 中转上传的单分片大小上限。云盘侧单次 PUT 受对象存储限制，
	// 实测 200MB 单分片正常；超过该阈值时给出明确错误而不是静默截断。
	maxSinglePartSize int64 = 5 << 30 // 5 GiB

	// 直传时的默认分片大小，可在存储策略的 chunk_size 中覆盖。
	defaultPartSize int64 = 8 << 20 // 8 MiB

	// 云盘单次创建上传会话允许的最大分片数。
	// 实测 100 片通过，101 片返回 04000002「分片信息列表数量不符合标准」。
	// 超过时需由客户端放大分片大小而不是拆分多次 create。
	maxPartsPerSession = 100

	// 分片数的绝对上限，防止异常请求构造超大 body。
	maxPartCount = 4096

	// 下载地址有效期，云盘固定为 900 秒。
	sourceExpire = 15 * time.Minute
)

// RefreshStoredTokens 刷新所有 139 存储策略的登录令牌并回写数据库。
//
// 令牌约 30 天过期，但 /user/auth/refreshToken 每次都会把到期时间重置为
// 当前时间 + 30 天，因此定期调用即可无限续期。剩余有效期仍充足时跳过，
// 避免定时任务频繁轮换令牌。已过期的令牌无法再刷新，只能重新登录（管理端
// 验证码向导或 contrib/yun139-login），此处记录错误后跳过，不影响其它策略。
func RefreshStoredTokens(ctx context.Context) {
	dep := dependency.FromContext(ctx)
	l := dep.Logger()
	policyClient := dep.StoragePolicyClient()

	policies, err := policyClient.ListPolicyByType(ctx, types.PolicyTypeYun139)
	if err != nil {
		l.Error("139: failed to list storage policies for token refresh: %s", err)
		return
	}

	now := time.Now()
	for _, policy := range policies {
		if !shouldRefreshToken(policy.SecretKey, now) {
			continue
		}

		client, err := NewClient(policy.Server, policy.AccessKey, policy.SecretKey, policy.BucketName, yunChannel(policy), l)
		if err != nil {
			l.Error("139: policy %d (%s) cannot build client for token refresh: %s", policy.ID, policy.Name, err)
			continue
		}

		token, err := client.RefreshToken(ctx)
		if err != nil {
			l.Error("139: policy %d (%s) token refresh failed: %s", policy.ID, policy.Name, err)
			continue
		}

		if err := policyClient.UpdateSecretKey(ctx, policy, token); err != nil {
			l.Error("139: policy %d (%s) refreshed but failed to persist token: %s", policy.ID, policy.Name, err)
			continue
		}
		markRefreshed(policy.ID)

		l.Info("139: policy %d (%s) token refreshed, valid until %s",
			policy.ID, policy.Name, parseTokenExpiry(token).Format("2006-01-02 15:04"))
	}
}

// yunChannel 取策略配置的渠道号，未配置时返回空串，交由客户端使用默认值。
func yunChannel(policy *ent.StoragePolicy) string {
	if policy.Settings == nil {
		return ""
	}
	return policy.Settings.YunChannel
}

// 驱动入口的同步续期所需状态：
//   - policyLocks 保证同一策略同时只有一个续期请求在飞，避免并发请求各刷一次；
//   - lastRefresh 记录本进程最近一次续期时刻，用于回写数据库失败时的兜底节流，
//     否则每个请求都会再轮换一次令牌。
var (
	policyLocksMu sync.Mutex
	policyLocks   = make(map[int]*sync.Mutex)
	lastRefresh   = make(map[int]time.Time)
)

// tokenRefreshLockout 是进程内两次入口续期之间的最小间隔。
// 正常路径下续期后令牌有 30 天有效期，命中该间隔只可能出现在回写失败时。
const tokenRefreshLockout = 10 * time.Minute

func policyRefreshLock(policyID int) *sync.Mutex {
	policyLocksMu.Lock()
	defer policyLocksMu.Unlock()

	lock, ok := policyLocks[policyID]
	if !ok {
		lock = &sync.Mutex{}
		policyLocks[policyID] = lock
	}
	return lock
}

// recentlyRefreshed 判断该策略是否刚在本进程内续期过。
func recentlyRefreshed(policyID int) bool {
	policyLocksMu.Lock()
	defer policyLocksMu.Unlock()

	at, ok := lastRefresh[policyID]
	return ok && time.Since(at) < tokenRefreshLockout
}

func markRefreshed(policyID int) {
	policyLocksMu.Lock()
	defer policyLocksMu.Unlock()

	lastRefresh[policyID] = time.Now()
}

// dependencyFromContext 取请求上下文中的依赖，缺失时返回 false 而非 panic，
// 便于在无依赖的单元测试里安全调用。
func dependencyFromContext(ctx context.Context) (dependency.Dep, bool) {
	dep, ok := ctx.Value(dependency.DepCtx{}).(dependency.Dep)
	if !ok || dep == nil {
		return nil, false
	}
	return dep, true
}

// ensureFreshToken 是驱动入口的令牌校验：先拦截已过期的令牌，
// 再在剩余有效期不足 tokenRefreshThreshold 时顺手同步续期一次并回写策略。
//
// 续期失败不会中断业务请求——旧令牌在到期前依旧可用；真正过期时
// CheckToken 仍会给出可读错误。Cron 兜底逻辑见 RefreshStoredTokens。
func (h *Driver) ensureFreshToken(ctx context.Context) error {
	if err := h.client.CheckToken(); err != nil {
		return err
	}

	if !shouldRefreshToken(h.client.CurrentToken(), time.Now()) {
		return nil
	}

	token, err := h.refreshTokenAtEntry(ctx)
	if err != nil {
		if h.l != nil {
			h.l.Warning("139: policy %d token refresh at driver entry failed, continue with current token: %s",
				h.policyID(), err)
		}
		return nil
	}

	h.client.SetToken(token)
	return nil
}

// refreshTokenAtEntry 在驱动入口完成一次续期：加锁、去重、刷新、回写。
func (h *Driver) refreshTokenAtEntry(ctx context.Context) (string, error) {
	if h.policy == nil {
		return "", errors.New("storage policy is missing")
	}
	if recentlyRefreshed(h.policy.ID) {
		return "", errors.New("token was refreshed moments ago, skip")
	}

	lock := policyRefreshLock(h.policy.ID)
	if !lock.TryLock() {
		// 已有请求在续期，不排队阻塞（续期要走网络）；旧令牌此刻仍然可用
		return "", errors.New("another token refresh is already in progress")
	}
	defer lock.Unlock()

	store, err := h.tokenStore(ctx)
	if err != nil {
		return "", err
	}

	// 拿到锁后绕过 KV 缓存重读一次策略：定时任务或其它请求可能刚刚续过期，
	// 此时直接采用库里的新令牌，避免重复轮换。
	skipCacheCtx := context.WithValue(ctx, inventory.SkipStoragePolicyCache{}, true)
	if latest, err := store.GetPolicyByID(skipCacheCtx, h.policy.ID); err != nil {
		if h.l != nil {
			h.l.Warning("139: failed to reload policy %d before token refresh: %s", h.policy.ID, err)
		}
	} else if latest.SecretKey != "" && latest.SecretKey != h.client.CurrentToken() {
		h.client.SetToken(latest.SecretKey)
		if !shouldRefreshToken(latest.SecretKey, time.Now()) {
			return latest.SecretKey, nil
		}
	}

	token, err := h.client.RefreshToken(ctx)
	if err != nil {
		return "", err
	}
	markRefreshed(h.policy.ID)

	if err := store.UpdateSecretKey(ctx, h.policy, token); err != nil {
		// 回写失败不影响本次请求：新令牌已在本进程内生效
		if h.l != nil {
			h.l.Error("139: policy %d token refreshed at driver entry but failed to persist: %s", h.policy.ID, err)
		}
		return token, nil
	}

	if h.l != nil {
		h.l.Info("139: policy %d (%s) token refreshed at driver entry, valid until %s",
			h.policy.ID, h.policy.Name, parseTokenExpiry(token).Format("2006-01-02 15:04"))
	}
	return token, nil
}

// tokenStore 返回令牌的持久化目标：测试注入优先，否则取请求上下文的依赖。
func (h *Driver) tokenStore(ctx context.Context) (policyTokenStore, error) {
	if h.store != nil {
		return h.store, nil
	}

	dep, ok := dependencyFromContext(ctx)
	if !ok {
		return nil, errors.New("dependency is missing from context")
	}
	return dep.StoragePolicyClient(), nil
}

// policyID 返回策略 ID，未初始化时返回 0（仅用于日志）。
func (h *Driver) policyID() int {
	if h.policy == nil {
		return 0
	}
	return h.policy.ID
}

// New 从存储策略初始化驱动。
func New(policy *ent.StoragePolicy, l logging.Logger) (*Driver, error) {
	var (
		server  = policy.Server
		phone   = policy.AccessKey
		token   = policy.SecretKey
		uni     = policy.BucketName
		channel = ""
	)

	channel = yunChannel(policy)

	client, err := NewClient(server, phone, token, uni, channel, l)
	if err != nil {
		return nil, err
	}

	return &Driver{
		policy: policy,
		client: client,
		l:      l,
	}, nil
}

// Put 把文件写入云盘。
//
// 云盘要求在创建上传会话时提交整个文件的 SHA-256 摘要，而 Cloudreve 的
// 客户端直传凭证接口并不携带文件内容，因此这里采用中转方式：
// 先把请求体落到临时文件并同时计算摘要，再从临时文件上传。
func (h *Driver) Put(ctx context.Context, file *fs.UploadRequest) error {
	defer file.Close()

	if err := h.ensureFreshToken(ctx); err != nil {
		return err
	}

	if file.Props == nil {
		return serializer.NewError(serializer.CodeParamErr, "missing upload props", nil)
	}

	// 提前拒绝超大文件，避免先把整个请求体落到临时文件再报错。
	if file.Props.Size > maxSinglePartSize {
		return serializer.NewError(serializer.CodeFileTooLarge,
			fmt.Sprintf("139 driver supports uploads up to %d bytes per file", maxSinglePartSize), nil)
	}

	// 云盘不接受 0 字节文件（PC 客户端同样直接报「文件大小为 0」），
	// 提前拦下比把空分片发给对端再收到 04000002 更明确。
	if file.Props.Size == 0 {
		return serializer.NewError(serializer.CodeInvalidContentLength,
			"139 云盘不支持上传空文件（0 字节）", nil)
	}

	savePath := cleanPath(file.Props.SavePath)
	parent := path.Dir(savePath)
	name := path.Base(savePath)
	if name == "" || name == "/" || name == "." {
		return serializer.NewError(serializer.CodeIllegalObjectName,
			fmt.Sprintf("invalid save path %q", file.Props.SavePath), nil)
	}

	tmp, err := newTempFile()
	if err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to create temp file for relay upload", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	hasher := sha256.New()
	// Cap the copy: the declared size is client supplied, so a caller that
	// streams more data than it announced must not be able to fill the temp
	// volume. One extra byte is enough to detect the overflow.
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(file, maxSinglePartSize+1))
	closeErr := tmp.Close()
	if err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to receive upload body", err)
	}
	if closeErr != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to flush upload temp file", closeErr)
	}

	if written > maxSinglePartSize {
		return serializer.NewError(serializer.CodeFileTooLarge,
			fmt.Sprintf("139 driver supports uploads up to %d bytes per file", maxSinglePartSize), nil)
	}

	if written != file.Props.Size {
		return serializer.NewError(serializer.CodeInvalidContentLength,
			fmt.Sprintf("uploaded size mismatch, expected %d, got %d", file.Props.Size, written), nil)
	}

	sum := hex.EncodeToString(hasher.Sum(nil))

	parentID, err := h.client.EnsureDir(ctx, parent)
	if err != nil {
		return serializer.NewError(serializer.CodeParentNotExist,
			fmt.Sprintf("failed to prepare parent folder %q", parent), err)
	}

	// 临时文件刚写完，可能被杀软扫描或索引器短暂独占；等占用解除再读，
	// 而不是直接判定上传失败。
	src, err := openFileWithOccupiedRetry(ctx, h.l, tmpName)
	if err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to reopen upload temp file", err)
	}
	defer src.Close()

	if _, err := h.client.Upload(ctx, parentID, name, written, sum, src); err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to upload to 139 cloud", err)
	}

	return nil
}

// Delete 删除一个或多个文件，返回删除失败的路径。
// 云盘仅提供"移入回收站"，没有按 ID 永久删除的接口。
func (h *Driver) Delete(ctx context.Context, files ...string) ([]string, error) {
	if err := h.ensureFreshToken(ctx); err != nil {
		return files, err
	}

	var (
		ids    []string
		failed []string
	)

	// 按父目录分组后再解析：云盘接口以 fileId 为主键，逐文件 Lookup 会让
	// 每个路径都从根目录逐级解析、逐页扫描，批量删除时开销是 O(文件数 × 深度)。
	// 分组后每个父目录只解析一次、只列一页集合。
	groups := make(map[string][]string, len(files))
	for _, f := range files {
		cleaned := cleanPath(f)
		parent := path.Dir(cleaned)
		groups[parent] = append(groups[parent], cleaned)
	}

	for parent, paths := range groups {
		parentID, err := h.client.LookupDir(ctx, parent)
		if err != nil {
			h.l.Warning("Failed to resolve parent %q in 139 cloud: %s", parent, err)
			failed = append(failed, paths...)
			continue
		}
		if parentID == "" {
			// 父目录已不存在，其下文件自然也不存在，视为删除成功
			continue
		}

		entries, err := h.client.ListAll(ctx, parentID)
		if err != nil {
			h.l.Warning("Failed to list %q in 139 cloud: %s", parent, err)
			failed = append(failed, paths...)
			continue
		}

		byName := make(map[string]string, len(entries))
		for idx := range entries {
			byName[entries[idx].Name] = entries[idx].FileID
		}

		for _, p := range paths {
			name := path.Base(p)
			id, ok := byName[name]
			if !ok {
				// 云端已不存在，视为删除成功
				continue
			}
			ids = append(ids, id)
		}
	}

	if len(ids) == 0 {
		return failed, nil
	}

	if err := h.client.Trash(ctx, ids); err != nil {
		// 批量删除失败时无法区分具体是哪一个文件失败，整体视为失败
		return files, err
	}

	return failed, nil
}

// Open 仅在本机策略可用，此处不支持。
func (h *Driver) Open(ctx context.Context, p string) (*os.File, error) {
	return nil, errors.New("not implemented")
}

// LocalPath 仅在本机策略可用，此处不支持。
func (h *Driver) LocalPath(ctx context.Context, p string) string {
	return ""
}

// Thumb 云盘未提供可直接使用的缩略图接口，交由 Cloudreve 本地生成。
func (h *Driver) Thumb(ctx context.Context, expire *time.Time, ext string, e fs.Entity) (string, error) {
	return "", errors.New("thumb not supported by 139 driver")
}

// Source 获取下载地址。
//
// 云盘按 fileId 签发预签名地址，fileName 仅用于生成下载文件名，因此当调用方
// 指定 DisplayName（另存为/重命名下载）时应以它为准，而不是云端条目名。
func (h *Driver) Source(ctx context.Context, e fs.Entity, args *driver.GetSourceArgs) (string, error) {
	if err := h.ensureFreshToken(ctx); err != nil {
		return "", err
	}

	entry, err := h.client.Lookup(ctx, e.Source())
	if err != nil {
		return "", fmt.Errorf("failed to locate %q: %w", e.Source(), err)
	}
	if entry == nil {
		return "", fs.ErrEntityNotExist
	}

	fileName := entry.Name
	if args != nil && args.DisplayName != "" {
		fileName = args.DisplayName
	}

	return h.client.GetDownloadURL(ctx, entry.FileID, fileName)
}

// Token 客户端直传凭证。
//
// 云盘要求创建上传会话时提交全文件 SHA-256，因此由浏览器先算出摘要与各分片
// 边界上的 SHA-256 链式状态，随创建会话请求一并提交；驱动据此向云盘申请全部
// 分片的预签名地址，文件内容不经过 Cloudreve 服务器。
func (h *Driver) Token(ctx context.Context, uploadSession *fs.UploadSession, file *fs.UploadRequest) (*fs.UploadCredential, error) {
	if err := h.ensureFreshToken(ctx); err != nil {
		return nil, err
	}

	if file.Props == nil {
		return nil, serializer.NewError(serializer.CodeParamErr, "missing upload props", nil)
	}

	props := file.Props
	if props.ContentHash == "" {
		return nil, serializer.NewError(serializer.CodeInternalSetting,
			"139 云盘直传需要客户端在创建上传会话时提交全文件 SHA-256（content_hash）", nil)
	}

	partSize := props.ClientChunkSize
	if partSize <= 0 {
		partSize = defaultPartSize
	}
	// 分片大小必须是 SHA-256 块大小(64 字节)的整数倍，否则分片边界与
	// 客户端提交的链式状态无法对齐。
	if partSize%64 != 0 {
		return nil, serializer.NewError(serializer.CodeParamErr,
			fmt.Sprintf("chunk_size must be a multiple of 64, got %d", partSize), nil)
	}

	size := props.Size
	if size < 0 {
		return nil, serializer.NewError(serializer.CodeParamErr, "invalid file size", nil)
	}
	if size == 0 {
		// 云盘不接受 0 字节文件，直传同样在建会话阶段就会被拒绝
		return nil, serializer.NewError(serializer.CodeInvalidContentLength,
			"139 云盘不支持上传空文件（0 字节）", nil)
	}

	partCount := int((size + partSize - 1) / partSize)
	if partCount < 1 {
		partCount = 1
	}
	if partCount > maxPartCount {
		return nil, serializer.NewError(serializer.CodeFileTooLarge,
			fmt.Sprintf("file requires %d parts, exceeds the limit of %d", partCount, maxPartCount), nil)
	}
	if partCount > maxPartsPerSession {
		return nil, serializer.NewError(serializer.CodeParamErr,
			fmt.Sprintf("139 云盘单次上传最多支持 %d 个分片，当前 %d 片（分片大小 %d 字节），"+
				"请提高 chunk_size 至至少 %d 字节",
				maxPartsPerSession, partCount, partSize, alignUp64(int64(size)/maxPartsPerSession)), nil)
	}

	// 第 2 片起需要前一片缀的哈希状态
	expectedHashes := partCount - 1
	if len(props.PartHashes) != expectedHashes {
		return nil, serializer.NewError(serializer.CodeParamErr,
			fmt.Sprintf("part_hashes length mismatch: expected %d, got %d (chunk_size=%d)",
				expectedHashes, len(props.PartHashes), partSize), nil)
	}

	parts := make([]partRange, 0, partCount)
	for i := 0; i < partCount; i++ {
		start := int64(i) * partSize
		end := start + partSize
		if end > size {
			end = size
		}

		hashState := hashCtx{PartOffset: start}
		if i > 0 {
			hashState.H = props.PartHashes[i-1][:]
		}

		parts = append(parts, partRange{
			PartNumber:      i + 1,
			Start:           start,
			End:             end,
			PartSize:        end - start,
			ParallelHashCtx: hashState,
		})
	}

	savePath := cleanPath(props.SavePath)
	parentID, err := h.client.EnsureDir(ctx, path.Dir(savePath))
	if err != nil {
		return nil, serializer.NewError(serializer.CodeParentNotExist,
			fmt.Sprintf("failed to prepare parent folder for %q", savePath), err)
	}

	data, err := h.client.CreateFile(ctx, parentID, path.Base(savePath), size, props.ContentHash, parts)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeIOFailed, "failed to create upload session on 139 cloud", err)
	}

	// 记录云盘侧标识，供 CompleteUpload 结束会话、CancelToken 清理未完成对象使用。
	uploadSession.UploadID = data.UploadID
	uploadSession.Credential = data.FileID
	uploadSession.ChunkSize = partSize

	// 命中秒传：云端已有相同内容，无需传输。
	// ChunkSize 仍返回非零值，避免前端按 0 切分；UploadURLs 为空时前端跳过传输。
	if data.RapidUpload || len(data.PartInfos) == 0 {
		return &fs.UploadCredential{
			ChunkSize:  partSize,
			UploadURLs: []string{},
		}, nil
	}

	urls := make([]string, len(data.PartInfos))
	for _, p := range data.PartInfos {
		if p.PartNumber < 1 || p.PartNumber > len(urls) {
			return nil, serializer.NewError(serializer.CodeIOFailed,
				fmt.Sprintf("unexpected part number %d in create response", p.PartNumber), nil)
		}
		urls[p.PartNumber-1] = p.UploadURL
	}

	return &fs.UploadCredential{
		ChunkSize:  partSize,
		UploadURLs: urls,
		UploadID:   data.UploadID,
	}, nil
}

// CancelToken 清理一次被中断的直传。
//
// /hcy/file/create 在浏览器传完分片之前就已经在云盘落下一个 0 字节文件。
// 会话取消（用户取消、上传失败、哨兵超时）时必须把它移入回收站，否则重试
// 会撞上同名对象。秒传没有未完成对象，不需要清理。
func (h *Driver) CancelToken(ctx context.Context, uploadSession *fs.UploadSession) error {
	if uploadSession == nil || uploadSession.Credential == "" || uploadSession.UploadID == "" {
		return nil
	}
	if err := h.ensureFreshToken(ctx); err != nil {
		return err
	}
	if err := h.client.Trash(ctx, []string{uploadSession.Credential}); err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to remove unfinished 139 upload", err)
	}
	return nil
}

// CompleteUpload 通知云盘结束上传会话。
// 直传路径下文件由浏览器直接写入对象存储，必须在这里触发云盘侧的装配与校验。
func (h *Driver) CompleteUpload(ctx context.Context, session *fs.UploadSession) error {
	// 中转上传已在 Put 内完成，秒传则无上传会话
	if session.UploadID == "" || session.Credential == "" {
		return nil
	}

	if err := h.ensureFreshToken(ctx); err != nil {
		return err
	}

	contentHash := ""
	if session.Props != nil {
		contentHash = session.Props.ContentHash
	}
	if contentHash == "" {
		return serializer.NewError(serializer.CodeInternalSetting,
			"missing content hash when completing 139 upload session", nil)
	}

	if err := h.client.CompleteFile(ctx, session.Credential, session.UploadID, contentHash); err != nil {
		return serializer.NewError(serializer.CodeIOFailed, "failed to complete upload on 139 cloud", err)
	}

	return nil
}

// List 列取目录内容。
func (h *Driver) List(ctx context.Context, base string, onProgress driver.ListProgressFunc, recursive bool) ([]fs.PhysicalObject, error) {
	if err := h.ensureFreshToken(ctx); err != nil {
		return nil, err
	}

	base = cleanPath(base)

	rootPath := base
	if realBase, ok := ctx.Value(ListPathRealRootCtx{}).(string); ok {
		rootPath = realBase
	} else {
		ctx = context.WithValue(ctx, ListPathRealRootCtx{}, base)
	}

	dirID, err := h.client.LookupDir(ctx, base)
	if err != nil {
		return nil, err
	}
	if dirID == "" {
		return nil, nil
	}

	return h.listDirByID(ctx, dirID, base, rootPath, onProgress, recursive)
}

// listDirByID 从已解析的目录 ID 列出内容；递归时直接复用父列表返回的 fileId
// 继续展开，避免每个子目录都从根目录重新逐级解析（否则开销是 O(深度²)）。
func (h *Driver) listDirByID(
	ctx context.Context,
	dirID, base, rootPath string,
	onProgress driver.ListProgressFunc,
	recursive bool,
) ([]fs.PhysicalObject, error) {
	entries, err := h.client.ListAll(ctx, dirID)
	if err != nil {
		return nil, err
	}

	res := make([]fs.PhysicalObject, 0, len(entries))
	for idx := range entries {
		entry := entries[idx]
		source := path.Join(base, entry.Name)

		rel, err := filepath.Rel(rootPath, source)
		if err != nil {
			continue
		}

		var lastModify time.Time
		if t, err := time.Parse(time.RFC3339, entry.UpdatedAt); err == nil {
			lastModify = t
		}

		res = append(res, fs.PhysicalObject{
			Name:         entry.Name,
			RelativePath: filepath.ToSlash(rel),
			Source:       source,
			Size:         entry.Size,
			IsDir:        entry.IsDir(),
			LastModify:   lastModify,
		})
	}

	if onProgress != nil {
		onProgress(len(entries))
	}

	if !recursive {
		return res, nil
	}

	for idx := range entries {
		if !entries[idx].IsDir() {
			continue
		}
		sub, err := h.listDirByID(ctx, entries[idx].FileID, path.Join(base, entries[idx].Name), rootPath, onProgress, recursive)
		if err != nil {
			h.l.Warning("Failed to list %q recursively: %s", entries[idx].Name, err)
			continue
		}
		res = append(res, sub...)
	}

	return res, nil
}

// Capabilities 返回驱动能力声明。
func (h *Driver) Capabilities() *driver.Capabilities {
	caps := &driver.Capabilities{
		StaticFeatures:  features,
		MaxSourceExpire: sourceExpire,
		// 云盘没有可用的服务端缩略图接口，改由 Cloudreve 本地生成
		ThumbProxy:     true,
		MediaMetaProxy: true,
	}

	if h.policy != nil && h.policy.Settings != nil {
		caps.BrowserRelayedDownload = h.policy.Settings.StreamSaver
	}

	return caps
}

// MediaMeta 未实现。
func (h *Driver) MediaMeta(ctx context.Context, p, ext, language string) ([]driver.MediaMeta, error) {
	return nil, errors.New("not implemented")
}

// 确保接口实现完整。
var _ driver.Handler = (*Driver)(nil)

// alignUp64 向上对齐到 64 的整数倍，用于给出可用的分片大小建议。
func alignUp64(v int64) int64 {
	if v <= 0 {
		return 64
	}
	if v%64 == 0 {
		return v
	}
	return v + (64 - v%64)
}
