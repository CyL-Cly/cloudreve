package yun139

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
)

// 服务端要求的设备信息头。实测这些头不参与校验（可任意合成），但必须存在，
// 缺失会直接返回认证失败。此处使用固定的合成值，避免要求用户提供。
const (
	syntheticClientInfo = "1|127.0.0.1|1|13.2.5|Xiaomi|2211133C|AABBCCDDEEFF00112233445566778899|02-00-00-00-00-00|android 14|1080X2400|zh||||0000|0|"
	syntheticUserAgent  = "android|2211133C|android 14|mCloud13.2.5-0000"

	requestTimeout = 90 * time.Second
	uploadTimeout  = 0 // 上传分片不设总超时，交由 context 控制
	listPageSize   = 100

	// 异步任务（批量移动/删除）的轮询参数：大任务可达数分钟，
	// 总预算给足，间隔按已等待时长从 300ms 放宽到 3s。
	taskPollBudget   = 3 * time.Minute
	taskPollMinDelay = 300 * time.Millisecond
	taskPollMaxDelay = 3 * time.Second

	// 令牌剩余有效期低于该阈值时记录告警。令牌由 App 签发，
	// 有效期约 30 天；续期见 authBase 上的 /user/auth/refreshToken。
	tokenExpiryWarnBefore = 7 * 24 * time.Hour

	// 剩余有效期高于该阈值时跳过续期。续期会把到期时间重置为当前 + 30 天，
	// 因此无需频繁调用；定时任务即使跑得更密，也只会空转一次本地判断。
	tokenRefreshThreshold = 20 * 24 * time.Hour
)

// authBase 是登录与令牌续期的主机，与文件操作的 personal-kd-njs 不同。
// 该主机对 refreshToken / 短信登录接受明文 JSON；仅登录响应的 data 需解密。
// 声明为变量以便测试指向本地服务。
var authBase = "https://user-njs.yun.139.com"

// Client 封装中国移动云盘开放接口。
type Client struct {
	base    string
	auth    string // Basic base64("mobile:手机号:token")
	uni     string // 内部用户 ID，对应 x-yun-uni
	channel string // x-yun-app-channel
	l       logging.Logger

	// phone / token 保留原始凭证，续期后需要据此重建 Authorization。
	phone string
	token string

	// expiresAt 是从令牌内嵌时间戳解析出的到期时间，零值表示无法解析。
	expiresAt time.Time

	http       *http.Client
	uploadHTTP *http.Client
}

// parseTokenExpiry 从令牌中解析到期时间。
// 令牌形如 "<随机串>|<版本>|RCS|<毫秒时间戳>|<blob>"，第 4 段即到期时间。
func parseTokenExpiry(token string) time.Time {
	segments := strings.Split(token, "|")
	if len(segments) < 4 {
		return time.Time{}
	}

	ms, err := strconv.ParseInt(segments[3], 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}
	}

	// 毫秒时间戳，做一次上下界校验避免误判
	if ms < 1_000_000_000_000 || ms > 4_000_000_000_000 {
		return time.Time{}
	}

	return time.UnixMilli(ms)
}

// basicAuth 依据手机号与令牌生成 Basic 认证头。
func basicAuth(phone, token string) string {
	raw := "mobile:" + phone + ":" + token
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

// CheckToken 供驱动在入口处调用，令牌过期时返回可读错误，
// 避免错误被后续的「准备目录」等包装信息掩盖。
func (c *Client) CheckToken() error {
	return c.checkExpiry()
}

// CurrentToken 返回客户端当前使用的令牌。
func (c *Client) CurrentToken() string {
	return c.token
}

// SetToken 用新令牌替换客户端凭证，使续期结果在本进程内立即生效。
// 调用方负责持久化令牌；旧令牌在到期前依然可用，替换是安全的。
func (c *Client) SetToken(token string) {
	c.token = token
	c.auth = basicAuth(c.phone, token)
	c.expiresAt = parseTokenExpiry(token)
}

// shouldRefreshToken 判断令牌是否值得续期：剩余有效期充足时跳过，
// 到期时间无法解析时也跳过（无从判断，避免无谓的令牌轮换）。
func shouldRefreshToken(token string, now time.Time) bool {
	expiry := parseTokenExpiry(token)
	if expiry.IsZero() {
		return false
	}

	return expiry.Sub(now) < tokenRefreshThreshold
}

// checkExpiry 在令牌已过期时返回明确错误，并在临期时记录告警。
func (c *Client) checkExpiry() error {
	if c.expiresAt.IsZero() {
		return nil
	}

	now := time.Now()
	if now.After(c.expiresAt) {
		return serializer.NewError(serializer.CodeCredentialInvalid,
			fmt.Sprintf("139 云盘登录令牌已于 %s 过期，请用 contrib/yun139-login 或管理端"+
				"「添加存储策略 → 中国移动云盘 → 验证码登录」重新登录，并更新该策略的令牌(SecretKey)",
				c.expiresAt.Format("2006-01-02 15:04")), nil)
	}

	if c.expiresAt.Sub(now) < tokenExpiryWarnBefore && c.l != nil {
		c.l.Warning("139 cloud token will expire at %s, please update the storage policy with a new token",
			c.expiresAt.Format("2006-01-02 15:04"))
	}

	return nil
}

// NewClient 依据存储策略配置构造客户端。
//   - server: 接口地址，留空使用官方地址
//   - phone: 手机号
//   - token: 登录令牌
//   - uni:   账号内部 ID（x-yun-uni）
//   - channel: 渠道号，需与令牌内嵌渠道一致
func NewClient(server, phone, token, uni, channel string, l logging.Logger) (*Client, error) {
	if phone == "" || token == "" || uni == "" {
		return nil, serializer.NewError(serializer.CodeParamErr,
			"139 云盘需要配置手机号(AccessKey)、令牌(SecretKey)与账号 ID(BucketName)", nil)
	}

	base := strings.TrimSpace(server)
	if base == "" {
		base = defaultAPIBase
	}
	base = strings.TrimSuffix(base, "/")

	if channel == "" {
		channel = defaultChannel
	}

	return &Client{
		base:       base,
		auth:       basicAuth(phone, token),
		uni:        uni,
		channel:    channel,
		l:          l,
		phone:      phone,
		token:      token,
		expiresAt:  parseTokenExpiry(token),
		http:       &http.Client{Timeout: requestTimeout},
		uploadHTTP: &http.Client{Timeout: uploadTimeout},
	}, nil
}

// baseHeaders 返回接口调用所需的公共请求头。
// apiVersion 为空时使用 v1。
func (c *Client) baseHeaders(apiVersion string) map[string]string {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	return map[string]string{
		"Content-Type":      "application/json; charset=UTF-8",
		"Authorization":     c.auth,
		"x-yun-uni":         c.uni,
		"x-yun-api-version": apiVersion,
		"x-yun-net-type":    "1",
		"x-yun-svc-type":    "1",
		"x-yun-module-type": "100",
		"x-yun-client-info": syntheticClientInfo,
		"x-yun-device-id":   syntheticClientInfo,
		"x-yun-user-agent":  syntheticUserAgent,
		"x-yun-app-channel": c.channel,
		"Accept-Language":   "zh-CN",
	}
}

// RefreshToken 用当前令牌向登录主机换取新令牌。
//
// 实测 PC 客户端与本接口均为明文 JSON：请求体只需 userDomainId，
// 响应 data.token 即新令牌，且其内嵌到期时间被重置为当前时间 + 30 天。
// 因此在旧令牌过期前定期调用即可无限续期；旧令牌一旦过期则无法再刷新。
// 返回的新令牌已通过形态校验，调用方负责持久化。
func (c *Client) RefreshToken(ctx context.Context) (string, error) {
	if err := c.checkExpiry(); err != nil {
		return "", err
	}

	payload, err := json.Marshal(struct {
		UserDomainID string `json:"userDomainId"`
	}{UserDomainID: c.uni})
	if err != nil {
		return "", fmt.Errorf("failed to marshal refresh request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authBase+"/user/auth/refreshToken", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("failed to create refresh request: %w", err)
	}
	for k, v := range c.baseHeaders("v1") {
		req.Header.Set(k, v)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send refresh request: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read refresh response: %w", err)
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("failed to decode refresh response (http %d): %w", resp.StatusCode, err)
	}
	if !env.Success {
		return "", &apiError{Code: env.Code, Message: env.Message}
	}

	var data refreshTokenData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return "", fmt.Errorf("failed to decode refresh data: %w", err)
	}
	if parseTokenExpiry(data.Token).IsZero() {
		return "", fmt.Errorf("refresh response carries no usable token")
	}

	return data.Token, nil
}

// call 调用接口并把 data 反序列化到 out（out 可为 nil）。
func (c *Client) call(ctx context.Context, endpoint, apiVersion string, body any, out any) error {
	if err := c.checkExpiry(); err != nil {
		return err
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	for k, v := range c.baseHeaders(apiVersion) {
		req.Header.Set(k, v)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send request to %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response of %s: %w", endpoint, err)
	}

	// 网关 5xx / 限流 / 请求超时属于瞬时故障，由上层（withTransportRetry）
	// 决定是否重发；这里只做分类，不改变调用语义。
	if resp.StatusCode >= http.StatusInternalServerError ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusRequestTimeout {
		return &transientError{Status: resp.StatusCode, Body: truncateBody(raw)}
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("failed to decode response of %s (http %d): %w", endpoint, resp.StatusCode, err)
	}

	if !env.Success {
		return &apiError{Code: env.Code, Message: env.Message}
	}

	if out != nil && len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("failed to decode data of %s: %w", endpoint, err)
		}
	}

	return nil
}

// callRead 调用只读接口，瞬时故障自动重传。
//
// 仅用于查询类接口（列目录、取下载地址、任务状态）。写接口必须用 call：
// 创建上传会话/目录一旦重发，可能在云端留下重复的占位对象或重名目录。
func (c *Client) callRead(ctx context.Context, endpoint, apiVersion string, body any, out any) error {
	return withTransportRetry(ctx, c.l, endpoint, func() error {
		return c.call(ctx, endpoint, apiVersion, body, out)
	})
}

// truncateBody 截断响应体用于错误信息，避免把整页网关页面塞进日志。
func truncateBody(raw []byte) string {
	const limit = 256
	body := strings.TrimSpace(string(raw))
	if len(body) > limit {
		return body[:limit] + "..."
	}
	return body
}

// ---------- 目录与查找 ----------

// ListPage 列出指定目录下的一页内容。
func (c *Client) ListPage(ctx context.Context, parentFileID string, cursor *string) (*listData, error) {
	body := listRequest{
		ParentFileID:   parentFileID,
		PageInfo:       pageInfo{PageSize: listPageSize, NeedTotalCount: 0, PageCursor: cursor},
		OrderBy:        "name",
		OrderDirection: "ASC",
	}
	var data listData
	if err := c.callRead(ctx, "/hcy/file/list", "v1", body, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

// ListAll 列出指定目录下的全部内容（自动翻页）。
func (c *Client) ListAll(ctx context.Context, parentFileID string) ([]Entry, error) {
	var (
		cursor  *string
		entries []Entry
	)

	for i := 0; i < 1000; i++ {
		data, err := c.ListPage(ctx, parentFileID, cursor)
		if err != nil {
			return nil, err
		}
		entries = append(entries, data.Items...)

		if data.NextPageCursor == nil || *data.NextPageCursor == "" {
			return entries, nil
		}
		cursor = data.NextPageCursor
	}

	return nil, fmt.Errorf("too many pages while listing %q", parentFileID)
}

// findChild 在目录下按名称查找直接子项，未找到返回 (nil, nil)。
func (c *Client) findChild(ctx context.Context, parentFileID, name string) (*Entry, error) {
	var cursor *string
	for i := 0; i < 1000; i++ {
		data, err := c.ListPage(ctx, parentFileID, cursor)
		if err != nil {
			return nil, err
		}

		for idx := range data.Items {
			if data.Items[idx].Name == name {
				return &data.Items[idx], nil
			}
		}

		if data.NextPageCursor == nil || *data.NextPageCursor == "" {
			return nil, nil
		}
		cursor = data.NextPageCursor
	}

	return nil, fmt.Errorf("too many pages while listing %q", parentFileID)
}

// CreateFolder 在指定目录下创建子目录并返回其 ID。
func (c *Client) CreateFolder(ctx context.Context, parentFileID, name string) (string, error) {
	body := createFolderRequest{
		Name:         name,
		ParentFileID: parentFileID,
		Type:         entryTypeFolder,
	}
	var data createData
	if err := c.call(ctx, "/hcy/file/create", "v1", body, &data); err != nil {
		return "", err
	}
	if data.FileID == "" {
		return "", fmt.Errorf("empty file id returned when creating folder %q", name)
	}
	return data.FileID, nil
}

// EnsureDir 确保给定路径存在，逐级创建缺失的目录并返回其 ID。
// 传入 "/" 直接返回根目录 ID。
func (c *Client) EnsureDir(ctx context.Context, dir string) (string, error) {
	dir = cleanPath(dir)
	if dir == rootFileID {
		return rootFileID, nil
	}

	current := rootFileID
	for _, segment := range strings.Split(strings.Trim(dir, "/"), "/") {
		if segment == "" {
			continue
		}

		child, err := c.findChild(ctx, current, segment)
		if err != nil {
			return "", err
		}

		if child == nil {
			created, err := c.CreateFolder(ctx, current, segment)
			if err != nil {
				return "", fmt.Errorf("failed to create folder %q: %w", segment, err)
			}
			current = created
			continue
		}

		if !child.IsDir() {
			return "", fmt.Errorf("path component %q exists but is not a folder", segment)
		}
		current = child.FileID
	}

	return current, nil
}

// Lookup 按路径查找条目，不存在返回 (nil, nil)。parentMissing 为 true 表示父目录不存在。
func (c *Client) Lookup(ctx context.Context, p string) (*Entry, error) {
	p = cleanPath(p)
	if p == rootFileID {
		return &Entry{FileID: rootFileID, Name: "/", Type: entryTypeFolder}, nil
	}

	parentID, err := c.LookupDir(ctx, path.Dir(p))
	if err != nil {
		return nil, err
	}
	if parentID == "" {
		return nil, nil
	}

	return c.findChild(ctx, parentID, path.Base(p))
}

// LookupDir 按路径查找目录 ID，不存在返回空字符串。
func (c *Client) LookupDir(ctx context.Context, dir string) (string, error) {
	dir = cleanPath(dir)
	if dir == rootFileID {
		return rootFileID, nil
	}

	current := rootFileID
	for _, segment := range strings.Split(strings.Trim(dir, "/"), "/") {
		if segment == "" {
			continue
		}

		child, err := c.findChild(ctx, current, segment)
		if err != nil {
			return "", err
		}
		if child == nil || !child.IsDir() {
			return "", nil
		}
		current = child.FileID
	}

	return current, nil
}

// ---------- 上传 ----------

// CreateFile 创建文件上传会话。返回的 PartInfos 中带有预签名上传地址。
func (c *Client) CreateFile(ctx context.Context, parentFileID, name string, size int64, contentHash string, parts []partRange) (*createData, error) {
	body := createFileRequest{
		ContentType:          "application/oct-stream",
		ContentHash:          contentHash,
		ContentHashAlgorithm: "SHA256",
		FileRenameMode:       renameModeAutoRename,
		Name:                 name,
		ParentFileID:         parentFileID,
		ParallelUpload:       true,
		Size:                 size,
		Type:                 entryTypeFile,
		PartInfos:            parts,
	}

	var data createData
	if err := c.call(ctx, "/hcy/file/create", "v2", body, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

// PutPart 把一段数据上传到预签名地址。
//
// 预签名 PUT 对同一分片是覆盖语义，重复写入安全，因此断网/超时后可以重传。
// 重传前会把可回退的读取器复位到起始位置；无法回退（非 io.Seeker）时不做
// 重试，避免把截断的数据发给服务端。
func (c *Client) PutPart(ctx context.Context, uploadURL string, body io.Reader, size int64) error {
	// 记录起始偏移，用于重传前复位
	var start int64 = -1
	if seeker, ok := body.(io.Seeker); ok {
		if pos, err := seeker.Seek(0, io.SeekCurrent); err == nil {
			start = pos
		}
	}

	var lastErr error
	for attempt := 0; attempt <= transportRetryTimes; attempt++ {
		if attempt > 0 {
			seeker, ok := body.(io.Seeker)
			if !ok || start < 0 {
				return lastErr
			}
			if _, err := seeker.Seek(start, io.SeekStart); err != nil {
				return fmt.Errorf("failed to rewind upload body for retry: %w", err)
			}
		}

		lastErr = c.putPartOnce(ctx, uploadURL, body, size)
		if lastErr == nil {
			return nil
		}
		if !isRetryableTransportErr(ctx, lastErr) || attempt == transportRetryTimes {
			break
		}

		delay := backoffDelay(attempt+1, transportRetryBase, transportRetryMax)
		if c.l != nil {
			c.l.Warning("139: upload part failed (attempt %d/%d), retrying in %s: %s",
				attempt+1, transportRetryTimes+1, delay, lastErr)
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return lastErr
		}
	}

	return lastErr
}

// putPartOnce 执行一次分片 PUT。
func (c *Client) putPartOnce(ctx context.Context, uploadURL string, body io.Reader, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, body)
	if err != nil {
		return fmt.Errorf("failed to create upload request: %w", err)
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := c.uploadHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("failed to upload part: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		// 对象存储侧的 5xx/限流同样是瞬时故障，交由上层重传
		if resp.StatusCode >= http.StatusInternalServerError ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusRequestTimeout {
			return &transientError{Status: resp.StatusCode, Body: truncateBody(respBody)}
		}
		return fmt.Errorf("upload part failed with status %d: %s", resp.StatusCode, string(respBody))
	}

	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// CompleteFile 结束上传会话。
func (c *Client) CompleteFile(ctx context.Context, fileID, uploadID, contentHash string) error {
	body := completeRequest{
		ContentHash:          contentHash,
		ContentHashAlgorithm: "SHA256",
		FileID:               fileID,
		UploadID:             uploadID,
	}
	return c.call(ctx, "/hcy/file/complete", "v2", body, nil)
}

// Upload 完成一次"创建-上传-结束"的完整单分片上传流程。
// 数据从 src 读取，调用方需保证 src 可重复读或只在一次上传中消费。
func (c *Client) Upload(ctx context.Context, parentFileID, name string, size int64, contentHash string, src io.Reader) (string, error) {
	parts := []partRange{{
		PartNumber:      1,
		Start:           0,
		End:             size,
		PartSize:        size,
		ParallelHashCtx: hashCtx{PartOffset: 0},
	}}

	data, err := c.CreateFile(ctx, parentFileID, name, size, contentHash, parts)
	if err != nil {
		return "", fmt.Errorf("failed to create upload session: %w", err)
	}

	// 命中秒传，云端已有相同内容，无需传输
	if data.RapidUpload || len(data.PartInfos) == 0 {
		return data.FileID, nil
	}

	if len(data.PartInfos) != 1 {
		return "", fmt.Errorf("unexpected part count %d returned by server", len(data.PartInfos))
	}

	if err := c.PutPart(ctx, data.PartInfos[0].UploadURL, src, size); err != nil {
		return "", err
	}

	if err := c.CompleteFile(ctx, data.FileID, data.UploadID, contentHash); err != nil {
		return "", fmt.Errorf("failed to complete upload: %w", err)
	}

	return data.FileID, nil
}

// ---------- 读取与变更 ----------

// GetDownloadURL 申请文件的预签名下载地址。
func (c *Client) GetDownloadURL(ctx context.Context, fileID, fileName string) (string, error) {
	body := downloadRequest{FileID: fileID, FileName: fileName}
	var data downloadData
	if err := c.callRead(ctx, "/hcy/file/getDownloadUrl", "v1", body, &data); err != nil {
		return "", err
	}
	if data.URL == "" {
		return "", fmt.Errorf("empty download url returned for %q", fileID)
	}
	return data.URL, nil
}

// Rename 重命名文件或目录。
func (c *Client) Rename(ctx context.Context, fileID, newName string) error {
	body := renameRequest{FileID: fileID, Name: newName, FileRenameMode: renameModeRefuse}
	return c.call(ctx, "/hcy/file/update", "v1", body, nil)
}

// Move 把文件批量移动到目标目录，并等待异步任务结束。
func (c *Client) Move(ctx context.Context, fileIDs []string, toParentFileID string) error {
	if len(fileIDs) == 0 {
		return nil
	}
	body := moveRequest{FileIDs: fileIDs, ToParentFileID: toParentFileID}

	var data taskData
	if err := c.call(ctx, "/hcy/file/batchMove", "v1", body, &data); err != nil {
		return err
	}
	return c.waitTask(ctx, data.TaskID)
}

// Trash 把文件批量移入回收站，并等待异步任务结束。
// 注意：139 云盘只提供"移入回收站"与"清空回收站"，没有按 ID 永久删除的接口。
func (c *Client) Trash(ctx context.Context, fileIDs []string) error {
	if len(fileIDs) == 0 {
		return nil
	}
	body := trashRequest{FileIDs: fileIDs}

	var data taskData
	if err := c.call(ctx, "/hcy/recyclebin/batchTrash", "v1", body, &data); err != nil {
		return err
	}
	return c.waitTask(ctx, data.TaskID)
}

// waitTask 轮询异步任务直到结束。
//
// 大批量移动/删除的任务耗时可达数分钟，固定 30 秒会把"云端仍在执行"误判为
// 失败（此时文件其实已经移动成功）。这里按总预算轮询并逐步放大间隔：
// 前期 300ms 保持响应性，后期退到 3s 减少请求量，总预算 3 分钟。
func (c *Client) waitTask(ctx context.Context, taskID string) error {
	if taskID == "" {
		return nil
	}

	start := time.Now()
	deadline := start.Add(taskPollBudget)

	for {
		var data taskData
		if err := c.callRead(ctx, "/hcy/task/get", "v1", taskRequest{TaskID: taskID}, &data); err != nil {
			return err
		}

		switch data.TaskInfo.Status {
		case taskStatusSucceed:
			return nil
		case taskStatusFailed:
			msg := "unknown"
			if data.TaskInfo.Message != nil {
				msg = *data.TaskInfo.Message
			}
			return fmt.Errorf("139 task %s failed: %s", taskID, msg)
		}

		if !time.Now().Before(deadline) {
			return fmt.Errorf("timed out waiting for 139 task %s", taskID)
		}

		// 按已等待时长放宽轮询间隔：小任务保持灵敏，长任务降低请求频率
		delay := taskPollMinDelay
		switch elapsed := time.Since(start); {
		case elapsed > 30*time.Second:
			delay = taskPollMaxDelay
		case elapsed > 10*time.Second:
			delay = time.Second
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// DownloadTo 把文件内容写入 dst，用于缩略图等本地处理场景。
func (c *Client) DownloadTo(ctx context.Context, rawURL string, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}

	resp, err := c.uploadHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	_, err = io.Copy(dst, resp.Body)
	return err
}

// ---------- 辅助 ----------

// cleanPath 规范化路径为以 "/" 开头的形式。
func cleanPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if p == "" {
		return rootFileID
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "." || p == "" {
		return rootFileID
	}
	return p
}

// 用于测试的临时文件前缀。
const tempFilePattern = "cloudreve-yun139-*"

// newTempFile 创建一个用于中转上传的临时文件。
//
// 云盘的 contentHash 校验要求先算出全文件摘要，而 Cloudreve 的直传凭证
// 接口拿不到文件内容，因此必须走中转：先把流落盘并计算摘要，再上传。
func newTempFile() (*os.File, error) {
	return os.CreateTemp("", tempFilePattern)
}
