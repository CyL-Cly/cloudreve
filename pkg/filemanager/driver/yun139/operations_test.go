package yun139

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/driver"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/fs"
	"github.com/gofrs/uuid"
)

// freshToken 生成一个 40 天后到期的令牌，避免测试触发续期逻辑（需依赖注入）。
func freshToken() string {
	return fmt.Sprintf("test|1|RCS|%d|blob", time.Now().Add(40*24*time.Hour).UnixMilli())
}

// fakeCloud 是最小化的 139 云盘假服务：只实现列目录、回收站、任务轮询、下载地址。
type fakeCloud struct {
	mu           sync.Mutex
	children     map[string][]Entry
	listCalls    int
	trashed      []string
	downloadName string
}

func newFakeCloud() *fakeCloud {
	return &fakeCloud{children: make(map[string][]Entry)}
}

func (f *fakeCloud) setChildren(parentID string, entries ...Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.children[parentID] = entries
}

func (f *fakeCloud) counts() (listCalls int, trashed []string, downloadName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls, append([]string(nil), f.trashed...), f.downloadName
}

func writeEnvelope(t *testing.T, w http.ResponseWriter, data any) {
	t.Helper()
	var raw json.RawMessage
	if data != nil {
		buf, err := json.Marshal(data)
		if err != nil {
			t.Fatalf("failed to marshal fake response: %s", err)
		}
		raw = buf
	}
	if err := json.NewEncoder(w).Encode(envelope{Success: true, Code: "0000", Data: raw}); err != nil {
		t.Fatalf("failed to write response: %s", err)
	}
}

func (f *fakeCloud) serveHTTP(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hcy/file/list":
			var req listRequest
			_ = json.NewDecoder(r.Body).Decode(&req)

			f.mu.Lock()
			f.listCalls++
			items := f.children[req.ParentFileID]
			f.mu.Unlock()

			writeEnvelope(t, w, listData{Items: items})

		case "/hcy/recyclebin/batchTrash":
			var req trashRequest
			_ = json.NewDecoder(r.Body).Decode(&req)

			f.mu.Lock()
			f.trashed = append(f.trashed, req.FileIDs...)
			f.mu.Unlock()

			writeEnvelope(t, w, taskData{TaskID: "task-1"})

		case "/hcy/task/get":
			writeEnvelope(t, w, taskData{
				TaskID:   "task-1",
				TaskInfo: taskInfo{TaskID: "task-1", Status: taskStatusSucceed},
			})

		case "/hcy/file/getDownloadUrl":
			var req downloadRequest
			_ = json.NewDecoder(r.Body).Decode(&req)

			f.mu.Lock()
			f.downloadName = req.FileName
			f.mu.Unlock()

			writeEnvelope(t, w, downloadData{URL: "https://cdn.example.com/obj"})

		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

// newTestDriver 构造一个指向假服务、令牌充足的驱动。
func newTestDriver(t *testing.T, cloud *fakeCloud) *Driver {
	t.Helper()

	server := httptest.NewServer(cloud.serveHTTP(t))
	t.Cleanup(server.Close)

	token := freshToken()
	client := &Client{
		base:       server.URL,
		auth:       "x",
		uni:        "1",
		channel:    defaultChannel,
		l:          testLogger(),
		phone:      "13300000000",
		token:      token,
		expiresAt:  parseTokenExpiry(token),
		http:       server.Client(),
		uploadHTTP: server.Client(),
	}

	return &Driver{
		policy: &ent.StoragePolicy{ID: 1},
		client: client,
		l:      testLogger(),
	}
}

// TestDeleteGroupsByParent 校验批量删除按父目录分组解析：
// 每个父目录只解析一次、只列一页，而不是每个文件都从根逐级走一遍。
func TestDeleteGroupsByParent(t *testing.T) {
	cloud := newFakeCloud()
	// 根目录：dirA(目录) + f3(文件)
	cloud.setChildren("/",
		Entry{FileID: "D1", Name: "dirA", Type: entryTypeFolder},
		Entry{FileID: "F3", Name: "f3.txt", Type: entryTypeFile},
	)
	// dirA：f1 + f2
	cloud.setChildren("D1",
		Entry{FileID: "F1", Name: "f1.txt", Type: entryTypeFile},
		Entry{FileID: "F2", Name: "f2.txt", Type: entryTypeFile},
	)

	d := newTestDriver(t, cloud)
	failed, err := d.Delete(context.Background(), "/dirA/f1.txt", "/dirA/f2.txt", "/f3.txt", "/dirA/missing.txt")
	if err != nil {
		t.Fatalf("Delete returned error: %s", err)
	}
	if len(failed) != 0 {
		t.Fatalf("expected no failed paths, got %v", failed)
	}

	listCalls, trashed, _ := cloud.counts()

	// 3 次列目录：解析 dirA 需要列根目录、列 dirA 取条目、列根目录取 f3。
	// 旧实现逐文件 Lookup 会达到 5 次以上。
	if listCalls > 3 {
		t.Fatalf("expected at most 3 list calls after grouping, got %d", listCalls)
	}

	if len(trashed) != 3 {
		t.Fatalf("expected 3 files trashed, got %v", trashed)
	}
	want := map[string]bool{"F1": true, "F2": true, "F3": true}
	for _, id := range trashed {
		if !want[id] {
			t.Fatalf("unexpected file id trashed: %s (all: %v)", id, trashed)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatalf("missing trashed ids: %v (all: %v)", want, trashed)
	}
}

// TestListRecursiveReusesResolvedIDs 校验递归列目录直接复用父列表返回的 fileId，
// 不再对每个子目录从根重新逐级解析。
func TestListRecursiveReusesResolvedIDs(t *testing.T) {
	cloud := newFakeCloud()
	cloud.setChildren("/", Entry{FileID: "D1", Name: "dirA", Type: entryTypeFolder})
	cloud.setChildren("D1", Entry{FileID: "D2", Name: "dirB", Type: entryTypeFolder})
	cloud.setChildren("D2", Entry{FileID: "F1", Name: "x.txt", Type: entryTypeFile})

	d := newTestDriver(t, cloud)
	res, err := d.List(context.Background(), "/", nil, true)
	if err != nil {
		t.Fatalf("List returned error: %s", err)
	}

	if len(res) != 3 {
		t.Fatalf("expected 3 entries (2 dirs + 1 file), got %d: %+v", len(res), res)
	}

	listCalls, _, _ := cloud.counts()
	// 每个目录恰好列一次：根、dirA、dirB
	if listCalls != 3 {
		t.Fatalf("expected exactly 3 list calls (one per directory), got %d", listCalls)
	}

	byPath := make(map[string]fs.PhysicalObject, len(res))
	for _, obj := range res {
		byPath[obj.RelativePath] = obj
	}
	for _, want := range []string{"dirA", "dirA/dirB", "dirA/dirB/x.txt"} {
		if _, ok := byPath[want]; !ok {
			t.Fatalf("missing entry %q in %v", want, byPath)
		}
	}
	if byPath["dirA/dirB/x.txt"].IsDir {
		t.Fatal("x.txt should not be a directory")
	}
	if !byPath["dirA/dirB"].IsDir {
		t.Fatal("dirB should be a directory")
	}
}

// TestPutRejectsEmptyFile 校验中转上传在入口拒绝 0 字节文件（云盘不接受）。
func TestPutRejectsEmptyFile(t *testing.T) {
	cloud := newFakeCloud()
	d := newTestDriver(t, cloud)

	err := d.Put(context.Background(), &fs.UploadRequest{
		Props: &fs.UploadProps{Uri: mustURI(t, "/empty.txt"), SavePath: "/empty.txt", Size: 0},
	})
	if err == nil {
		t.Fatal("expected 0-byte upload to be rejected")
	}
	if got := err.Error(); !strings.Contains(got, "空文件") {
		t.Fatalf("expected empty-file error, got: %s", got)
	}
}

// TestTokenRejectsEmptyFile 校验直传在建会话前就拒绝 0 字节文件。
func TestTokenRejectsEmptyFile(t *testing.T) {
	cloud := newFakeCloud()
	d := newTestDriver(t, cloud)

	_, err := d.Token(context.Background(), &fs.UploadSession{}, &fs.UploadRequest{
		Props: &fs.UploadProps{
			Uri:         mustURI(t, "/empty.txt"),
			SavePath:    "/empty.txt",
			Size:        0,
			ContentHash: "e3b0c44298fc1c149afbf4c8996fb924",
		},
	})
	if err == nil {
		t.Fatal("expected 0-byte direct upload to be rejected")
	}
	if got := err.Error(); !strings.Contains(got, "空文件") {
		t.Fatalf("expected empty-file error, got: %s", got)
	}
}

// TestSourceUsesDisplayName 校验下载地址请求使用调用方指定的文件名（另存为）。
func TestSourceUsesDisplayName(t *testing.T) {
	cloud := newFakeCloud()
	cloud.setChildren("/", Entry{FileID: "F3", Name: "f3.txt", Type: entryTypeFile})

	d := newTestDriver(t, cloud)
	src, err := d.Source(context.Background(), &stubEntity{source: "/f3.txt"}, &driver.GetSourceArgs{
		DisplayName: "renamed.bin",
	})
	if err != nil {
		t.Fatalf("Source returned error: %s", err)
	}
	if src == "" {
		t.Fatal("expected non-empty download url")
	}

	_, _, downloadName := cloud.counts()
	if downloadName != "renamed.bin" {
		t.Fatalf("expected display name to reach the API, got %q", downloadName)
	}
}

// TestSourceFallsBackToEntryName 校验未指定 DisplayName 时使用云端条目名。
func TestSourceFallsBackToEntryName(t *testing.T) {
	cloud := newFakeCloud()
	cloud.setChildren("/", Entry{FileID: "F3", Name: "f3.txt", Type: entryTypeFile})

	d := newTestDriver(t, cloud)
	if _, err := d.Source(context.Background(), &stubEntity{source: "/f3.txt"}, &driver.GetSourceArgs{}); err != nil {
		t.Fatalf("Source returned error: %s", err)
	}

	_, _, downloadName := cloud.counts()
	if downloadName != "f3.txt" {
		t.Fatalf("expected entry name fallback, got %q", downloadName)
	}
}

// TestWaitTaskSucceedsImmediately 校验已完成任务不额外等待。
func TestWaitTaskSucceedsImmediately(t *testing.T) {
	cloud := newFakeCloud()
	d := newTestDriver(t, cloud)

	start := time.Now()
	if err := d.client.waitTask(context.Background(), "task-1"); err != nil {
		t.Fatalf("waitTask returned error: %s", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("completed task should return immediately, took %s", elapsed)
	}
}

// TestWaitTaskRespectsContext 校验轮询在上下文取消时立即退出。
func TestWaitTaskRespectsContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 始终返回执行中，迫使轮询
		writeEnvelope(t, w, taskData{TaskInfo: taskInfo{Status: "Running"}})
	}))
	defer server.Close()

	client := &Client{l: testLogger(), base: server.URL, http: server.Client(), channel: defaultChannel}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := client.waitTask(ctx, "task-x")
	if err == nil {
		t.Fatal("expected error when context expires")
	}
	if ctx.Err() == nil {
		t.Fatal("expected context to be done")
	}
}

// stubEntity 是 fs.Entity 的最小实现，仅 Source() 有实际用途。
type stubEntity struct{ source string }

func (e *stubEntity) ID() int                     { return 1 }
func (e *stubEntity) Type() types.EntityType      { return types.EntityTypeVersion }
func (e *stubEntity) Size() int64                 { return 0 }
func (e *stubEntity) UpdatedAt() time.Time        { return time.Now() }
func (e *stubEntity) CreatedAt() time.Time        { return time.Now() }
func (e *stubEntity) Source() string              { return e.source }
func (e *stubEntity) ReferenceCount() int         { return 1 }
func (e *stubEntity) PolicyID() int               { return 1 }
func (e *stubEntity) UploadSessionID() *uuid.UUID { return nil }
func (e *stubEntity) CreatedBy() *ent.User        { return nil }
func (e *stubEntity) Model() *ent.Entity          { return nil }
func (e *stubEntity) Props() *types.EntityProps   { return nil }
func (e *stubEntity) Encrypted() bool             { return false }

// mustURI 构造测试用 URI（需带 cloudreve:// 方案），失败即终止。
func mustURI(t *testing.T, raw string) *fs.URI {
	t.Helper()
	uri, err := fs.NewUriFromString("cloudreve://my" + raw)
	if err != nil {
		t.Fatalf("failed to build uri %q: %s", raw, err)
	}
	return uri
}
