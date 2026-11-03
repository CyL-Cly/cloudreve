package yun139

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// 该测试会真实读写云盘，仅在提供以下环境变量时执行：
//
//	YUN139_PHONE    手机号
//	YUN139_TOKEN    登录令牌
//	YUN139_UNI      账号内部 ID（x-yun-uni）
//	YUN139_SERVER   可选，接口地址
//	YUN139_CHANNEL  可选，渠道号
func newTestClient(t *testing.T) *Client {
	t.Helper()

	phone := os.Getenv("YUN139_PHONE")
	token := os.Getenv("YUN139_TOKEN")
	uni := os.Getenv("YUN139_UNI")
	if phone == "" || token == "" || uni == "" {
		t.Skip("set YUN139_PHONE/YUN139_TOKEN/YUN139_UNI to run integration tests")
	}

	client, err := NewClient(os.Getenv("YUN139_SERVER"), phone, token, uni, os.Getenv("YUN139_CHANNEL"),
		logging.NewConsoleLogger(logging.LevelWarning))
	if err != nil {
		t.Fatalf("failed to create client: %s", err)
	}
	return client
}

// TestIntegrationRoundTrip 校验目录创建、上传、下载、重命名与删除的完整链路。
func TestIntegrationRoundTrip(t *testing.T) {
	client := newTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	rootName := "__cloudreve_go_test_" + time.Now().Format("20060102150405")

	// 1. 逐级创建目录
	dirID, err := client.EnsureDir(ctx, "/"+rootName+"/nested")
	if err != nil {
		t.Fatalf("EnsureDir failed: %s", err)
	}
	if dirID == "" {
		t.Fatal("EnsureDir returned empty id")
	}

	// 2. 幂等：再次调用应命中已有目录
	if again, err := client.EnsureDir(ctx, "/"+rootName+"/nested"); err != nil || again != dirID {
		t.Fatalf("EnsureDir not idempotent: id=%q err=%v", again, err)
	}

	// 3. 上传
	content := []byte("cloudreve 139 driver integration test " + rootName)
	sum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(sum[:])

	fileID, err := client.Upload(ctx, dirID, "hello.txt", int64(len(content)), contentHash, bytes.NewReader(content))
	if err != nil {
		t.Fatalf("Upload failed: %s", err)
	}
	if fileID == "" {
		t.Fatal("Upload returned empty file id")
	}

	// 4. 查找
	entry, err := client.Lookup(ctx, "/"+rootName+"/nested/hello.txt")
	if err != nil {
		t.Fatalf("Lookup failed: %s", err)
	}
	if entry == nil {
		t.Fatal("uploaded file not found by path")
	}
	if entry.Size != int64(len(content)) {
		t.Fatalf("size mismatch: want %d got %d", len(content), entry.Size)
	}

	// 5. 下载校验
	url, err := client.GetDownloadURL(ctx, entry.FileID, entry.Name)
	if err != nil {
		t.Fatalf("GetDownloadURL failed: %s", err)
	}
	var buf bytes.Buffer
	if err := client.DownloadTo(ctx, url, &buf); err != nil {
		t.Fatalf("DownloadTo failed: %s", err)
	}
	if !bytes.Equal(buf.Bytes(), content) {
		t.Fatalf("downloaded content mismatch: %d vs %d bytes", buf.Len(), len(content))
	}

	// 6. 重命名
	if err := client.Rename(ctx, entry.FileID, "renamed.txt"); err != nil {
		t.Fatalf("Rename failed: %s", err)
	}
	renamed, err := client.Lookup(ctx, "/"+rootName+"/nested/renamed.txt")
	if err != nil || renamed == nil {
		t.Fatalf("renamed file not found: err=%v", err)
	}

	// 7. 列取
	entries, err := client.ListAll(ctx, dirID)
	if err != nil {
		t.Fatalf("ListAll failed: %s", err)
	}
	if len(entries) != 1 || entries[0].Name != "renamed.txt" {
		t.Fatalf("unexpected listing: %+v", entries)
	}

	// 8. 清理：移入回收站
	rootID, err := client.LookupDir(ctx, "/"+rootName)
	if err != nil || rootID == "" {
		t.Fatalf("failed to resolve test root: err=%v", err)
	}
	if err := client.Trash(ctx, []string{rootID}); err != nil {
		t.Fatalf("Trash failed: %s", err)
	}

	if left, _ := client.LookupDir(ctx, "/"+rootName); left != "" {
		t.Fatal("test root still exists after trash")
	}
}
