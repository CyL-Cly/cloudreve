package yun139

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"os"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/fs"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// TestIntegrationDriverTokenDirect 走驱动自身的 Token -> 分片上传 -> CompleteUpload
// 路径，等价于浏览器直传的完整流程（服务端不接触文件内容）。
func TestIntegrationDriverTokenDirect(t *testing.T) {
	phone := os.Getenv("YUN139_PHONE")
	token := os.Getenv("YUN139_TOKEN")
	uni := os.Getenv("YUN139_UNI")
	if phone == "" || token == "" || uni == "" {
		t.Skip("set YUN139_PHONE/YUN139_TOKEN/YUN139_UNI to run integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	driver, err := New(&ent.StoragePolicy{
		Type:       types.PolicyTypeYun139,
		Server:     os.Getenv("YUN139_SERVER"),
		AccessKey:  phone,
		SecretKey:  token,
		BucketName: uni,
		Settings:   &types.PolicySetting{},
	}, logging.NewConsoleLogger(logging.LevelWarning))
	if err != nil {
		t.Fatalf("failed to create driver: %s", err)
	}

	// 构造 3 片：8MiB + 8MiB + 2MiB。混入时间戳，避免命中云端秒传去重。
	const partSize int64 = 8 << 20
	nonce := byte(time.Now().UnixNano())
	content := make([]byte, 0, 18<<20)
	for i := 0; i < 18; i++ {
		block := make([]byte, 1<<20)
		for j := range block {
			block[j] = byte((i*17+j*13)&0xff) ^ nonce ^ byte(i)
		}
		content = append(content, block...)
	}
	size := int64(len(content))
	sum := sha256.Sum256(content)

	// 模拟前端：先算全文件摘要与各分片边界状态
	stamp := time.Now().Format("20060102150405")
	savePath := "/__go_direct_" + stamp + "/nested/direct.bin"
	partCount := int((size + partSize - 1) / partSize)

	var partHashes [][8]uint32
	var hasher hash.Hash = sha256.New()
	for i := 0; i < partCount; i++ {
		start := int64(i) * partSize
		end := start + partSize
		if end > size {
			end = size
		}
		if i > 0 {
			partHashes = append(partHashes, sha256StateOf(t, hasher))
		}
		hasher.Write(content[start:end])
	}

	props := &fs.UploadProps{
		Size:            size,
		SavePath:        savePath,
		ContentHash:     hex.EncodeToString(sum[:]),
		ClientChunkSize: partSize,
		PartHashes:      partHashes,
	}

	session := &fs.UploadSession{Props: props}
	credential, err := driver.Token(ctx, session, &fs.UploadRequest{Props: props})
	if err != nil {
		t.Fatalf("Token failed: %s", err)
	}
	if len(credential.UploadURLs) != partCount {
		t.Fatalf("expected %d upload urls, got %d", partCount, len(credential.UploadURLs))
	}
	if credential.ChunkSize != partSize {
		t.Fatalf("unexpected chunk size %d", credential.ChunkSize)
	}
	if session.UploadID == "" || session.Credential == "" {
		t.Fatal("session identifiers were not recorded by Token")
	}

	// 模拟浏览器：把各分片 PUT 到预签名地址
	for i := 0; i < partCount; i++ {
		start := int64(i) * partSize
		end := start + partSize
		if end > size {
			end = size
		}
		body := content[start:end]
		if err := driver.client.PutPart(ctx, credential.UploadURLs[i], bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("PutPart %d failed: %s", i+1, err)
		}
	}

	// 模拟回调：通知 Cloudreve 结束会话
	if err := driver.CompleteUpload(ctx, session); err != nil {
		t.Fatalf("CompleteUpload failed: %s", err)
	}

	entry, err := driver.client.Lookup(ctx, savePath)
	if err != nil {
		t.Fatalf("Lookup failed: %s", err)
	}
	if entry == nil {
		t.Fatal("file not found after direct upload")
	}
	if entry.Size != size {
		t.Fatalf("size mismatch: want %d got %d", size, entry.Size)
	}

	// 验证内容可下载且一致
	url, err := driver.client.GetDownloadURL(ctx, entry.FileID, entry.Name)
	if err != nil {
		t.Fatalf("GetDownloadURL failed: %s", err)
	}
	var buf bytes.Buffer
	if err := driver.client.DownloadTo(ctx, url, &buf); err != nil {
		t.Fatalf("DownloadTo failed: %s", err)
	}
	if !bytes.Equal(buf.Bytes(), content) {
		t.Fatalf("downloaded content mismatch: %d vs %d bytes", buf.Len(), len(content))
	}

	// 清理
	rootID, err := driver.client.LookupDir(ctx, "/__go_direct_"+stamp)
	if err == nil && rootID != "" {
		_ = driver.client.Trash(ctx, []string{rootID})
	}
}
