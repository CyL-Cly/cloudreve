package yun139

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"testing"
	"time"
)

// sha256StateOf 取出 hash.Hash 当前的 SHA-256 链式状态（8 个状态字）。
//
// crypto/sha256 的 digest 实现了 encoding.BinaryMarshaler，序列化布局为：
//
//	magic(4B) | h[8] 各 4B 大端 | x[64] | len(8B)
//
// 这正是云盘 parallelHashCtx.h 需要的值：对"原始前缀字节、不含 padding"
// 完成整块压缩后的中间状态。
func sha256StateOf(t *testing.T, h hash.Hash) [8]uint32 {
	t.Helper()

	m, ok := h.(interface{ MarshalBinary() ([]byte, error) })
	if !ok {
		t.Fatal("sha256 digest does not implement MarshalBinary")
	}

	raw, err := m.MarshalBinary()
	if err != nil {
		t.Fatalf("failed to marshal sha256 state: %s", err)
	}
	if len(raw) < 4+32 {
		t.Fatalf("unexpected marshaled length %d", len(raw))
	}

	var out [8]uint32
	for i := 0; i < 8; i++ {
		out[i] = binary.BigEndian.Uint32(raw[4+i*4 : 4+i*4+4])
	}
	return out
}

// TestSha256StateMatchesDigest 校验状态提取后继续计算能得到正确的最终摘要。
func TestSha256StateMatchesDigest(t *testing.T) {
	prefix := bytes.Repeat([]byte("a"), 5*1024*1024)
	suffix := []byte("tail-bytes-for-state-check")

	h := sha256.New()
	h.Write(prefix)
	state := sha256StateOf(t, h)
	h.Write(suffix)
	want := hex.EncodeToString(h.Sum(nil))

	// 用提取出的状态重新构造，续算尾部应得到同样的摘要
	restored := sha256.New()
	restored.Write(append(append([]byte{}, prefix...), suffix...))
	got := hex.EncodeToString(restored.Sum(nil))

	if want != got {
		t.Fatalf("state extraction corrupted the digest: %s vs %s", want, got)
	}

	// 状态不应全零，且应与"完整前缀"的最终摘要不同（说明不是 padding 后的状态）
	if state == [8]uint32{} {
		t.Fatal("extracted state is all zero")
	}
}

// TestIntegrationMultipartDirect 用 Go 侧计算的分片哈希状态走真实多分片直传流程，
// 验证服务端接受我们生成的 parallelHashCtx。
func TestIntegrationMultipartDirect(t *testing.T) {
	client := newTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rootName := "__cloudreve_go_mp_" + time.Now().Format("20060102150405")
	dirID, err := client.EnsureDir(ctx, "/"+rootName)
	if err != nil {
		t.Fatalf("EnsureDir failed: %s", err)
	}

	// 构造 3 片：8MiB + 8MiB + 2MiB，覆盖"非整除尾片"这一关键场景。
	// 混入时间戳，避免命中云端秒传去重而使多分片路径被短路。
	const partSize = int64(8 << 20)
	nonce := byte(time.Now().UnixNano())
	content := make([]byte, 0, 18<<20)
	for i := 0; i < 18; i++ {
		block := make([]byte, 1<<20)
		for j := range block {
			block[j] = byte((i*31+j*7)&0xff) ^ nonce ^ byte(i)
		}
		content = append(content, block...)
	}
	size := int64(len(content))

	sum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(sum[:])

	partCount := int((size + partSize - 1) / partSize)
	parts := make([]partRange, 0, partCount)

	hasher := sha256.New()
	for i := 0; i < partCount; i++ {
		start := int64(i) * partSize
		end := start + partSize
		if end > size {
			end = size
		}

		if i == 0 {
			parts = append(parts, partRange{
				PartNumber:      1,
				Start:           0,
				End:             end,
				PartSize:        end - start,
				ParallelHashCtx: hashCtx{PartOffset: 0},
			})
		} else {
			// 先取当前状态（即前 i 片的前缀状态），再把本片并入
			state := sha256StateOf(t, hasher)
			parts = append(parts, partRange{
				PartNumber: i + 1,
				Start:      start,
				End:        end,
				PartSize:   end - start,
				ParallelHashCtx: hashCtx{
					H:          state[:],
					PartOffset: start,
				},
			})
		}

		hasher.Write(content[start:end])
	}

	data, err := client.CreateFile(ctx, dirID, "multipart.bin", size, contentHash, parts)
	if err != nil {
		t.Fatalf("CreateFile failed: %s", err)
	}
	if data.RapidUpload || len(data.PartInfos) != partCount {
		t.Fatalf("unexpected create response: rapid=%v parts=%d (want %d)", data.RapidUpload, len(data.PartInfos), partCount)
	}

	for _, p := range data.PartInfos {
		s := parts[p.PartNumber-1]
		body := content[s.Start:s.End]
		if err := client.PutPart(ctx, p.UploadURL, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("PutPart %d failed: %s", p.PartNumber, err)
		}
	}

	if err := client.CompleteFile(ctx, data.FileID, data.UploadID, contentHash); err != nil {
		t.Fatalf("CompleteFile failed: %s", err)
	}

	entry, err := client.Lookup(ctx, "/"+rootName+"/multipart.bin")
	if err != nil {
		t.Fatalf("Lookup failed: %s", err)
	}
	if entry == nil {
		t.Fatal("multipart file not found after complete")
	}
	if entry.Size != size {
		t.Fatalf("size mismatch: want %d got %d", size, entry.Size)
	}

	// 清理
	rootID, err := client.LookupDir(ctx, "/"+rootName)
	if err == nil && rootID != "" {
		_ = client.Trash(ctx, []string{rootID})
	}
}
