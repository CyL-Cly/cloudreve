package yun139

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// fakeNetErr 模拟网络层故障（满足 net.Error）。
type fakeNetErr struct{ msg string }

func (e *fakeNetErr) Error() string   { return e.msg }
func (e *fakeNetErr) Timeout() bool   { return true }
func (e *fakeNetErr) Temporary() bool { return true }

func testLogger() logging.Logger {
	return logging.NewConsoleLogger(logging.LevelError)
}

// TestBackoffDelay 校验退避时长单调增长并在上限处封顶。
func TestBackoffDelay(t *testing.T) {
	const base = 300 * time.Millisecond
	const maxDelay = 8 * time.Second

	prev := time.Duration(0)
	for attempt := 1; attempt <= 8; attempt++ {
		got := backoffDelay(attempt, base, maxDelay)
		if got <= 0 {
			t.Fatalf("attempt %d: delay must be positive, got %s", attempt, got)
		}
		if got > maxDelay {
			t.Fatalf("attempt %d: delay %s exceeds max %s", attempt, got, maxDelay)
		}
		if attempt > 1 && got < prev && got != maxDelay {
			t.Fatalf("attempt %d: delay %s shrank from %s", attempt, got, prev)
		}
		prev = got
	}

	// 超大 attempt 不能溢出成负数
	if got := backoffDelay(1000, base, maxDelay); got != maxDelay {
		t.Fatalf("huge attempt should clamp to max, got %s", got)
	}
	if got := backoffDelay(0, base, maxDelay); got != base {
		t.Fatalf("attempt 0 should use base delay, got %s", got)
	}
}

// TestIsRetryableTransportErr 校验瞬时故障与业务拒绝的区分。
func TestIsRetryableTransportErr(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"network timeout", &fakeNetErr{"i/o timeout"}, true},
		{"wrapped network", fmt.Errorf("upload: %w", &fakeNetErr{"reset"}), true},
		{"unexpected eof", io.ErrUnexpectedEOF, true},
		{"plain eof", io.EOF, true},
		{"deadline exceeded", os.ErrDeadlineExceeded, true},
		{"gateway 5xx", &transientError{Status: 503}, true},
		{"business reject", &apiError{Code: "04000002", Message: "bad param"}, false},
		{"param error", errors.New("invalid argument"), false},
	}

	for _, c := range cases {
		if got := isRetryableTransportErr(ctx, c.err); got != c.want {
			t.Fatalf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// 调用方已取消时一律不重试，即便错误本身看起来可重试
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if isRetryableTransportErr(cancelled, &fakeNetErr{"timeout"}) {
		t.Fatal("cancelled context must not be retried")
	}
}

// TestIsFileOccupiedErr 校验跨平台的文件占用识别。
func TestIsFileOccupiedErr(t *testing.T) {
	// Windows 共享冲突 / 锁冲突
	for _, errno := range []syscall.Errno{32, 33} {
		if !isFileOccupiedErr(&os.PathError{Op: "open", Path: "x", Err: errno}) {
			t.Fatalf("errno %d should be treated as occupied", errno)
		}
	}

	// 文件不存在不是占用，不应触发等待
	if isFileOccupiedErr(&os.PathError{Op: "open", Path: "x", Err: fs.ErrNotExist}) {
		t.Fatal("not-exist must not be treated as occupied")
	}
	if isFileOccupiedErr(nil) {
		t.Fatal("nil must not be treated as occupied")
	}
	if isFileOccupiedErr(errors.New("boom")) {
		t.Fatal("generic error must not be treated as occupied")
	}
}

// TestWithTransportRetrySucceedsAfterRetries 校验前几次失败后能重试成功。
func TestWithTransportRetrySucceedsAfterRetries(t *testing.T) {
	var calls int
	err := withTransportRetryParams(context.Background(), nil, "op", 5, time.Millisecond, 2*time.Millisecond,
		func() error {
			calls++
			if calls < 3 {
				return &fakeNetErr{"temporary"}
			}
			return nil
		})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 calls, got %d", calls)
	}
}

// TestWithTransportRetryGivesUp 校验重试次数用尽后返回最后一次错误。
func TestWithTransportRetryGivesUp(t *testing.T) {
	var calls int
	err := withTransportRetryParams(context.Background(), nil, "op", 3, time.Millisecond, 2*time.Millisecond,
		func() error {
			calls++
			return &fakeNetErr{"still down"}
		})
	if err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	if calls != 4 { // 首次 + 3 次重试
		t.Fatalf("expected 4 calls, got %d", calls)
	}
}

// TestWithTransportRetryStopsOnBusinessError 校验业务错误不重试。
func TestWithTransportRetryStopsOnBusinessError(t *testing.T) {
	var calls int
	err := withTransportRetryParams(context.Background(), nil, "op", 5, time.Millisecond, 2*time.Millisecond,
		func() error {
			calls++
			return &apiError{Code: "04010327", Message: "hash mismatch"}
		})
	if err == nil {
		t.Fatal("expected business error to be returned")
	}
	if calls != 1 {
		t.Fatalf("business error must not be retried, got %d calls", calls)
	}
}

// TestWithTransportRetryRespectsCancel 校验等待期间取消会立即中止，且返回原始错误。
func TestWithTransportRetryRespectsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls int

	start := time.Now()
	err := withTransportRetryParams(ctx, nil, "op", 5, time.Hour, time.Hour, func() error {
		calls++
		cancel() // 首次失败后立刻取消
		return &fakeNetErr{"timeout"}
	})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 {
		t.Fatalf("expected cancellation to stop retries, got %d calls", calls)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("cancellation should return promptly, took %s", elapsed)
	}
}

// TestPutPartRetriesAndRewinds 校验分片 PUT 断网后重传，且重传前读取器回到起点。
func TestPutPartRetriesAndRewinds(t *testing.T) {
	const payload = "hello-139-part"

	var (
		requests int
		bodies   []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		got, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(got))

		if requests <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("gateway boom"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := &Client{l: testLogger(), uploadHTTP: server.Client()}
	if err := client.PutPart(context.Background(), server.URL, bytes.NewReader([]byte(payload)), int64(len(payload))); err != nil {
		t.Fatalf("PutPart should eventually succeed, got %v", err)
	}

	if requests != 3 {
		t.Fatalf("expected 3 attempts, got %d", requests)
	}
	// 关键：每次重传都必须从分片起点重新读取完整内容
	for i, b := range bodies {
		if b != payload {
			t.Fatalf("attempt %d sent %q, want %q (reader was not rewound)", i+1, b, payload)
		}
	}
}

// TestPutPartDoesNotRetryBusinessStatus 校验非瞬时状态码不重试。
func TestPutPartDoesNotRetryBusinessStatus(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied"))
	}))
	defer server.Close()

	client := &Client{l: testLogger(), uploadHTTP: server.Client()}
	err := client.PutPart(context.Background(), server.URL, bytes.NewReader([]byte("x")), 1)
	if err == nil {
		t.Fatal("expected error for 403")
	}
	if requests != 1 {
		t.Fatalf("403 must not be retried, got %d requests", requests)
	}
}

// TestCallReadRetriesGatewayError 校验只读接口在网关 5xx 后重试并成功。
func TestCallReadRetriesGatewayError(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>bad gateway</html>"))
			return
		}
		_ = json.NewEncoder(w).Encode(envelope{Success: true, Code: "0000", Data: json.RawMessage(`{"items":[]}`)})
	}))
	defer server.Close()

	client := &Client{
		l:       testLogger(),
		base:    server.URL,
		http:    server.Client(),
		auth:    "x",
		uni:     "1",
		channel: defaultChannel,
	}

	var data listData
	if err := client.callRead(context.Background(), "/hcy/file/list", "v1", map[string]string{}, &data); err != nil {
		t.Fatalf("callRead should retry past 502, got %v", err)
	}
	if requests != 2 {
		t.Fatalf("expected 2 requests, got %d", requests)
	}
}

// TestCallClassifiesGatewayStatus 校验 call 把网关错误标记为瞬时故障。
func TestCallClassifiesGatewayStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("overloaded"))
	}))
	defer server.Close()

	client := &Client{l: testLogger(), base: server.URL, http: server.Client(), channel: defaultChannel}
	err := client.call(context.Background(), "/hcy/file/create", "v2", map[string]string{}, nil)
	if err == nil {
		t.Fatal("expected error")
	}

	var transient *transientError
	if !errors.As(err, &transient) {
		t.Fatalf("expected transientError, got %T: %v", err, err)
	}
	if !isRetryableTransportErr(context.Background(), err) {
		t.Fatal("503 should be retryable")
	}
}

// TestOpenFileWithOccupiedRetryMissing 校验文件不存在时立即失败，不进入占用等待。
func TestOpenFileWithOccupiedRetryMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "not-exist.bin")

	start := time.Now()
	f, err := openFileWithOccupiedRetry(context.Background(), testLogger(), missing)
	elapsed := time.Since(start)

	if err == nil {
		_ = f.Close()
		t.Fatal("expected error for missing file")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected not-exist error, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("missing file should fail fast, took %s", elapsed)
	}
}

// TestOpenFileWithOccupiedRetrySucceeds 校验正常文件能被直接打开。
func TestOpenFileWithOccupiedRetrySucceeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ok.bin")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatalf("failed to prepare file: %s", err)
	}

	f, err := openFileWithOccupiedRetry(context.Background(), testLogger(), path)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	defer f.Close()
}
