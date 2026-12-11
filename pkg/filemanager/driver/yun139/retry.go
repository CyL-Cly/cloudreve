package yun139

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// 传输层重试与本地文件占用等待。
//
// 对齐官方客户端的两类行为：
//   - 断网/超时/网关 5xx：属于瞬时故障，重发通常即可成功，按指数退避重传；
//   - 本地文件被其它进程占用（Windows 共享冲突、杀软扫描、索引器读写）：
//     不是终态，等待占用方释放后重传。占用等待使用独立额度，不消耗普通重试次数，
//     否则占用方稍晚释放就会让一次本可成功的上传失败。
//
// 只对幂等操作启用重试：读取分片数据、查询类接口、预签名分片 PUT（同分片重复
// 写入是覆盖语义）。创建上传会话、创建目录等写操作不在此列——重发可能产生
// 重复的占位对象或重名目录。
const (
	// transportRetryTimes 是瞬时故障的最大重试次数（不含首次尝试）。
	transportRetryTimes = 5
	transportRetryBase  = 300 * time.Millisecond
	transportRetryMax   = 8 * time.Second

	// 本地文件被占用时的等待策略：1s 起，逐步放大到 15s，累计约 6 分钟。
	occupiedWaitRounds = 30
	occupiedBaseDelay  = 1 * time.Second
	occupiedMaxDelay   = 15 * time.Second
)

// transientError 表示服务端临时不可用（网关 5xx、限流、过载），重发可能成功。
// 与 apiError 区分：后者是确定的业务拒绝，重发没有意义。
type transientError struct {
	Status int
	Body   string
	Err    error
}

func (e *transientError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("139 transient error (http %d): %s", e.Status, e.Body)
	}
	if e.Err != nil {
		return fmt.Sprintf("139 transient error (http %d): %v", e.Status, e.Err)
	}
	return fmt.Sprintf("139 transient error (http %d)", e.Status)
}

func (e *transientError) Unwrap() error { return e.Err }

// sleepCtx 等待指定时长，ctx 取消时立即返回。
func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// backoffDelay 计算第 attempt 次重试的等待时长（attempt 从 1 开始）。
func backoffDelay(attempt int, base, maxDelay time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 5 {
		shift = 5
	}

	delay := base << shift
	if delay <= 0 || delay > maxDelay {
		return maxDelay
	}
	return delay
}

// isRetryableTransportErr 判断错误是否属于"重发可能成功"的瞬时故障。
// ctx 已结束时一律不重试：那是调用方放弃了本次上传，而不是网络抖动。
func isRetryableTransportErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil {
		return false
	}

	var transient *transientError
	if errors.As(err, &transient) {
		return true
	}

	// 网络层故障统一是 net.Error（含 DNS、连接被重置、客户端超时）
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}

	if errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	return false
}

// isFileOccupiedErr 判断错误是否由本地文件被其它进程占用引起。
//
// 跨平台按错误码判断而不是靠字符串匹配：Windows 上共享冲突/锁冲突/拒绝访问
// 会以 syscall.Errno 形式出现；类 Unix 上对应 EBUSY/EAGAIN/EACCES。
func isFileOccupiedErr(err error) bool {
	if err == nil {
		return false
	}

	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch uintptr(errno) {
		case 32, 33: // Windows ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
			return true
		case 5: // Windows ERROR_ACCESS_DENIED；类 Unix 上 5 是 EIO，不算占用
			if runtime.GOOS == "windows" {
				return true
			}
		case 11, 13, 16: // EAGAIN / EACCES / EBUSY
			if runtime.GOOS != "windows" {
				return true
			}
		}
	}

	return errors.Is(err, fs.ErrPermission)
}

// withTransportRetry 对瞬时故障做指数退避重试，fn 必须幂等。
func withTransportRetry(ctx context.Context, l logging.Logger, op string, fn func() error) error {
	return withTransportRetryParams(ctx, l, op, transportRetryTimes, transportRetryBase, transportRetryMax, fn)
}

// withTransportRetryParams 是 withTransportRetry 的可注入参数版本，供测试缩短等待。
func withTransportRetryParams(
	ctx context.Context,
	l logging.Logger,
	op string,
	times int,
	base, maxDelay time.Duration,
	fn func() error,
) error {
	var lastErr error

	for attempt := 0; attempt <= times; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return lastErr
			}
			return err
		}

		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		if !isRetryableTransportErr(ctx, lastErr) {
			return lastErr
		}
		if attempt == times {
			break
		}

		delay := backoffDelay(attempt+1, base, maxDelay)
		if l != nil {
			l.Warning("139: %s failed (attempt %d/%d), retrying in %s: %s",
				op, attempt+1, times+1, delay, lastErr)
		}

		if err := sleepCtx(ctx, delay); err != nil {
			return lastErr
		}
	}

	return lastErr
}

// openFileWithOccupiedRetry 打开本地文件，遇到占用时等待占用解除后重试。
//
// 中转上传会把请求体落到临时文件再读回，期间杀软扫描或索引器可能短暂持有该
// 文件；直接 os.Open 会拿到共享冲突。这里等待而不是立即失败。
func openFileWithOccupiedRetry(ctx context.Context, l logging.Logger, path string) (*os.File, error) {
	var lastErr error

	for round := 0; round <= occupiedWaitRounds; round++ {
		f, err := os.Open(path)
		if err == nil {
			return f, nil
		}
		lastErr = err

		if !isFileOccupiedErr(err) || round == occupiedWaitRounds {
			return nil, lastErr
		}

		delay := backoffDelay(round+1, occupiedBaseDelay, occupiedMaxDelay)
		if l != nil {
			l.Warning("139: local file %q is occupied, waiting %s before retry (%d/%d): %s",
				path, delay, round+1, occupiedWaitRounds, err)
		}

		if err := sleepCtx(ctx, delay); err != nil {
			return nil, lastErr
		}
	}

	return nil, lastErr
}
