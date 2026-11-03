package yun139

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// TestParseTokenExpiry 校验令牌到期时间解析。
func TestParseTokenExpiry(t *testing.T) {
	// 真实形态：<随机串>|1|RCS|<毫秒时间戳>|<blob>
	exp := time.Date(2026, 12, 3, 18, 52, 46, 463e6, time.Local)
	token := "kUWd048U|1|RCS|1796295166463|B_zh58.aPytS1sp"

	got := parseTokenExpiry(token)
	want := time.UnixMilli(1796295166463)
	if !got.Equal(want) {
		t.Fatalf("unexpected expiry: got %s, want %s", got, want)
	}
	if got.Year() != exp.Year() {
		t.Fatalf("unexpected year: got %d", got.Year())
	}

	// 无法解析的形态应返回零值而不是 panic
	for _, bad := range []string{"", "abc", "a|b", "a|b|c|notanumber|x", "a|b|c|0|x", "a|b|c|123|x"} {
		if v := parseTokenExpiry(bad); !v.IsZero() {
			t.Fatalf("token %q should not yield expiry, got %s", bad, v)
		}
	}
}

// TestCheckExpiry 校验过期令牌会返回明确错误，未过期不报错。
func TestCheckExpiry(t *testing.T) {
	logger := logging.NewConsoleLogger(logging.LevelWarning)
	base := &Client{l: logger, auth: "x", uni: "1", base: defaultAPIBase, channel: defaultChannel}

	// 已过期
	expired := *base
	expired.expiresAt = time.Now().Add(-time.Hour)
	err := expired.checkExpiry()
	if err == nil {
		t.Fatal("expired token should return an error")
	}
	if !strings.Contains(err.Error(), "过期") {
		t.Fatalf("error message should mention expiry, got: %s", err)
	}

	// 未过期
	valid := *base
	valid.expiresAt = time.Now().Add(24 * time.Hour)
	if err := valid.checkExpiry(); err != nil {
		t.Fatalf("valid token should not error, got: %s", err)
	}

	// 无法解析到期时间时不做拦截，交由服务端判定
	unknown := *base
	if err := unknown.checkExpiry(); err != nil {
		t.Fatalf("unknown expiry should not block, got: %s", err)
	}
}

// TestShouldRefreshToken 校验续期决策：临期才刷新，充足与不可解析时跳过。
func TestShouldRefreshToken(t *testing.T) {
	now := time.Now()
	mk := func(d time.Duration) string {
		return "x|1|RCS|" + strconv.FormatInt(now.Add(d).UnixMilli(), 10) + "|blob"
	}

	if !shouldRefreshToken(mk(1*24*time.Hour), now) {
		t.Fatal("token expiring in 1 day should be refreshed")
	}
	if !shouldRefreshToken(mk(-time.Hour), now) {
		t.Fatal("expired token should be attempted (server decides)")
	}
	if shouldRefreshToken(mk(29*24*time.Hour), now) {
		t.Fatal("token with 29 days left should be skipped")
	}
	if shouldRefreshToken("not-a-token", now) {
		t.Fatal("unparsable token should be skipped")
	}
}

// TestClientSetToken 校验续期后替换令牌会同时刷新认证头与到期时间。
func TestClientSetToken(t *testing.T) {
	logger := logging.NewConsoleLogger(logging.LevelWarning)
	now := time.Now()
	tokenA := mkToken(now.Add(25 * 24 * time.Hour))
	tokenB := mkToken(now.Add(30 * 24 * time.Hour))

	client, err := NewClient("", "13300000000", tokenA, "uni", "", logger)
	if err != nil {
		t.Fatalf("failed to create client: %s", err)
	}

	wantA := "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile:13300000000:"+tokenA))
	if client.auth != wantA {
		t.Fatalf("unexpected initial auth header: %s", client.auth)
	}
	if client.CurrentToken() != tokenA {
		t.Fatalf("unexpected initial token: %s", client.CurrentToken())
	}

	client.SetToken(tokenB)

	wantB := "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile:13300000000:"+tokenB))
	if client.auth != wantB {
		t.Fatalf("auth header not refreshed: %s", client.auth)
	}
	if client.CurrentToken() != tokenB {
		t.Fatalf("token not replaced: %s", client.CurrentToken())
	}
	if !client.expiresAt.Equal(parseTokenExpiry(tokenB)) {
		t.Fatalf("expiry not refreshed: %s", client.expiresAt)
	}
	if shouldRefreshToken(client.CurrentToken(), now) {
		t.Fatal("refreshed token should not trigger another refresh")
	}
}

// TestEnsureFreshToken 校验驱动入口的同步续期决策：
// 有效期充足时完全不触网；临期但缺少依赖时降级为告警，不阻断业务。
func TestEnsureFreshToken(t *testing.T) {
	logger := logging.NewConsoleLogger(logging.LevelWarning)
	now := time.Now()

	newDriver := func(token string) *Driver {
		client, err := NewClient("", "13300000000", token, "uni", "", logger)
		if err != nil {
			t.Fatalf("failed to create client: %s", err)
		}
		return &Driver{policy: &ent.StoragePolicy{ID: 424242}, client: client, l: logger}
	}

	// 剩余 25 天：高于阈值，直接放行
	fresh := newDriver(mkToken(now.Add(25 * 24 * time.Hour)))
	before := fresh.client.CurrentToken()
	if err := fresh.ensureFreshToken(context.Background()); err != nil {
		t.Fatalf("fresh token should pass: %s", err)
	}
	if fresh.client.CurrentToken() != before {
		t.Fatal("fresh token should not be rotated")
	}

	// 剩余 1 天但上下文里没有依赖：续期失败只记日志，请求继续
	near := newDriver(mkToken(now.Add(24 * time.Hour)))
	nearBefore := near.client.CurrentToken()
	if err := near.ensureFreshToken(context.Background()); err != nil {
		t.Fatalf("refresh failure should not block the request: %s", err)
	}
	if near.client.CurrentToken() != nearBefore {
		t.Fatal("token should stay unchanged when refresh is impossible")
	}

	// 已过期：仍然返回可读错误
	expired := newDriver(mkToken(now.Add(-time.Hour)))
	if err := expired.ensureFreshToken(context.Background()); err == nil {
		t.Fatal("expired token should return an error")
	}

	// 缺少依赖时续期本身应报错，便于上层记录原因
	if _, err := near.refreshTokenAtEntry(context.Background()); err == nil {
		t.Fatal("refresh without dependency should fail")
	}
}

// TestRefreshThrottle 校验进程内续期节流，避免回写失败时每个请求都轮换令牌。
func TestRefreshThrottle(t *testing.T) {
	const policyID = 999001
	if recentlyRefreshed(policyID) {
		t.Fatal("policy should not be marked as refreshed yet")
	}

	markRefreshed(policyID)
	if !recentlyRefreshed(policyID) {
		t.Fatal("policy should be marked as refreshed")
	}

	if lock := policyRefreshLock(policyID); lock != policyRefreshLock(policyID) {
		t.Fatal("policy lock should be stable per policy id")
	}
}

// mkToken 构造形如真实令牌、给定到期时间的测试令牌。
func mkToken(expiry time.Time) string {
	return "kUWd048U|1|RCS|" + strconv.FormatInt(expiry.UnixMilli(), 10) + "|B_zh58.aPytS1sp"
}

// fakeTokenStore 是入口续期用到的持久化替身。
type fakeTokenStore struct {
	secret   string
	saved    string
	loadErr  error
	saveErr  error
	loadCall int
}

func (f *fakeTokenStore) GetPolicyByID(_ context.Context, id int) (*ent.StoragePolicy, error) {
	f.loadCall++
	if f.loadErr != nil {
		return nil, f.loadErr
	}
	return &ent.StoragePolicy{ID: id, SecretKey: f.secret}, nil
}

func (f *fakeTokenStore) UpdateSecretKey(_ context.Context, _ *ent.StoragePolicy, secret string) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = secret
	f.secret = secret
	return nil
}

// TestEnsureFreshTokenRotates 校验入口续期的完整链路：
// 临期 → 请求续期接口 → 回写策略 → 本进程内立即改用新令牌 → 后续请求不再重复。
func TestEnsureFreshTokenRotates(t *testing.T) {
	logger := logging.NewConsoleLogger(logging.LevelWarning)
	now := time.Now()
	nearToken := mkToken(now.Add(10 * 24 * time.Hour))
	newToken := mkToken(now.Add(30 * 24 * time.Hour))

	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.URL.Path != "/user/auth/refreshToken" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		fmt.Fprintf(w, `{"success":true,"code":"0000","data":{"token":%q,"expireTime":2592000}}`, newToken)
	}))
	defer server.Close()

	oldBase := authBase
	authBase = server.URL
	defer func() { authBase = oldBase }()

	client, err := NewClient("", "13300000000", nearToken, "uni", "", logger)
	if err != nil {
		t.Fatalf("failed to create client: %s", err)
	}

	policy := &ent.StoragePolicy{ID: 1001, AccessKey: "13300000000", SecretKey: nearToken, BucketName: "uni"}
	store := &fakeTokenStore{secret: nearToken}
	driver := &Driver{policy: policy, client: client, l: logger, store: store}

	if err := driver.ensureFreshToken(context.Background()); err != nil {
		t.Fatalf("entry refresh failed: %s", err)
	}
	if driver.client.CurrentToken() != newToken {
		t.Fatalf("client token not rotated: %s", driver.client.CurrentToken())
	}
	if store.saved != newToken {
		t.Fatalf("new token not persisted, got %q", store.saved)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected exactly 1 refresh request, got %d", got)
	}

	// 第二次进入：剩余 30 天，不应再触网
	if err := driver.ensureFreshToken(context.Background()); err != nil {
		t.Fatalf("second entry check failed: %s", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("refresh should be skipped, got %d requests", got)
	}
}

// TestEnsureFreshTokenAdoptsRotated 校验入口续期会先读库：
// 若其它请求/定时任务已经轮换过令牌，直接采用库里的新令牌，不重复续期。
func TestEnsureFreshTokenAdoptsRotated(t *testing.T) {
	logger := logging.NewConsoleLogger(logging.LevelWarning)
	now := time.Now()
	nearToken := mkToken(now.Add(10 * 24 * time.Hour))
	rotated := mkToken(now.Add(30 * 24 * time.Hour))

	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		t.Error("refresh endpoint should not be called when DB already holds a fresh token")
	}))
	defer server.Close()

	oldBase := authBase
	authBase = server.URL
	defer func() { authBase = oldBase }()

	client, err := NewClient("", "13300000000", nearToken, "uni", "", logger)
	if err != nil {
		t.Fatalf("failed to create client: %s", err)
	}

	policy := &ent.StoragePolicy{ID: 1002, AccessKey: "13300000000", SecretKey: nearToken, BucketName: "uni"}
	driver := &Driver{policy: policy, client: client, l: logger, store: &fakeTokenStore{secret: rotated}}

	if err := driver.ensureFreshToken(context.Background()); err != nil {
		t.Fatalf("entry check failed: %s", err)
	}
	if driver.client.CurrentToken() != rotated {
		t.Fatalf("should adopt the rotated token, got %s", driver.client.CurrentToken())
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("no refresh request expected")
	}
}

// TestIntegrationRefreshToken 验证登录令牌可被明文刷新，且新令牌的到期时间被重置。
//
// 该测试会真实轮换令牌，因此默认跳过，只在显式设置 YUN139_REFRESH=1 时运行。
// 运行后请把打印出的新令牌回写到 YUN139_TOKEN / 存储策略，保持后续可用。
func TestIntegrationRefreshToken(t *testing.T) {
	if os.Getenv("YUN139_REFRESH") != "1" {
		t.Skip("set YUN139_REFRESH=1 to refresh the live token")
	}

	phone := os.Getenv("YUN139_PHONE")
	token := os.Getenv("YUN139_TOKEN")
	uni := os.Getenv("YUN139_UNI")
	if phone == "" || token == "" || uni == "" {
		t.Fatal("YUN139_PHONE/YUN139_TOKEN/YUN139_UNI are required")
	}

	client, err := NewClient(os.Getenv("YUN139_SERVER"), phone, token, uni, os.Getenv("YUN139_CHANNEL"),
		logging.NewConsoleLogger(logging.LevelWarning))
	if err != nil {
		t.Fatalf("failed to create client: %s", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	before := parseTokenExpiry(token)
	refreshed, err := client.RefreshToken(ctx)
	if err != nil {
		t.Fatalf("refresh failed: %s", err)
	}

	after := parseTokenExpiry(refreshed)
	if !after.After(before) {
		t.Fatalf("refreshed token expiry %s is not later than %s", after, before)
	}
	if after.Sub(time.Now()) < 25*24*time.Hour {
		t.Fatalf("refreshed token should be valid for about 30 days, got %s", after)
	}

	t.Logf("new token (update YUN139_TOKEN): %s", refreshed)
	t.Logf("valid until %s", after.Format("2006-01-02 15:04"))
}
