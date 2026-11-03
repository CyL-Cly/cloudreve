package yun139

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testQRSession() *QRLoginSession {
	return &QRLoginSession{
		DeviceID:  "0123456789abcdef0123456789abcdef-ENDIN",
		SessionID: "0123456789abcdef0123456789abcdef",
	}
}

// TestStartQRLogin 校验二维码内容形态：dID 带 -ENDIN 后缀，sID 为 32 位十六进制，cType=11。
func TestStartQRLogin(t *testing.T) {
	session := StartQRLogin()

	hex32 := regexp.MustCompile(`^[0-9A-F]{32}$`)
	if !strings.HasSuffix(session.DeviceID, "-ENDIN") {
		t.Fatalf("device id should end with -ENDIN, got %q", session.DeviceID)
	}
	if !hex32.MatchString(strings.TrimSuffix(session.DeviceID, "-ENDIN")) {
		t.Fatalf("device id body should be 32 hex chars, got %q", session.DeviceID)
	}
	if !hex32.MatchString(session.SessionID) {
		t.Fatalf("session id should be 32 hex chars, got %q", session.SessionID)
	}

	for _, want := range []string{
		"https://yun.139.com/w/#/qrcLogin",
		"dID=" + session.DeviceID,
		"sID=" + session.SessionID,
		"cType=11",
		"ver=" + loginVersion,
	} {
		if !strings.Contains(session.URL, want) {
			t.Fatalf("qr url missing %q: %s", want, session.URL)
		}
	}

	other := StartQRLogin()
	if other.SessionID == session.SessionID || other.DeviceID == session.DeviceID {
		t.Fatal("each session must have a unique id")
	}
}

// TestPollQRLogin 模拟「连续未确认 → 确认成功」，并校验请求携带二维码里的设备号。
func TestPollQRLogin(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"token":        "qr|1|RCS|1796303932234|y",
		"userDomainId": "1039977608618405191",
		"account":      "13337121250",
	})
	if err != nil {
		t.Fatalf("marshal fixture: %s", err)
	}
	encrypted := hex.EncodeToString(encryptECB(t, payload, []byte(loginAESKey)))

	session := testQRSession()
	var (
		calls       int32
		lastPintype string
		lastDevice  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastPintype, _ = body["pintype"].(string)
		// 设备号在登录阶段的 x-DeviceInfo / x-yun-client-info 里，不在 x-yun-device-id
		lastDevice = r.Header.Get("x-DeviceInfo")

		if atomic.AddInt32(&calls, 1) < 3 {
			_, _ = w.Write([]byte(`{"success":false,"code":"9999","message":"login pending","data":null}`))
			return
		}

		resp := map[string]any{"success": true, "code": "0000", "message": "ok", "data": encrypted}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	originalBase, originalInterval := authBase, qrPollInterval
	authBase = srv.URL
	qrPollInterval = time.Millisecond
	defer func() {
		authBase = originalBase
		qrPollInterval = originalInterval
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := PollQRLogin(ctx, session)
	if err != nil {
		t.Fatalf("poll failed: %s", err)
	}
	if result.Token != "qr|1|RCS|1796303932234|y" || result.UserDomainID != "1039977608618405191" {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if lastPintype != qrPintype {
		t.Fatalf("poll should use pintype %s, got %s", qrPintype, lastPintype)
	}
	// 服务端按设备号下发授权结果，必须与二维码里的 dID 一致
	if !strings.Contains(lastDevice, session.DeviceID) {
		t.Fatalf("poll must send qr device id %q inside device info, got %q", session.DeviceID, lastDevice)
	}
	if atomic.LoadInt32(&calls) < 3 {
		t.Fatalf("expected at least 3 polls, got %d", calls)
	}
}

// TestPollQRLoginTimeout 用户始终不确认时应在 ctx 结束后返回超时错误。
func TestPollQRLoginTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":false,"code":"9999","message":"login pending","data":null}`))
	}))
	defer srv.Close()

	originalBase, originalInterval := authBase, qrPollInterval
	authBase = srv.URL
	qrPollInterval = time.Millisecond
	defer func() {
		authBase = originalBase
		qrPollInterval = originalInterval
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	if _, err := PollQRLogin(ctx, testQRSession()); err == nil {
		t.Fatal("expected timeout error")
	}
}

// TestPollQRLoginExpired 二维码失效的错误码应立即返回，不再重试。
func TestPollQRLoginExpired(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = w.Write([]byte(`{"success":false,"code":"200059542","message":"qr expired","data":null}`))
	}))
	defer srv.Close()

	originalBase, originalInterval := authBase, qrPollInterval
	authBase = srv.URL
	qrPollInterval = time.Millisecond
	defer func() {
		authBase = originalBase
		qrPollInterval = originalInterval
	}()

	_, err := PollQRLogin(context.Background(), testQRSession())
	if err == nil || !strings.Contains(err.Error(), "200059542") {
		t.Fatalf("expected qr expired error, got: %v", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expired qr must not be retried, got %d calls", calls)
	}
}
