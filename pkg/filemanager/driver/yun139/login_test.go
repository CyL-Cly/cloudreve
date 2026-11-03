package yun139

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// encryptECB 用与线上相同的密钥做 AES-128-ECB/PKCS7 加密，供解密测试构造密文。
func encryptECB(t *testing.T, plain, key []byte) []byte {
	t.Helper()

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("failed to init cipher: %s", err)
	}

	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append([]byte{}, plain...)
	buf = append(buf, bytes.Repeat([]byte{byte(pad)}, pad)...)

	out := make([]byte, len(buf))
	for i := 0; i < len(buf); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], buf[i:i+aes.BlockSize])
	}

	return out
}

// TestDecryptLoginPayload 校验登录响应解密（hex → AES-128-ECB → PKCS7）。
func TestDecryptLoginPayload(t *testing.T) {
	plain := []byte(`{"token":"t|1|RCS|1796303932234|x","userDomainId":"1039977608618405191","authToken":"a"}`)
	ciphertext := encryptECB(t, plain, []byte(loginAESKey))

	got, err := DecryptLoginPayload(hex.EncodeToString(ciphertext))
	if err != nil {
		t.Fatalf("decrypt failed: %s", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("unexpected plaintext: %s", got)
	}

	// 非法输入必须报错而不是 panic
	for _, bad := range []string{"", "zz", "0011", hex.EncodeToString(plain[:len(plain)-1])} {
		if _, err := DecryptLoginPayload(bad); err == nil {
			t.Fatalf("payload %q should fail", bad)
		}
	}
}

// TestSMSLoginFlow 用本地假服务校验发码与登录的请求体，并验证登录结果解析。
func TestSMSLoginFlow(t *testing.T) {
	var (
		smsBody   map[string]any
		loginBody map[string]any
	)

	payload, err := json.Marshal(map[string]any{
		"token":        "abc|1|RCS|1796303932234|x",
		"userDomainId": "1039977608618405191",
		"account":      "13337121250",
		"authToken":    "auth-token",
	})
	if err != nil {
		t.Fatalf("marshal fixture: %s", err)
	}
	encrypted := hex.EncodeToString(encryptECB(t, payload, []byte(loginAESKey)))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)

		switch r.URL.Path {
		case "/user/sms/getSmsCode":
			smsBody = body
			if r.Header.Get("x-huawei-channelSrc") == "" {
				t.Error("sms request missing login-time channel header")
			}
			if r.Header.Get("x-MM-Source") == "" {
				t.Error("sms request missing x-MM-Source")
			}
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","message":"ok","data":null}`))
		case "/user/thirdlogin":
			loginBody = body
			resp := map[string]any{"success": true, "code": "0000", "message": "ok", "data": encrypted}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	original := authBase
	authBase = srv.URL
	defer func() { authBase = original }()

	ctx := context.Background()

	if err := SendSMSCode(ctx, "13337121250"); err != nil {
		t.Fatalf("send sms failed: %s", err)
	}
	if smsBody["phoneNumber"] != "13337121250" || smsBody["clientType"] != loginClientType {
		t.Fatalf("unexpected sms body: %+v", smsBody)
	}
	if smsBody["reqType"] != float64(3) || smsBody["mode"] != float64(0) {
		t.Fatalf("unexpected sms body: %+v", smsBody)
	}

	result, err := SMSLogin(ctx, "13337121250", "123456")
	if err != nil {
		t.Fatalf("login failed: %s", err)
	}
	if loginBody["dycpwd"] != "123456" || loginBody["pintype"] != loginPintypeSMS {
		t.Fatalf("unexpected login body: %+v", loginBody)
	}
	if loginBody["clientType"] != loginClientType || loginBody["cpid"] != loginCpid {
		t.Fatalf("unexpected login body: %+v", loginBody)
	}

	if result.Token != "abc|1|RCS|1796303932234|x" {
		t.Fatalf("unexpected token: %s", result.Token)
	}
	if result.UserDomainID != "1039977608618405191" {
		t.Fatalf("unexpected uni: %s", result.UserDomainID)
	}
	if result.Account != "13337121250" || result.AuthToken != "auth-token" {
		t.Fatalf("unexpected account/authToken: %s / %s", result.Account, result.AuthToken)
	}
}

// TestSMSLoginWithoutUni 缺少 userDomainId 时必须明确报错，而不是带空值继续。
func TestSMSLoginWithoutUni(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"token": "abc|1|RCS|1796303932234|x"})
	encrypted := hex.EncodeToString(encryptECB(t, payload, []byte(loginAESKey)))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{"success": true, "code": "0000", "data": encrypted}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	original := authBase
	authBase = srv.URL
	defer func() { authBase = original }()

	_, err := SMSLogin(context.Background(), "13337121250", "123456")
	if err == nil || !strings.Contains(err.Error(), "userDomainId") {
		t.Fatalf("expected userDomainId error, got: %v", err)
	}
}

// TestSMSLoginAPIError 服务端返回业务错误时应透出 code/message。
func TestSMSLoginAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":false,"code":"9441","message":"验证码不正确","data":null}`))
	}))
	defer srv.Close()

	original := authBase
	authBase = srv.URL
	defer func() { authBase = original }()

	_, err := SMSLogin(context.Background(), "13337121250", "000000")
	if err == nil || !strings.Contains(err.Error(), "9441") {
		t.Fatalf("expected api error with code 9441, got: %v", err)
	}
}

// TestCaptchaRoundTrip 校验滑块答案的加密/解密互逆（服务端就是这么下发的）。
func TestCaptchaRoundTrip(t *testing.T) {
	for _, answer := range []string{"0", "251", "386", "680"} {
		payload, err := encryptCaptchaAnswer(answer)
		if err != nil {
			t.Fatalf("encrypt %q failed: %s", answer, err)
		}

		got, err := decryptCaptchaHint(payload)
		if err != nil {
			t.Fatalf("decrypt %q failed: %s", answer, err)
		}
		if got != answer {
			t.Fatalf("round trip mismatch: got %q want %q", got, answer)
		}
	}

	if _, err := decryptCaptchaHint("not-base64"); err == nil {
		t.Fatal("invalid base64 should fail")
	}
	if _, err := decryptCaptchaHint("AAAA"); err == nil {
		t.Fatal("short payload should fail")
	}
}

// TestSendSMSCodeWithCaptcha 校验命中 200059554 时自动解滑块并带 puzzleVerfycode 重发。
func TestSendSMSCodeWithCaptcha(t *testing.T) {
	const answer = "251"

	hint, err := encryptCaptchaAnswer(answer)
	if err != nil {
		t.Fatalf("build hint: %s", err)
	}

	var (
		smsCalls   int32
		gotPayload string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		switch r.URL.Path {
		case "/user/verfycode":
			resp := map[string]any{
				"success": true,
				"code":    "0000",
				"data":    map[string]any{"puzzleLeft": hint, "picWidth": "680", "puzzleWidth": "96"},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/user/sms/getSmsCode":
			if atomic.AddInt32(&smsCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"success":false,"code":"200059554","message":"need captcha","data":null}`))
				return
			}
			gotPayload, _ = body["puzzleVerfycode"].(string)
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","message":"ok","data":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	original := authBase
	authBase = srv.URL
	defer func() { authBase = original }()

	if err := SendSMSCode(context.Background(), "13337121250"); err != nil {
		t.Fatalf("send sms failed: %s", err)
	}
	if atomic.LoadInt32(&smsCalls) != 2 {
		t.Fatalf("expected 2 sms attempts, got %d", smsCalls)
	}
	if gotPayload == "" {
		t.Fatal("retry should carry puzzleVerfycode")
	}

	decoded, err := decryptCaptchaHint(gotPayload)
	if err != nil {
		t.Fatalf("submitted captcha payload is invalid: %s", err)
	}
	if decoded != answer {
		t.Fatalf("submitted answer %q, want %q", decoded, answer)
	}
}
