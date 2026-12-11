package yun139

import (
	"bytes"
	"context"
	"crypto/aes"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

// 短信验证码登录。参数与加密细节取自 PC 客户端 mCloud 8.9.2 的 app.asar：
//   - out/renderer/api/apiServer.js：clientType/cpid/pintype 与请求体结构
//   - out/renderer/common/utils.js：解密密钥与模式
//
// 登录走 user-njs 主机，请求与响应外层都是明文 JSON；仅 thirdlogin 的 data
// 是 AES-128-ECB（PKCS7）密文，以 hex 字符串给出，需先用 loginAESKey 解密。
const (
	loginClientType = "656"              // Windows PC 客户端
	loginCpid       = "277"              // 与 clientType 配对
	loginPintypeSMS = "5"                // 短信验证码登录
	loginVersion    = "8.9.2.20261026"   // 客户端版本，随官方升级需同步
	loginAppChannel = "10200153"         // PC 端渠道号
	loginAESKey     = "qPqDw263XgFgL3u8" // AES-128 / ECB / PKCS7，密文为 hex
	loginTimeout    = 30 * time.Second

	// 滑块验证码：客户端常量密钥 + 固定 IV，答案由服务端加密下发（见 SliderCaptcha）。
	captchaAESKey = "CREATPUZZLE03F9A"
	captchaAESIV  = "E526E1F3F9765444"

	// 服务端要求先过滑块验证码时的业务码。
	captchaRequiredCode = "200059554"
)

// loginClientInfo 是 PC 客户端形态的设备信息头，登录阶段必带。
// loginDefaultDeviceID 是短信登录等无扫码环节时使用的合成设备标识。
const loginDefaultDeviceID = "CLOUDREVEYUN139-ENDIN"

// LoginResult 是短信登录成功后的账号信息。
type LoginResult struct {
	Token        string // 登录令牌，写入存储策略的 SecretKey
	UserDomainID string // 账号内部 ID，即 x-yun-uni / BucketName
	Account      string // 手机号
	AuthToken    string // PC 客户端另持的令牌，驱动不需要
	Raw          string // 解密后的原始 JSON，便于排查字段变化
}

// SendSMSCode 向手机号发送登录验证码。
//
// 首次请求常被风控要求先过滑块验证码（200059554）。此时本函数会自动取一次
// 滑块并提交答案，再重发验证码，无需人工拖动。
func SendSMSCode(ctx context.Context, phone string) error {
	if phone == "" {
		return fmt.Errorf("phone number is required")
	}

	body := map[string]any{
		"phoneNumber": phone,
		"random":      randomHex(16),
		"mode":        0,
		"reqType":     3,
		"clientType":  loginClientType,
	}

	_, err := postLogin(ctx, "/user/sms/getSmsCode", body, "")
	if err == nil {
		return nil
	}

	if !isCaptchaRequired(err) {
		return err
	}

	answer, err := SliderCaptcha(ctx, phone)
	if err != nil {
		return fmt.Errorf("滑块验证码处理失败: %w", err)
	}

	body["puzzleVerfycode"] = answer
	_, err = postLogin(ctx, "/user/sms/getSmsCode", body, "")
	return err
}

// isCaptchaRequired 判断错误是否为「需要先过滑块验证码」。
func isCaptchaRequired(err error) bool {
	apiErr, ok := err.(*apiError)
	return ok && apiErr.Code == captchaRequiredCode
}

// SliderCaptcha 取一次滑块验证码并返回可直接提交的 puzzleVerfycode。
//
// 关键点：服务端在 data.puzzleLeft 里用客户端常量密钥加密下发了正确偏移，
// 因此无需图像识别 —— 用 captchaAESKey 解密（IV 为密文前 16 字节）即得答案，
// 再用同一密钥与固定 IV 加密回传。
func SliderCaptcha(ctx context.Context, phone string) (string, error) {
	if phone == "" {
		return "", fmt.Errorf("phone number is required")
	}

	data, err := postLogin(ctx, "/user/verfycode", map[string]any{
		"account": phone,
		"type":    2, // 2 = 滑块
	}, "")
	if err != nil {
		return "", err
	}

	var payload struct {
		PuzzleLeft string `json:"puzzleLeft"`
	}
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		return "", fmt.Errorf("failed to decode captcha payload: %w", err)
	}
	if payload.PuzzleLeft == "" {
		return "", fmt.Errorf("captcha payload carries no puzzleLeft")
	}

	answer, err := decryptCaptchaHint(payload.PuzzleLeft)
	if err != nil {
		return "", err
	}

	return encryptCaptchaAnswer(answer)
}

// decryptCaptchaHint 解密 puzzleLeft（base64(IV||密文)），返回明文字符串。
func decryptCaptchaHint(hint string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(hint)
	if err != nil {
		return "", fmt.Errorf("captcha hint is not base64: %w", err)
	}
	if len(raw) <= aes.BlockSize || (len(raw)-aes.BlockSize)%aes.BlockSize != 0 {
		return "", fmt.Errorf("unexpected captcha hint length %d", len(raw))
	}

	block, err := aes.NewCipher([]byte(captchaAESKey))
	if err != nil {
		return "", err
	}

	iv := raw[:aes.BlockSize]
	ciphertext := raw[aes.BlockSize:]
	plain := make([]byte, len(ciphertext))
	prev := iv
	for offset := 0; offset < len(ciphertext); offset += aes.BlockSize {
		block.Decrypt(plain[offset:offset+aes.BlockSize], ciphertext[offset:offset+aes.BlockSize])
		for i := 0; i < aes.BlockSize; i++ {
			plain[offset+i] ^= prev[i]
		}
		prev = ciphertext[offset : offset+aes.BlockSize]
	}

	unpadded, err := pkcs7Unpad(plain)
	if err != nil {
		return "", err
	}

	return string(unpadded), nil
}

// encryptCaptchaAnswer 用固定 IV 加密答案，输出 base64(IV||密文)，与客户端一致。
func encryptCaptchaAnswer(answer string) (string, error) {
	block, err := aes.NewCipher([]byte(captchaAESKey))
	if err != nil {
		return "", err
	}

	iv := []byte(captchaAESIV)
	plain := pkcs7Pad([]byte(answer), aes.BlockSize)
	out := make([]byte, len(iv)+len(plain))
	copy(out, iv)

	prev := iv
	for offset := 0; offset < len(plain); offset += aes.BlockSize {
		chunk := make([]byte, aes.BlockSize)
		for i := 0; i < aes.BlockSize; i++ {
			chunk[i] = plain[offset+i] ^ prev[i]
		}
		block.Encrypt(out[len(iv)+offset:len(iv)+offset+aes.BlockSize], chunk)
		prev = out[len(iv)+offset : len(iv)+offset+aes.BlockSize]
	}

	return base64.StdEncoding.EncodeToString(out), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	return append(append([]byte{}, data...), bytes.Repeat([]byte{byte(padding)}, padding)...)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty plaintext")
	}

	padding := int(data[len(data)-1])
	if padding == 0 || padding > aes.BlockSize || padding > len(data) {
		return nil, fmt.Errorf("invalid pkcs7 padding %d", padding)
	}
	for _, b := range data[len(data)-padding:] {
		if int(b) != padding {
			return nil, fmt.Errorf("invalid pkcs7 padding bytes")
		}
	}

	return data[:len(data)-padding], nil
}

// SMSLogin 用短信验证码换取登录令牌。
func SMSLogin(ctx context.Context, phone, code string) (*LoginResult, error) {
	if phone == "" || code == "" {
		return nil, fmt.Errorf("phone number and sms code are required")
	}

	body := map[string]any{
		// 注意：短信/扫码登录用驼峰 clientType；账密登录才是全小写 clienttype。
		"clientType": loginClientType,
		"cpid":       loginCpid,
		"dycpwd":     code,
		"extInfo":    map[string]any{"ifOpenAccount": 1},
		"loginMode":  "0",
		"msisdn":     phone,
		"pintype":    loginPintypeSMS,
		"verType":    "2",
		"version":    loginVersion,
	}

	data, err := postLogin(ctx, "/user/thirdlogin", body, "")
	if err != nil {
		return nil, err
	}

	result, err := decodeLoginPayload(data)
	if err != nil {
		return nil, err
	}
	if result.Account == "" {
		result.Account = phone
	}

	return result, nil
}

// parseLoginPayload 从解密后的 JSON 中提取账号信息。
func parseLoginPayload(plain []byte) (*LoginResult, error) {
	var info map[string]any
	if err := json.Unmarshal(plain, &info); err != nil {
		// SECURITY: the decrypted payload contains the auth token. Never echo it
		// (or any part of it) into an error string, which is surfaced to the
		// admin UI and logs.
		return nil, fmt.Errorf("failed to decode login payload: %w (payload redacted, %d bytes)", err, len(plain))
	}

	result := &LoginResult{
		Token:        pickString(info, "token"),
		UserDomainID: pickString(info, "userDomainId", "userDomainID", "domainId", "uni"),
		Account:      pickString(info, "account", "phoneNumber", "msisdn", "userAccount"),
		AuthToken:    pickString(info, "authToken"),
		// SECURITY: Raw holds the full decrypted payload including the auth
		// token. It stays in memory for diagnostics only and is never serialized.
		Raw: string(plain),
	}

	if result.Token == "" {
		return nil, fmt.Errorf("login payload carries no token (keys: %s)", strings.Join(mapKeys(info), ","))
	}
	if result.UserDomainID == "" {
		return nil, fmt.Errorf("login payload carries no userDomainId (keys: %s)", strings.Join(mapKeys(info), ","))
	}

	return result, nil
}

// loginChannelCandidates 是登录后用于探测的渠道号，按 PC 端优先排序。
var loginChannelCandidates = []string{loginAppChannel, defaultChannel, "10000020"}

// DetectChannel 用新令牌逐一尝试候选渠道号，返回第一个能列出根目录的渠道。
//
// 令牌内嵌了签发渠道，云盘要求 x-yun-app-channel 与之匹配（不匹配返回 04000003），
// 因此登录后必须实测一次而不是假设。
func DetectChannel(ctx context.Context, phone, token, uni string, l logging.Logger) (string, error) {
	var lastErr error
	for _, channel := range loginChannelCandidates {
		client, err := NewClient("", phone, token, uni, channel, l)
		if err != nil {
			return "", err
		}

		if _, err := client.ListPage(ctx, rootFileID, nil); err != nil {
			lastErr = fmt.Errorf("channel %s: %w", channel, err)
			continue
		}

		return channel, nil
	}

	return "", fmt.Errorf("no known channel accepted the token: %w", lastErr)
}

// DecryptLoginPayload 解密 thirdlogin 返回的 data 字段。
// 输入是 hex 字符串，输出是 JSON 明文。
func DecryptLoginPayload(hexPayload string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexPayload))
	if err != nil {
		return nil, fmt.Errorf("login payload is not hex encoded: %w", err)
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("login payload length %d is not a multiple of %d", len(raw), aes.BlockSize)
	}

	block, err := aes.NewCipher([]byte(loginAESKey))
	if err != nil {
		return nil, fmt.Errorf("failed to init cipher: %w", err)
	}

	plain := make([]byte, len(raw))
	for offset := 0; offset < len(raw); offset += aes.BlockSize {
		block.Decrypt(plain[offset:offset+aes.BlockSize], raw[offset:offset+aes.BlockSize])
	}

	// PKCS7 去填充
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize || padding > len(plain) {
		return nil, fmt.Errorf("invalid pkcs7 padding %d", padding)
	}
	for _, b := range plain[len(plain)-padding:] {
		if int(b) != padding {
			return nil, fmt.Errorf("invalid pkcs7 padding bytes")
		}
	}

	return plain[:len(plain)-padding], nil
}

// postLogin 调用登录类接口（无需令牌），返回 data 字段的原始 JSON。
// deviceID 为空时使用合成的默认设备标识；扫码登录必须传入二维码里的 dID。
func postLogin(ctx context.Context, endpoint string, body any, deviceID string) (string, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("failed to marshal request: %w", err)
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, loginTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authBase+endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}
	for k, v := range loginHeaders(deviceID) {
		req.Header.Set(k, v)
	}

	resp, err := (&http.Client{Timeout: loginTimeout}).Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send request to %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response of %s: %w", endpoint, err)
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("failed to decode response of %s (http %d): %w", endpoint, resp.StatusCode, err)
	}
	if !env.Success {
		return "", &apiError{Code: env.Code, Message: env.Message}
	}

	return strings.Trim(string(env.Data), `"`), nil
}

// loginHeaders 返回登录类接口的公共请求头。登录阶段还没有令牌，故不带 Authorization。
//
// 这里用的是客户端「登录前」的旧版头集合（x-DeviceInfo / x-MM-Source /
// x-huawei-channelSrc / x-UserAgent），而不是登录后才启用的 x-yun-* 集合：
// 实测同一请求换成 x-yun-* 头只会得到 9999「登录失败」，换成旧版头才返回
// 200059541「未找到设备的二维码信息」这类有意义的业务码。
//
// deviceID 写入设备信息串：扫码登录按设备号下发授权结果，必须与二维码里的 dID 一致。
func loginHeaders(deviceID string) map[string]string {
	if deviceID == "" {
		deviceID = loginDefaultDeviceID
	}

	info := "||11|" + loginVersion + "|PC|QkYtMjAyMDAzMTAxNjQ3|" + deviceID + "|| Windows 10 (10.0)|1920X1040|Q2hpbmVzZSAoU2ltcGxpZmllZCk=|||"

	return map[string]string{
		"Content-Type":        "application/json;charset=utf-8",
		"x-yun-client-info":   info,
		"x-DeviceInfo":        info,
		"x-MM-Source":         "000",
		"x-huawei-channelSrc": loginAppChannel,
		"x-UserAgent":         "PC",
		"sec-ch-ua-platform":  "",
	}
}

// randomHex 生成 n 位小写十六进制随机串，用于短信接口的 random 参数。
func randomHex(n int) string {
	const hexChars = "0123456789abcdef"
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = hexChars[hexDigit()]
	}
	return string(buf)
}

// randomGUID32 生成 32 位大写十六进制串，等价 PC 客户端的 Utils.getGUID32()
// （UUID 的 MD5 大写十六进制），用于设备号与会话号。
func randomGUID32() string {
	return strings.ToUpper(randomHex(32))
}

// hexDigit 返回 0..15 的随机值，使用 crypto/rand 避免可预测的设备号。
func hexDigit() int {
	var b [1]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return rand.Intn(16)
	}
	return int(b[0] & 0x0f)
}

func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
