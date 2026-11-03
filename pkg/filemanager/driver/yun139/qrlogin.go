package yun139

import (
	"context"
	"fmt"
	"time"
)

// 扫码登录。比短信登录更适合自动化：无需短信配额，也不触发滑块验证码
// （实测短信通道会返回 200059554「请先获取滑块拼图验证码」）。
//
// 流程（取自 PC 客户端 app.asar: apiServer.js 的 createLoginQRcode / QRLogin）：
//  1. 本地生成 deviceId 与 sessionId（各 32 位大写十六进制）；
//  2. 把 https://yun.139.com/w/#/qrcLogin?dID=..&sID=..&cType=11&ver=.. 渲染成二维码；
//  3. 用户用 139 App 扫码并在手机上确认；
//  4. 轮询 /user/thirdlogin（pintype=21，dycpwd=sessionId），拿到即解密得到令牌。
const (
	qrPintype = "21" // 扫码登录

	qrPollTimeout = 3 * time.Minute
)

// qrExpiredCodes 是「二维码已失效」的业务码，命中后不必继续轮询。
//
// 其余业务码都按「还没完成」处理并继续等待，例如（实测）：
//   - 200059541 未找到设备的二维码信息：生成后尚未扫码
//   - 200059548 已扫码待确认
//   - 200059549 待手机端确认
//
// 只有明确表示失效/过期的码才终止，避免把正常等待误判成失败。
var qrExpiredCodes = map[string]struct{}{
	"-10062":    {},
	"200059542": {},
}

// qrPollInterval 是轮询间隔，声明为变量以便测试缩短。
var qrPollInterval = 2 * time.Second

// QRLoginSession 是一次扫码登录的上下文。
type QRLoginSession struct {
	DeviceID  string // 设备标识，二维码里的 dID
	SessionID string // 会话标识，二维码里的 sID，也是轮询用的 dycpwd
	URL       string // 二维码内容
}

// StartQRLogin 生成一次扫码登录会话，调用方负责把 URL 渲染成二维码。
func StartQRLogin() *QRLoginSession {
	// 与 PC 客户端一致：dID 是设备标识（同时作为 x-yun-device-id），
	// sID 是会话标识；两者都是 32 位大写十六进制，设备号带 -ENDIN 后缀。
	deviceID := randomGUID32() + "-ENDIN"
	sessionID := randomGUID32()

	return &QRLoginSession{
		DeviceID:  deviceID,
		SessionID: sessionID,
		URL: fmt.Sprintf("https://yun.139.com/w/#/qrcLogin?dID=%s&sID=%s&cType=11&ver=%s",
			deviceID, sessionID, loginVersion),
	}
}

// QRLoginObserver 接收每次轮询的服务端业务码，便于 CLI 输出扫码进度。
type QRLoginObserver func(code, message string)

// PollQRLogin 轮询扫码结果，直到用户确认、超时或 ctx 取消。
//
// 除「二维码已失效」外，其余业务码都视为尚未完成并继续等待。
// 请求必须带上二维码里的设备号，服务端按设备号下发授权结果。
func PollQRLogin(ctx context.Context, session *QRLoginSession) (*LoginResult, error) {
	return PollQRLoginWithObserver(ctx, session, nil)
}

// PollQRLoginWithObserver 同 PollQRLogin，但把每次轮询的业务码回调给观察者。
func PollQRLoginWithObserver(ctx context.Context, session *QRLoginSession, observer QRLoginObserver) (*LoginResult, error) {
	if session == nil || session.SessionID == "" {
		return nil, fmt.Errorf("empty qr session")
	}

	body := map[string]any{
		// 注意：扫码/短信登录用驼峰 clientType；账密登录才是全小写 clienttype。
		"clientType": loginClientType,
		"cpid":       loginCpid,
		"dycpwd":     session.SessionID,
		"extInfo":    map[string]any{"ifOpenAccount": 0},
		"loginMode":  "0",
		"msisdn":     "",
		"pintype":    qrPintype,
		"verType":    "2",
		"version":    loginVersion,
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, qrPollTimeout)
		defer cancel()
	}

	var lastErr error

	for {
		data, err := postLogin(ctx, "/user/thirdlogin", body, session.DeviceID)
		switch {
		case err == nil:
			return decodeLoginPayload(data)
		case isQRExpired(err):
			if observer != nil {
				if apiErr, ok := err.(*apiError); ok {
					observer(apiErr.Code, apiErr.Message)
				}
			}
			return nil, fmt.Errorf("二维码已失效，请重新生成: %w", err)
		default:
			// 未扫码、已扫码待确认等状态：继续等待
			lastErr = err
			if observer != nil {
				if apiErr, ok := err.(*apiError); ok {
					observer(apiErr.Code, apiErr.Message)
				} else {
					observer("", err.Error())
				}
			}
		}

		select {
		case <-ctx.Done():
			if lastErr != nil {
				return nil, fmt.Errorf("二维码登录等待超时，最后一次响应: %w", lastErr)
			}
			return nil, fmt.Errorf("二维码登录等待超时，请重新生成二维码: %w", ctx.Err())
		case <-time.After(qrPollInterval):
		}
	}
}

// isQRExpired 判断是否属于「二维码已失效」这类无需继续等待的错误。
func isQRExpired(err error) bool {
	apiErr, ok := err.(*apiError)
	if !ok {
		return false
	}

	_, expired := qrExpiredCodes[apiErr.Code]
	return expired
}

// decodeLoginPayload 解密 thirdlogin 的 data 并提取账号信息。
func decodeLoginPayload(data string) (*LoginResult, error) {
	plain, err := DecryptLoginPayload(data)
	if err != nil {
		return nil, err
	}

	return parseLoginPayload(plain)
}
