// yun139-login 登录中国移动云盘(139)，取回驱动所需的手机号 / 令牌 /
// 账号内部 ID / 渠道号，并可写回 Cloudreve 的存储策略。
//
// 用途：替代「浏览器抓包取令牌」。令牌彻底过期（停机超过 30 天）时，
// 驱动的定时续期无法恢复，用本工具重新登录即可。
//
// 两种登录方式：
//
//	扫码（推荐，无需短信、不触发滑块验证码）：
//	  go run ./contrib/yun139-login -qr -db data/cloudreve.db -policy-id 2
//
//	短信验证码：
//	  go run ./contrib/yun139-login -phone 13800000000 -db data/cloudreve.db -policy-id 2
package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"image/png"
	"os"
	"strings"
	"time"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	_ "modernc.org/sqlite"

	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/driver/yun139"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
)

func main() {
	var (
		phone    = flag.String("phone", "", "手机号；短信登录必填，扫码登录可留空")
		code     = flag.String("code", "", "短信验证码；留空则先发送验证码再交互输入")
		useQR    = flag.Bool("qr", false, "用 139 App 扫码登录（推荐）")
		qrFile   = flag.String("qr-file", "yun139-qr.png", "扫码登录时二维码图片的输出路径")
		timeout  = flag.Duration("qr-timeout", 3*time.Minute, "扫码等待时长")
		dbPath   = flag.String("db", "", "cloudreve.db 路径；给出时把结果写回存储策略")
		policyID = flag.Int("policy-id", 2, "要更新的存储策略 ID")
		jsonOut  = flag.Bool("json", false, "只输出 JSON 结果，便于脚本消费")
		sendOnly = flag.Bool("send-only", false, "只发送短信验证码然后退出（配合 -code 分两步执行）")
	)
	flag.Parse()

	if !*useQR && *phone == "" {
		fail("短信登录必须用 -phone 指定手机号；扫码登录请加 -qr")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout+2*time.Minute)
	defer cancel()

	if *sendOnly {
		if err := yun139.SendSMSCode(ctx, *phone); err != nil {
			fail("发送验证码失败: %v", err)
		}
		fmt.Printf("验证码已发送至 %s。下一步：加 -code <验证码> 重跑本命令完成登录。\n", *phone)
		return
	}

	var (
		result *yun139.LoginResult
		err    error
	)

	if *useQR {
		result, err = loginByQR(ctx, *qrFile, *timeout)
	} else {
		result, err = loginBySMS(ctx, *phone, *code)
	}
	if err != nil {
		fail("登录失败: %v", err)
	}

	account := result.Account
	if account == "" {
		account = *phone
	}
	if account == "" {
		fail("登录结果里没有手机号，请用 -phone 指定")
	}

	logger := logging.NewConsoleLogger(logging.LevelWarning)
	channel, err := yun139.DetectChannel(ctx, account, result.Token, result.UserDomainID, logger)
	if err != nil {
		fail("登录成功但令牌不可用（可能被风控或渠道未知）: %v", err)
	}

	out := map[string]any{
		"phone":          account,
		"token":          result.Token,
		"user_domain_id": result.UserDomainID,
		"channel":        channel,
	}
	if *jsonOut {
		encoded, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(encoded))
	} else {
		fmt.Println()
		fmt.Println("登录成功：")
		fmt.Printf("  AccessKey(手机号)      : %s\n", account)
		// The token is a bearer credential: print only a short prefix so the
		// output can still be matched against a policy, and warn about it.
		fmt.Printf("  SecretKey(令牌)        : %s... (已截断，完整值仅写入存储策略)\n", maskSecret(result.Token))
		fmt.Printf("  BucketName(账号内部 ID): %s\n", result.UserDomainID)
		fmt.Printf("  yun_channel(渠道号)    : %s\n", channel)
	}

	if *dbPath != "" {
		if err := updatePolicy(*dbPath, *policyID, account, result.Token, result.UserDomainID, channel); err != nil {
			fail("写回存储策略失败: %v", err)
		}
		fmt.Printf("\n已写入存储策略 id=%d（%s）；请重启 Cloudreve 使策略缓存失效。\n", *policyID, *dbPath)
	}
}

// loginByQR 生成二维码、落盘，然后等待用户用 App 扫码确认。
func loginByQR(ctx context.Context, qrFile string, timeout time.Duration) (*yun139.LoginResult, error) {
	session := yun139.StartQRLogin()

	if err := writeQRImage(session.URL, qrFile); err != nil {
		return nil, fmt.Errorf("生成二维码失败: %w", err)
	}

	fmt.Println("请用「中国移动云盘」App 扫码并在手机上确认：")
	fmt.Printf("  二维码图片: %s\n", qrFile)
	fmt.Printf("  二维码内容: %s\n", session.URL)
	fmt.Printf("  等待扫码中，最长 %s ...\n", timeout)

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 码变化时打一行，便于判断是「未扫码」还是别的状态
	var lastCode string
	return yun139.PollQRLoginWithObserver(pollCtx, session, func(code, message string) {
		if code == lastCode {
			return
		}
		lastCode = code
		fmt.Printf("  [轮询] code=%s message=%s\n", code, message)
	})
}

// loginBySMS 发送短信验证码并登录。服务器可能要求滑块验证码（200059554），
// 此时请改用 -qr 扫码登录。
func loginBySMS(ctx context.Context, phone, code string) (*yun139.LoginResult, error) {
	codeValue := code
	if codeValue == "" {
		if err := yun139.SendSMSCode(ctx, phone); err != nil {
			return nil, fmt.Errorf("发送验证码失败: %w", err)
		}
		fmt.Printf("验证码已发送至 %s，请输入：", phone)
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("读取验证码失败: %w", err)
		}
		codeValue = strings.TrimSpace(line)
	}

	return yun139.SMSLogin(ctx, phone, codeValue)
}

// writeQRImage 把二维码内容渲染成 PNG，供手机扫描。
func writeQRImage(content, path string) error {
	code, err := qr.Encode(content, qr.M, qr.Auto)
	if err != nil {
		return err
	}

	scaled, err := barcode.Scale(code, 360, 360)
	if err != nil {
		return err
	}

	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()

	return png.Encode(out, scaled)
}

// updatePolicy 把登录结果写回存储策略；settings 里的其它字段原样保留。
func updatePolicy(dbPath string, policyID int, phone, token, uni, channel string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer db.Close()

	var (
		policyType string
		settings   sql.NullString
	)
	err = db.QueryRow("SELECT type, settings FROM storage_policies WHERE id = ?", policyID).Scan(&policyType, &settings)
	if err != nil {
		return fmt.Errorf("read policy %d: %w", policyID, err)
	}
	if policyType != "yun139" {
		return fmt.Errorf("policy %d is %q, not yun139", policyID, policyType)
	}

	settingsMap := map[string]any{}
	if settings.Valid && settings.String != "" {
		if err := json.Unmarshal([]byte(settings.String), &settingsMap); err != nil {
			return fmt.Errorf("decode existing settings: %w", err)
		}
	}
	settingsMap["yun_channel"] = channel

	encoded, err := json.Marshal(settingsMap)
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}

	_, err = db.Exec(
		"UPDATE storage_policies SET access_key = ?, secret_key = ?, bucket_name = ?, settings = ? WHERE id = ?",
		phone, token, uni, string(encoded), policyID,
	)
	if err != nil {
		return fmt.Errorf("update policy: %w", err)
	}

	return nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// maskSecret returns a short, non-reversible prefix of a credential for display.
func maskSecret(secret string) string {
	const keep = 4
	if len(secret) <= keep {
		return "****"
	}

	return secret[:keep]
}
