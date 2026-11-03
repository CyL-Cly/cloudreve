package admin

import (
	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/driver/yun139"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/gin-gonic/gin"
)

type (
	// Yun139SendCodeService 向手机号发送登录验证码（用于添加/更新 139 云盘策略）。
	Yun139SendCodeService struct {
		Phone string `json:"phone" binding:"required"`
	}
	Yun139SendCodeParamCtx struct{}

	// Yun139LoginService 用短信验证码换取 139 云盘登录凭证。
	Yun139LoginService struct {
		Phone string `json:"phone" binding:"required"`
		Code  string `json:"code" binding:"required"`
	}
	Yun139LoginParamCtx struct{}

	// Yun139Credential 是登录结果，直接用于填充存储策略字段。
	Yun139Credential struct {
		Phone        string `json:"phone"`
		Token        string `json:"token"`
		UserDomainID string `json:"user_domain_id"`
		Channel      string `json:"channel"`
	}
)

// Send 发送短信验证码。服务端可能要求先过滑块，驱动内已自动处理。
func (service *Yun139SendCodeService) Send(c *gin.Context) error {
	if err := yun139.SendSMSCode(c, service.Phone); err != nil {
		return serializer.NewError(serializer.CodeCredentialInvalid,
			"发送 139 云盘验证码失败: "+err.Error(), nil)
	}

	return nil
}

// Login 校验验证码并返回令牌、账号 ID 与渠道号。
func (service *Yun139LoginService) Login(c *gin.Context) (*Yun139Credential, error) {
	dep := dependency.FromContext(c)

	result, err := yun139.SMSLogin(c, service.Phone, service.Code)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid,
			"139 云盘登录失败: "+err.Error(), nil)
	}

	account := result.Account
	if account == "" {
		account = service.Phone
	}

	channel, err := yun139.DetectChannel(c, account, result.Token, result.UserDomainID, dep.Logger())
	if err != nil {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid,
			"139 云盘登录成功但令牌不可用（账号可能被风控）: "+err.Error(), nil)
	}

	return &Yun139Credential{
		Phone:        account,
		Token:        result.Token,
		UserDomainID: result.UserDomainID,
		Channel:      channel,
	}, nil
}
