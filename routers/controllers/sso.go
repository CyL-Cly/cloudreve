package controllers

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	ssosvc "github.com/cloudreve/Cloudreve/v4/service/sso"
	"github.com/gin-gonic/gin"
)

// ssoFrontendPath is the frontend route handling the IdP callback result.
const ssoFrontendPath = "/session/sso"

// SsoAuthorize redirects the browser to the IdP authorize endpoint.
func SsoAuthorize(c *gin.Context) {
	service := ParametersFromContext[*ssosvc.AuthorizeService](c, ssosvc.AuthorizeParamCtx{})
	res, err := service.Authorize(c)
	if err != nil {
		ssoErrorRedirect(c, err)
		return
	}

	c.Redirect(http.StatusFound, res.URL)
	c.Abort()
}

// SsoCallback validates the IdP callback and hands a one-time ticket to the frontend.
func SsoCallback(c *gin.Context) {
	service := ParametersFromContext[*ssosvc.CallbackService](c, ssosvc.CallbackParamCtx{})
	res, err := service.Callback(c)
	ssosvc.ClearStateCookie(c)
	if err != nil {
		ssoErrorRedirect(c, err)
		return
	}

	query := url.Values{"ticket": {res.Ticket}}
	if res.Redirect != "" {
		query.Set("redirect", res.Redirect)
	}

	c.Redirect(http.StatusFound, ssosvc.FrontendURL(c, ssoFrontendPath, query))
	c.Abort()
}

// SsoExchange trades the one-time ticket for a Cloudreve token pair. When the
// account has local 2FA enabled, a 2FA session is returned instead (code 203),
// mirroring the builtin password login flow.
func SsoExchange(c *gin.Context) {
	service := ParametersFromContext[*ssosvc.ExchangeService](c, ssosvc.ExchangeParamCtx{})
	twoFaSession, res, err := service.Exchange(c)
	if err != nil {
		c.JSON(200, serializer.Err(c, err))
		c.Abort()
		return
	}

	if twoFaSession != "" {
		c.JSON(200, serializer.Response{Code: serializer.CodeNotFullySuccess, Data: twoFaSession})
		c.Abort()
		return
	}

	c.JSON(200, serializer.Response{Data: res})
}

// ssoErrorRedirect sends the browser back to the login page with an error message.
func ssoErrorRedirect(c *gin.Context, err error) {
	msg := "SSO login failed"
	var appErr serializer.AppError
	if errors.As(err, &appErr) {
		msg = appErr.Msg
		if appErr.RawError != nil {
			msg = msg + ": " + appErr.RawError.Error()
		}
	} else if err != nil {
		msg = err.Error()
	}

	c.Redirect(http.StatusFound, ssosvc.FrontendURL(c, ssoFrontendPath, url.Values{"error": {msg}}))
	c.Abort()
}
