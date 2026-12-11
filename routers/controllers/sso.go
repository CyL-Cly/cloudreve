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

	// SECURITY: the ticket is a bearer credential with a 180s TTL. Delivering it
	// in the Location query would leak it into browser history, the Referer
	// header of any sub-resource on the landing page, and reverse proxy / APM
	// access logs. Hand it over via a short-lived HttpOnly cookie instead.
	ssosvc.SetTicketCookie(c, res.Ticket)

	var query url.Values
	if res.Redirect != "" {
		query = url.Values{"redirect": {res.Redirect}}
	}

	c.Redirect(http.StatusFound, ssosvc.FrontendURL(c, ssoFrontendPath, query))
	c.Abort()
}

// SsoExchange trades the one-time ticket for a Cloudreve token pair. When the
// account has local 2FA enabled, a 2FA session is returned instead (code 203),
// mirroring the builtin password login flow.
func SsoExchange(c *gin.Context) {
	service := ParametersFromContext[*ssosvc.ExchangeService](c, ssosvc.ExchangeParamCtx{})
	if service.Ticket == "" {
		service.Ticket = ssosvc.ReadTicketCookie(c)
	}

	twoFaSession, res, err := service.Exchange(c)
	// The ticket is single-use: drop the cookie whatever the outcome.
	ssosvc.ClearTicketCookie(c)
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

// ssoErrorRedirect sends the browser back to the login page with a generic
// error code. IdP-supplied error descriptions and raw errors are never echoed
// into the redirect URL: they are attacker controlled and would be rendered on
// the site's own domain, and they leak internal detail to unauthenticated
// callers.
func ssoErrorRedirect(c *gin.Context, err error) {
	code := "sso_failed"
	var appErr serializer.AppError
	if errors.As(err, &appErr) {
		switch appErr.Code {
		case serializer.CodeCredentialInvalid:
			code = "sso_credential_invalid"
		case serializer.CodeNoPermissionErr:
			code = "sso_not_bound"
		case serializer.CodeEmailExisted:
			code = "sso_email_conflict"
		case serializer.CodeUserBaned:
			code = "sso_user_banned"
		case serializer.CodeUserNotActivated:
			code = "sso_user_not_activated"
		case serializer.CodeNotFound:
			code = "sso_disabled"
		}
	}

	c.Redirect(http.StatusFound, ssosvc.FrontendURL(c, ssoFrontendPath, url.Values{"error": {code}}))
	c.Abort()
}
