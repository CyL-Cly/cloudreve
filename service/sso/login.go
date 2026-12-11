package sso

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/user"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/pkg/auth"
	"github.com/cloudreve/Cloudreve/v4/pkg/conf"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	usersvc "github.com/cloudreve/Cloudreve/v4/service/user"
	"github.com/gin-gonic/gin"
	"github.com/gofrs/uuid"
	ssokit "sfhk/sso"
)

// twoFaSessionTTL matches the builtin password login 2FA session lifetime.
const twoFaSessionTTL = 600

type (
	// AuthorizeParamCtx defines the parameter context of AuthorizeService.
	AuthorizeParamCtx struct{}
	// AuthorizeService starts an SSO login.
	AuthorizeService struct {
		Redirect string `form:"redirect" json:"redirect"`
	}

	// CallbackParamCtx defines the parameter context of CallbackService.
	CallbackParamCtx struct{}
	// CallbackService completes an SSO login.
	CallbackService struct {
		Code             string `form:"code" json:"code"`
		State            string `form:"state" json:"state"`
		Error            string `form:"error" json:"error"`
		ErrorDescription string `form:"error_description" json:"error_description"`
	}

	// ExchangeParamCtx defines the parameter context of ExchangeService.
	ExchangeParamCtx struct{}
	// ExchangeService trades a one-time ticket for a Cloudreve token pair.
	ExchangeService struct {
		// Ticket is the one-time ticket. It is normally delivered by the
		// HttpOnly cookie set on the callback redirect; the body field is kept
		// as a fallback for non-browser clients and is optional.
		Ticket string `form:"ticket" json:"ticket"`
	}
)

// Authorize creates the IdP authorize URL and stores the pending PKCE state in a
// signed cookie.
func (s *AuthorizeService) Authorize(c *gin.Context) (*AuthorizeResult, error) {
	cfg, err := config(c)
	if err != nil {
		return nil, err
	}

	client, err := newClient(cfg)
	if err != nil {
		return nil, err
	}

	state, err := randomHex(16)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to generate SSO state", err)
	}

	redirectURI := callbackURL(c, cfg)
	authURL, pkce, err := client.AuthCodeURL(state, redirectURI, nil)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to create SSO authorize URL", err)
	}

	redirect := safeRedirectPath(s.Redirect)
	secret := []byte(dependency.FromContext(c).ConfigProvider().System().SessionSecret)
	cookie, err := encodeState(secret, &stateCookie{
		State:    state,
		Verifier: pkce.Verifier,
		Redirect: redirect,
		Expires:  time.Now().Add(stateTTL * time.Second).Unix(),
	})
	if err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to store SSO state", err)
	}
	setStateCookie(c, cookie)

	return &AuthorizeResult{
		URL:      authURL,
		State:    state,
		Verifier: pkce.Verifier,
		Redirect: redirect,
	}, nil
}

// Callback validates the IdP response, provisions the local account and issues a
// one-time ticket for the frontend to exchange.
func (s *CallbackService) Callback(c *gin.Context) (*CallbackResult, error) {
	cfg, err := config(c)
	if err != nil {
		return nil, err
	}

	if s.Error != "" {
		msg := s.Error
		if s.ErrorDescription != "" {
			msg = s.ErrorDescription
		}
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO login was rejected: "+msg, nil)
	}

	if s.Code == "" {
		return nil, serializer.NewError(serializer.CodeParamErr, "Missing authorization code", nil)
	}

	pending, err := readStateCookie(c)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO login session is invalid or expired", err)
	}
	if pending.State == "" || pending.State != s.State {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO state mismatch", nil)
	}

	client, err := newClient(cfg)
	if err != nil {
		return nil, err
	}

	token, err := client.Exchange(c, s.Code, callbackURL(c, cfg), &ssokit.PKCE{
		Verifier: pending.Verifier,
		Method:   "S256",
	})
	if err != nil {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "Failed to exchange authorization code", err)
	}

	identity, err := client.UserInfo(c, token)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "Failed to fetch SSO user info", err)
	}
	if strings.TrimSpace(identity.UserID) == "" {
		return nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO user info does not contain a user ID", nil)
	}

	u, err := ensureUser(c, cfg, identity)
	if err != nil {
		return nil, err
	}

	ticket, err := randomHex(32)
	if err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to generate SSO ticket", err)
	}

	dep := dependency.FromContext(c)
	if err := dep.KV().Set(TicketPrefix+ticket, u.ID, ticketTTL); err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to store SSO ticket", err)
	}

	return &CallbackResult{Ticket: ticket, Redirect: pending.Redirect}, nil
}

// Exchange consumes the ticket and returns a regular Cloudreve login response.
// If the account has local two-factor authentication enabled, a 2FA session ID
// is returned instead and the caller must complete the regular OTP flow.
func (s *ExchangeService) Exchange(c *gin.Context) (string, *usersvc.BuiltinLoginResponse, error) {
	if _, err := config(c); err != nil {
		return "", nil, err
	}

	ticket := strings.TrimSpace(s.Ticket)
	if ticket == "" {
		return "", nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO ticket is invalid or expired", nil)
	}

	// SECURITY: the ticket must be redeemed exactly once. Take() performs an
	// atomic fetch-and-delete, so two concurrent exchanges of the same ticket
	// cannot both succeed (the previous Get + Delete pair was racy and also
	// ignored the delete error).
	dep := dependency.FromContext(c)
	raw, ok := dep.KV().Take(TicketPrefix + ticket)
	if !ok {
		return "", nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO ticket is invalid or expired", nil)
	}

	uid, ok := raw.(int)
	if !ok {
		return "", nil, serializer.NewError(serializer.CodeCredentialInvalid, "SSO ticket is invalid", nil)
	}

	ctx := context.WithValue(c, inventory.LoadUserGroup{}, true)
	u, err := dep.UserClient().GetByID(ctx, uid)
	if err != nil {
		return "", nil, serializer.NewError(serializer.CodeUserNotFound, "User not found", err)
	}
	if u, err = checkStatus(u); err != nil {
		return "", nil, err
	}

	// Never bypass local 2FA: hand over to the regular OTP flow, same as the
	// builtin password login (see service/user/login.go).
	if u.TwoFactorSecret != "" {
		twoFaSessionID := uuid.Must(uuid.NewV4())
		if err := dep.KV().Set(fmt.Sprintf("user_2fa_%s", twoFaSessionID), u.ID, twoFaSessionTTL); err != nil {
			return "", nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to create 2FA session", err)
		}

		return twoFaSessionID.String(), nil, nil
	}

	token, err := dep.TokenAuth().Issue(c, &auth.IssueTokenArgs{User: u})
	if err != nil {
		return "", nil, serializer.NewError(serializer.CodeCredentialInvalid, "Failed to issue token pair", err)
	}

	return "", &usersvc.BuiltinLoginResponse{
		User:  usersvc.BuildUser(u, dep.HashIDEncoder()),
		Token: *token,
	}, nil
}

// ensureUser maps an IdP identity onto a local user, creating or binding one as configured.
func ensureUser(c *gin.Context, cfg *conf.Sso, identity *ssokit.Identity) (*ent.User, error) {
	dep := dependency.FromContext(c)
	userClient := dep.UserClient()
	ctx := context.WithValue(c, inventory.LoadUserGroup{}, true)

	existing, err := userClient.GetBySsoSub(ctx, identity.UserID)
	if err == nil {
		return checkStatus(existing)
	}
	if !errors.Is(err, inventory.ErrEmptySsoSub) && !ent.IsNotFound(err) {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to look up the SSO account", err)
	}

	if !cfg.AutoRegister {
		return nil, serializer.NewError(serializer.CodeNoPermissionErr, "No local account is bound to this SSO identity", err)
	}

	// SECURITY: auto-registration must obey the global sign-up switch, exactly
	// like the password registration endpoint. Otherwise a deployment that
	// deliberately closed registration would still let any IdP user create a
	// local account, and the first of them would be promoted to admin by the
	// "first user becomes admin" rule.
	if !dep.SettingProvider().RegisterEnabled(c) {
		return nil, serializer.NewError(serializer.CodeNoPermissionErr,
			"Registration is disabled; no local account is bound to this SSO identity", nil)
	}

	groupID := cfg.GroupID
	if groupID <= 0 {
		groupID = dep.SettingProvider().DefaultGroup(c)
	}

	args := &inventory.NewUserArgs{
		Email:   buildEmail(cfg, identity.UserID),
		Nick:    buildNick(identity),
		Status:  user.StatusActive,
		GroupID: groupID,
		SsoSub:  identity.UserID,
	}

	created, createErr := userClient.Create(ctx, args)
	switch {
	case createErr == nil:
		return checkStatus(created)
	case errors.Is(createErr, inventory.ErrUserEmailExisted),
		errors.Is(createErr, inventory.ErrInactiveUserExisted):
		// SECURITY: never bind an SSO identity to a pre-existing local account
		// just because the derived email collides. The email derivation from
		// the IdP subject is lossy (characters are replaced, values are
		// truncated), and lookups are case-insensitive, so an attacker who
		// controls an IdP account could otherwise take over any local account
		// (including admins) whose email matches the derived one. Binding a
		// legacy account must be an explicit, out-of-band admin action.
		return nil, serializer.NewError(serializer.CodeEmailExisted,
			"Email derived from the SSO identity is already registered locally; contact the administrator to bind the accounts", createErr)
	default:
		// The insert can also lose the race against a concurrent registration of
		// the same IdP identity, which the unique index on sso_sub now rejects.
		// Re-check the binding and sign that account in rather than failing.
		if bound, lookupErr := userClient.GetBySsoSub(ctx, identity.UserID); lookupErr == nil {
			return checkStatus(bound)
		}

		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to create local account", createErr)
	}
}

func checkStatus(u *ent.User) (*ent.User, error) {
	switch u.Status {
	case user.StatusManualBanned, user.StatusSysBanned:
		return nil, serializer.NewError(serializer.CodeUserBaned, "This account has been blocked", nil)
	case user.StatusInactive:
		return nil, serializer.NewError(serializer.CodeUserNotActivated, "This account is not activated", nil)
	}

	return u, nil
}

// buildEmail derives a deterministic, unique local email from the IdP subject.
func buildEmail(cfg *conf.Sso, sub string) string {
	host := strings.TrimSpace(cfg.EmailDomain)
	if host == "" {
		host = defaultEmailHost
	}

	var builder strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(sub)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			builder.WriteRune(r)
		default:
			builder.WriteRune('-')
		}
	}

	local := strings.Trim(builder.String(), "-._")
	if local == "" {
		local = "user"
	}

	// The local part must leave room for the domain inside the 100 char column limit.
	maxLocal := maxEmailLen - len(host) - 1
	if maxLocal < 8 {
		maxLocal = 8
	}
	if len(local) > maxLocal {
		local = local[:maxLocal]
	}

	return local + "@" + host
}

func buildNick(identity *ssokit.Identity) string {
	nick := strings.TrimSpace(identity.Username)
	if nick == "" {
		nick = identity.UserID
	}
	if utf8.RuneCountInString(nick) > 100 {
		nick = string([]rune(nick)[:100])
	}

	return nick
}
