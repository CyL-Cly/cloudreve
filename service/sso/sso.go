package sso

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/constants"
	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/pkg/conf"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/gin-gonic/gin"
	ssokit "sfhk/sso"
)

const (
	// StateCookieName is the cookie holding the PKCE state between authorize and callback.
	StateCookieName = "cr_sso_state"
	// TicketCookieName is the cookie carrying the one-time login ticket from the
	// callback redirect to the frontend exchange call. The ticket is a bearer
	// credential, so it must not travel in a URL query string (browser history,
	// Referer headers, reverse proxy and APM access logs).
	TicketCookieName = "cr_sso_ticket"
	// TicketPrefix is the KV prefix for one-time login tickets.
	TicketPrefix = "sso_ticket_"

	stateTTL  = 600
	ticketTTL = 180

	// ticketCookiePath scopes the ticket cookie to the SSO endpoints only.
	ticketCookiePath = constants.APIPrefix + "/session/sso"

	// maxEmailLen matches the max length of the user email column.
	maxEmailLen = 100

	defaultButtonText = "SSO"
	defaultEmailHost  = "sso.local"
)

var (
	errDisabled = serializer.NewError(serializer.CodeNotFound, "SSO login is disabled", nil)
)

type (
	// AuthorizeResult is what the authorize handler needs to start the IdP flow.
	AuthorizeResult struct {
		// URL is the IdP authorize URL the browser must be redirected to.
		URL string
		// State is the CSRF state bound to the pending login.
		State string
		// Verifier is the PKCE verifier to keep until the callback.
		Verifier string
		// Redirect is the frontend path to land on after a successful login.
		Redirect string
	}

	// CallbackResult is the outcome of a completed IdP callback.
	CallbackResult struct {
		// Ticket is the one-time ticket the frontend exchanges for a token pair.
		Ticket string
		// Redirect is the frontend path to land on after the exchange.
		Redirect string
	}
)

// config returns the SSO config, failing when the feature is not usable.
func config(c *gin.Context) (*conf.Sso, error) {
	cfg := dependency.FromContext(c).ConfigProvider().Sso()
	if cfg == nil || !cfg.Enabled {
		return nil, errDisabled
	}
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.ClientID) == "" {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "SSO is enabled but Issuer/ClientID is not configured", nil)
	}

	return cfg, nil
}

func newClient(cfg *conf.Sso) (*ssokit.Client, error) {
	client, err := ssokit.NewClient(ssokit.Config{
		Issuer:       cfg.Issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Scope:        cfg.Scope,
	})
	if err != nil {
		return nil, serializer.NewError(serializer.CodeInternalSetting, "Failed to initialize SSO client", err)
	}

	return client, nil
}

// callbackURL returns the redirect URI registered at the IdP.
func callbackURL(c *gin.Context, cfg *conf.Sso) string {
	if strings.TrimSpace(cfg.RedirectURL) != "" {
		return strings.TrimSpace(cfg.RedirectURL)
	}

	dep := dependency.FromContext(c)
	base := dep.SettingProvider().SiteURL(c)
	return strings.TrimRight(base.String(), "/") + constants.APIPrefix + "/session/sso/callback"
}

// siteURL joins a frontend path onto the configured site URL.
func siteURL(c *gin.Context, path string) string {
	dep := dependency.FromContext(c)
	base := dep.SettingProvider().SiteURL(c)
	return strings.TrimRight(base.String(), "/") + path
}

// Enabled reports whether SSO login is usable with the current configuration.
func Enabled(c *gin.Context) bool {
	cfg := dependency.FromContext(c).ConfigProvider().Sso()
	return cfg != nil && cfg.Enabled && strings.TrimSpace(cfg.Issuer) != "" && strings.TrimSpace(cfg.ClientID) != ""
}

// ButtonText returns the label rendered on the login page.
func ButtonText(c *gin.Context) string {
	cfg := dependency.FromContext(c).ConfigProvider().Sso()
	if cfg != nil {
		if txt := strings.TrimSpace(cfg.ButtonText); txt != "" {
			return txt
		}
	}

	return defaultButtonText
}

// LoginURL returns the URL the login page should send the browser to. It is
// site-relative so that it works regardless of the configured site URL.
func LoginURL(c *gin.Context) string {
	_ = c
	return constants.APIPrefix + "/session/sso/authorize"
}

// FrontendURL builds an absolute site URL for the given frontend path.
func FrontendURL(c *gin.Context, path string, query url.Values) string {
	base := siteURL(c, path)
	if len(query) == 0 {
		return base
	}

	return base + "?" + query.Encode()
}

// safeRedirectPath only allows site-local absolute paths to avoid open redirects.
func safeRedirectPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return ""
	}
	if u, err := url.Parse(p); err != nil || u.Host != "" {
		return ""
	}

	return p
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("failed to read random bytes: %w", err)
	}

	return hex.EncodeToString(buf), nil
}

// stateCookie is the signed cookie carrying the PKCE verifier across the IdP redirect.
type stateCookie struct {
	State    string `json:"s"`
	Verifier string `json:"v"`
	Redirect string `json:"r,omitempty"`
	Expires  int64  `json:"e"`
}

func sign(secret []byte, payload string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func encodeState(secret []byte, sc *stateCookie) (string, error) {
	raw, err := json.Marshal(sc)
	if err != nil {
		return "", err
	}

	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + sign(secret, payload), nil
}

func decodeState(secret []byte, value string) (*stateCookie, error) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return nil, fmt.Errorf("malformed state cookie")
	}
	if !hmac.Equal([]byte(sig), []byte(sign(secret, payload))) {
		return nil, fmt.Errorf("invalid state cookie signature")
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, err
	}

	var sc stateCookie
	if err := json.Unmarshal(raw, &sc); err != nil {
		return nil, err
	}
	if sc.Expires > 0 && time.Now().Unix() > sc.Expires {
		return nil, fmt.Errorf("state cookie expired")
	}

	return &sc, nil
}

func isSecureRequest(c *gin.Context) bool {
	if c.Request.TLS != nil {
		return true
	}

	return strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func setStateCookie(c *gin.Context, value string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(StateCookieName, value, stateTTL, "/", "", isSecureRequest(c), true)
}

func clearStateCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(StateCookieName, "", -1, "/", "", isSecureRequest(c), true)
}

// ClearStateCookie drops the pending login state cookie.
func ClearStateCookie(c *gin.Context) {
	clearStateCookie(c)
}

// SetTicketCookie hands the one-time ticket to the browser out of band, so the
// 302 that lands on the frontend route carries no credential in its URL.
func SetTicketCookie(c *gin.Context, ticket string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(TicketCookieName, ticket, ticketTTL, ticketCookiePath, "", isSecureRequest(c), true)
}

// ClearTicketCookie drops the ticket cookie once it has been consumed (or when
// the exchange fails), so it cannot be replayed from the browser.
func ClearTicketCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(TicketCookieName, "", -1, ticketCookiePath, "", isSecureRequest(c), true)
}

// ReadTicketCookie returns the ticket left by the SSO callback redirect.
func ReadTicketCookie(c *gin.Context) string {
	raw, err := c.Cookie(TicketCookieName)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(raw)
}

// readStateCookie returns the decoded pending login state.
func readStateCookie(c *gin.Context) (*stateCookie, error) {
	raw, err := c.Cookie(StateCookieName)
	if err != nil || raw == "" {
		return nil, fmt.Errorf("state cookie not found")
	}

	secret := []byte(dependency.FromContext(c).ConfigProvider().System().SessionSecret)
	sc, err := decodeState(secret, raw)
	if err != nil {
		return nil, err
	}

	return sc, nil
}
