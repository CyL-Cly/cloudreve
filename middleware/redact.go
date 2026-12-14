package middleware

import (
	"net/url"
	"regexp"
	"strings"
)

// redactedValue replaces any credential-like value in logs.
const redactedValue = "REDACTED"

// sensitiveQueryKeys lists the query parameters whose values must never reach
// access logs or error strings: URL signatures, share/DAV passwords, one-time
// tickets and activation/reset codes are all bearer credentials.
var sensitiveQueryKeys = map[string]struct{}{
	"sign":     {},
	"password": {},
	"passwd":   {},
	"pwd":      {},
	"token":    {},
	"code":     {},
	"secret":   {},
	"ticket":   {},
	"key":      {},
	"state":    {},
}

// shareShortLinkPattern matches the share short link password segment:
// /s/<id>/<password>.
var shareShortLinkPattern = regexp.MustCompile(`^(/s/[^/]+)/[^/]+(/.*)?$`)

// uploadCallbackPattern matches /api/v4/callback/<driver>/<session>/<key>.
var uploadCallbackPattern = regexp.MustCompile(`^(/api/v4/callback/[^/]+/[^/]+)/[^/]+(/)?$`)

// RedactURLPath returns a log-safe representation of a request path: the
// password segment of share short links and any credential embedded in the
// URL is replaced with REDACTED.
func RedactURLPath(path string) string {
	if path == "" {
		return path
	}

	if m := shareShortLinkPattern.FindStringSubmatch(path); m != nil {
		return m[1] + "/" + redactedValue + m[2]
	}

	if m := uploadCallbackPattern.FindStringSubmatch(path); m != nil {
		return m[1] + "/" + redactedValue + m[2]
	}

	return path
}

// RedactRawQuery rewrites a raw query string so every sensitive parameter keeps
// its name but loses its value. The returned value is safe to log.
func RedactRawQuery(raw string) string {
	if raw == "" {
		return raw
	}

	values, err := url.ParseQuery(raw)
	if err != nil {
		// Fail closed: do not echo a query string we cannot parse.
		return redactedValue
	}

	changed := false
	for key := range values {
		if _, ok := sensitiveQueryKeys[strings.ToLower(key)]; !ok {
			continue
		}
		values[key] = []string{redactedValue}
		changed = true
	}

	if !changed {
		return raw
	}

	return values.Encode()
}

// RedactRequestPath redacts both the path and the query string of a request for
// logging purposes.
func RedactRequestPath(path, rawQuery string) string {
	path = RedactURLPath(path)
	rawQuery = RedactRawQuery(rawQuery)
	if rawQuery == "" {
		return path
	}

	return path + "?" + rawQuery
}
