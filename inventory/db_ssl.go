package inventory

import (
	"fmt"
	"strings"
)

// Database TLS/SSL resolution.
//
// The SSLMode configuration option existed but was never wired into the DSN, so
// every Postgres deployment silently ran with sslmode=disable and every MySQL
// deployment with tls=false, regardless of what the operator configured. These
// helpers translate the option into the driver-specific parameters and also
// produce a human readable description so the effective mode is visible in the
// startup log.

type sslMode struct {
	// name is passed verbatim to the driver.
	name string
	// description is what gets logged.
	description string
}

// ResolvePostgresSSLMode exposes the resolved lib/pq sslmode value. It is
// exported for the migrator, which opens its own connection with a different
// driver.
func ResolvePostgresSSLMode(configured string) (string, error) {
	mode, err := resolvePostgresSSLMode(configured)
	if err != nil {
		return "", err
	}

	return mode.name, nil
}

// ResolveMySQLTLS exposes the resolved go-sql-driver/mysql tls parameter. It is
// exported for the migrator, which opens its own connection with a different
// driver.
func ResolveMySQLTLS(configured string) (string, string, error) {
	return resolveMySQLTLS(configured)
}

const (
	postgresSSLDisable = "disable"
	postgresSSLRequire = "require"
)

// resolvePostgresSSLMode maps the configured SSLMode to a lib/pq sslmode value.
//
// The lib/pq/postgres driver accepts: disable, allow, prefer, require,
// verify-ca, verify-full. Anything the operator wrote is passed through
// unchanged so full verification modes keep working, but the value is validated
// to be one of the known modes to avoid a typo silently degrading to plaintext.
func resolvePostgresSSLMode(configured string) (sslMode, error) {
	value := strings.ToLower(strings.TrimSpace(configured))
	if value == "" {
		// Default: keep the previous behavior of a local, unencrypted
		// connection, but make it explicit in the log.
		return sslMode{name: postgresSSLDisable, description: "disable (no TLS; set [Database] SSLMode=require or verify-full to encrypt)"}, nil
	}

	// Only the "sslmode" keyword is meaningful to the driver; operators may also
	// have written "?sslmode=require".
	value = strings.TrimPrefix(value, "?")
	value = strings.TrimPrefix(value, "sslmode=")

	switch value {
	case postgresSSLDisable, "allow", "prefer", postgresSSLRequire, "verify-ca", "verify-full":
		return sslMode{name: value, description: value}, nil
	default:
		return sslMode{}, fmt.Errorf("invalid [Database] SSLMode %q for postgres: expected one of disable, allow, prefer, require, verify-ca, verify-full", configured)
	}
}

// resolveMySQLTLS maps the configured SSLMode to a go-sql-driver/mysql tls value.
//
// The driver understands: true, false, skip-verify, preferred, or the name of a
// registered custom TLS config. A custom name is passed through so operators can
// supply certificates via mysql.RegisterTLSConfig.
func resolveMySQLTLS(configured string) (param string, description string, err error) {
	value := strings.TrimSpace(configured)
	if value == "" {
		return "false", "false (no TLS; set [Database] SSLMode=preferred or true to encrypt)", nil
	}

	value = strings.TrimPrefix(value, "?")
	if len(value) >= len("tls=") && strings.EqualFold(value[:len("tls=")], "tls=") {
		value = value[len("tls="):]
	}

	switch strings.ToLower(value) {
	case "false", "0", "off", postgresSSLDisable:
		return "false", "false", nil
	case "true", "1", "on", postgresSSLRequire:
		// require-equivalent: encrypt, skip CA verification (same trade-off as
		// Postgres sslmode=require).
		return "skip-verify", "skip-verify (encrypted, certificate not verified)", nil
	case "skip-verify":
		return "skip-verify", "skip-verify (encrypted, certificate not verified)", nil
	case "preferred":
		return "preferred", "preferred (encrypt when the server supports it)", nil
	default:
		// Treat anything else as a registered custom TLS config name. The driver
		// errors out if the name was never registered.
		return value, fmt.Sprintf("%s (custom TLS config)", value), nil
	}
}
