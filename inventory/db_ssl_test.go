package inventory

import "testing"

func TestResolveMySQLTLSPreservesCustomConfigName(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		want       string
	}{
		{name: "plain custom name", configured: "CorporateTLS", want: "CorporateTLS"},
		{name: "tls prefix", configured: "tls=CorporateTLS", want: "CorporateTLS"},
		{name: "mixed case query and prefix", configured: "?TLS=CorporateTLS", want: "CorporateTLS"},
		{name: "built-in remains case insensitive", configured: "PREFERRED", want: "preferred"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			param, description, err := ResolveMySQLTLS(tt.configured)
			if err != nil {
				t.Fatalf("ResolveMySQLTLS(%q) error = %v", tt.configured, err)
			}
			if param != tt.want {
				t.Fatalf("ResolveMySQLTLS(%q) param = %q, want %q", tt.configured, param, tt.want)
			}
			if tt.configured != "PREFERRED" && description != tt.want+" (custom TLS config)" {
				t.Fatalf("ResolveMySQLTLS(%q) description = %q, want custom name preserved", tt.configured, description)
			}
		})
	}
}
