package middleware

import "testing"

func TestRedactRawQuery(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "nothing sensitive",
			in:   "id=abc&count_views=true",
			want: "id=abc&count_views=true",
		},
		{
			name: "sign is redacted",
			in:   "path=/a&sign=deadbeef&expires=123",
			want: "expires=123&path=%2Fa&sign=REDACTED",
		},
		{
			name: "share password is redacted",
			in:   "password=hunter2",
			want: "password=REDACTED",
		},
		{
			name: "activation code and secret are redacted",
			in:   "code=abcdef&secret=ghijkl",
			want: "code=REDACTED&secret=REDACTED",
		},
		{
			name: "keys are matched case insensitively",
			in:   "Password=hunter2&SIGN=deadbeef",
			want: "Password=REDACTED&SIGN=REDACTED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactRawQuery(tc.in); got != tc.want {
				t.Fatalf("RedactRawQuery(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactURLPath(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "share id only",
			in:   "/s/abc123",
			want: "/s/abc123",
		},
		{
			name: "share password segment is redacted",
			in:   "/s/abc123/hunter2",
			want: "/s/abc123/REDACTED",
		},
		{
			name: "OAuth callback is untouched",
			in:   "/api/v4/callback/googledrive/auth",
			want: "/api/v4/callback/googledrive/auth",
		},
		{
			name: "unrelated path is untouched",
			in:   "/api/v4/file/download",
			want: "/api/v4/file/download",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactURLPath(tc.in); got != tc.want {
				t.Fatalf("RedactURLPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactUploadCallbackPath(t *testing.T) {
	providers := []string{"remote", "oss", "upyun", "onedrive", "yun139", "cos", "s3", "ks3", "obs", "qiniu"}
	for _, provider := range providers {
		t.Run(provider, func(t *testing.T) {
			path := "/api/v4/callback/" + provider + "/session-id/callback-secret"
			want := "/api/v4/callback/" + provider + "/session-id/REDACTED"
			if got := RedactURLPath(path); got != want {
				t.Fatalf("RedactURLPath(%q) = %q, want %q", path, got, want)
			}
		})
	}
}

func TestRedactRequestPath(t *testing.T) {
	got := RedactRequestPath("/s/abc123/hunter2", "id=abc123&password=hunter2")
	want := "/s/abc123/REDACTED?id=abc123&password=REDACTED"
	if got != want {
		t.Fatalf("RedactRequestPath() = %q, want %q", got, want)
	}

	if got := RedactRequestPath("/api/v4/session/token", ""); got != "/api/v4/session/token" {
		t.Fatalf("RedactRequestPath() mangled a clean path: %q", got)
	}
}
