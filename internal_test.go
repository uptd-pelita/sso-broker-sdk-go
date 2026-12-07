package ssobroker

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSafeRedirect(t *testing.T) {
	origin := "https://survei.baliprov.go.id"
	cases := map[string]string{
		"/dashboard?tab=1":                         "/dashboard?tab=1",
		"https://survei.baliprov.go.id/e/kepuasan": "https://survei.baliprov.go.id/e/kepuasan",
		"https://evil.example/x":                   "",
		"//evil.example/x":                         "",
		"/\\evil.example":                          "",
		"javascript:alert(1)":                      "",
		"http://survei.baliprov.go.id/x":           "", // scheme differs
		"":                                         "",
	}
	for in, want := range cases {
		if got := safeRedirect(in, origin); got != want {
			t.Errorf("safeRedirect(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestIsPHPEmpty(t *testing.T) {
	for _, v := range []any{nil, false, "", "0", json.Number("0"), []any{}} {
		if !isPHPEmpty(v) {
			t.Errorf("isPHPEmpty(%#v) = false", v)
		}
	}
	for _, v := range []any{true, "x", json.Number("1"), []any{1}, map[string]any{}} {
		if isPHPEmpty(v) {
			t.Errorf("isPHPEmpty(%#v) = true", v)
		}
	}
}

func TestDefaultResolveRoles(t *testing.T) {
	p := Payload{"roles": []any{"admin", json.Number("5"), map[string]any{"kode": "operator"}, map[string]any{"name": "verifikator", "id": 9}, true}}
	got := defaultResolveRoles(p)
	want := []string{"admin", "5", "operator", "verifikator"}
	if len(got) != len(want) {
		t.Fatalf("roles = %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("roles = %v; want %v", got, want)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"SSO_DOMAIN":               "https://sso.baliprov.dev/",
		"SSO_BROKER_CODE":          "SURVEI",
		"APP_URL":                  "https://survei.baliprov.go.id",
		"SSO_CALLBACK_ROUTE":       "/auth-data",
		"SSO_HTTP_TIMEOUT":         "10",
		"SSO_SESSION_IDLE_TIMEOUT": "600",
		"SSO_TRUST_PROXY":          "true",
		"APP_ENV":                  "production",
	}
	cfg, err := configFromLookup(func(k string) string { return env[k] }).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSODomain != "https://sso.baliprov.dev" || cfg.BrokerCode != "SURVEI" || cfg.BaseURL != "https://survei.baliprov.go.id" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.Routes.Callback != "/auth-data" || cfg.Routes.Login != "/sso/login" {
		t.Fatalf("routes = %+v", cfg.Routes)
	}
	if cfg.HTTPTimeout != 10*time.Second || cfg.Session.IdleTimeout != 10*time.Minute || cfg.Session.AbsoluteTimeout != 12*time.Hour {
		t.Fatalf("timeouts = %v %+v", cfg.HTTPTimeout, cfg.Session)
	}
	if !cfg.TrustProxy || !cfg.Production || cfg.JWTSecret != DefaultJWTSecret {
		t.Fatalf("flags = %+v", cfg)
	}
}

func TestNewRequiresBrokerCode(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("New without BrokerCode should fail")
	}
	if _, err := New(Config{BrokerCode: "X", BaseURL: "survei.baliprov.go.id"}); err == nil {
		t.Fatal("New with a relative BaseURL should fail")
	}
}
