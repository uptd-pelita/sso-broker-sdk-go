package ssobroker_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/memory"
)

const (
	frontend = "https://app.baliprov.go.id/login"
	verifier = "pkce-verifier-untuk-uji-0123456789-abcdefghijklmnop"
)

func challengeOf(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func tokenEnv(t *testing.T, mutate func(*ssobroker.Config)) *testEnv {
	return newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.Token = ssobroker.TokenConfig{Enabled: true, AllowedReturnTo: []string{frontend, "siwalatri://login"}}
		if mutate != nil {
			mutate(c)
		}
	})
}

// leavesApp stops at the redirect that hands the code to the frontend or the mobile app.
func (e *testEnv) leavesApp(r *http.Request) bool {
	return r.URL.Host != strings.TrimPrefix(e.app.URL, "http://") && r.URL.Host != strings.TrimPrefix(e.mock.URL, "http://")
}

// tokenLogin runs the browser part of a token-mode login and returns the URL sent to the client.
func (e *testEnv) tokenLogin(returnTo, challenge string) (*http.Response, *url.URL) {
	e.t.Helper()
	q := url.Values{"mode": {"token"}, "returnTo": {returnTo}, "state": {"csrf-klien"}}
	if challenge != "" {
		q.Set("code_challenge", challenge)
	}
	browser := e.newClient(e.leavesApp)
	resp, _ := e.get(browser, "/sso/login?"+q.Encode())
	target, _ := url.Parse(resp.Header.Get("Location"))
	appURL, _ := url.Parse(e.app.URL)
	for _, c := range browser.Jar.Cookies(appURL) {
		e.t.Fatalf("token mode left a cookie in the browser: %s", c.Name)
	}
	return resp, target
}

func (e *testEnv) exchange(code, v string) (int, map[string]any) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]string{"code": code, "code_verifier": v})
	req, _ := http.NewRequest(http.MethodPost, e.app.URL+"/sso/exchange", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	resp, raw := e.do(&http.Client{}, req)
	var m map[string]any
	_ = json.Unmarshal([]byte(raw), &m)
	return resp.StatusCode, m
}

func (e *testEnv) bearer(path, token string) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.app.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return e.do(&http.Client{CheckRedirect: noFollow}, req)
}

func TestTokenModeFlow(t *testing.T) {
	store := &recordingStore{Store: memory.New()}
	e := tokenEnv(t, func(c *ssobroker.Config) { c.Store = store })
	resp, target := e.tokenLogin(frontend+"/callback", challengeOf(verifier))
	if resp.StatusCode != 302 || target.Host != "app.baliprov.go.id" || target.Path != "/login/callback" || target.Query().Get("state") != "csrf-klien" {
		t.Fatalf("token login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	code := target.Query().Get("code")

	status, out := e.exchange(code, verifier)
	token, _ := out["token"].(string)
	if status != 200 || len(token) < 43 || out["tokenType"] != "Bearer" || out["expiresIn"].(float64) <= 0 {
		t.Fatalf("exchange: %d %v", status, out)
	}
	if sess := out["session"].(map[string]any); sess["authenticated"] != true || sess["defaultRole"] != "admin" {
		t.Fatalf("session = %v", sess)
	}
	if strings.Contains(store.all(), token) || strings.Contains(store.all(), code) {
		t.Fatal("the token or the code reached the store in clear text")
	}

	if resp, body := e.bearer("/api/me", token); resp.StatusCode != 200 || !strings.Contains(body, `"id":"1"`) {
		t.Fatalf("API with token: %d %s", resp.StatusCode, body)
	}
	if resp, body := e.bearer("/admin", token); resp.StatusCode != 200 {
		t.Fatalf("role check with token: %d %s", resp.StatusCode, body)
	}

	// The code works once.
	if status, out := e.exchange(code, verifier); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("second exchange: %d %v", status, out)
	}
	// A wrong or missing token is a JSON 401, never a redirect.
	if resp, _ := e.bearer("/dashboard", strings.Repeat("x", 43)); resp.StatusCode != 401 {
		t.Fatalf("unknown token: %d", resp.StatusCode)
	}

	// Centralized logout reaches token sessions too.
	if n := e.mock.LogoutAll(context.Background(), "1"); n != 1 {
		t.Fatalf("LogoutAll = %d", n)
	}
	if resp, _ := e.bearer("/api/me", token); resp.StatusCode != 401 {
		t.Fatalf("token after centralized logout: %d", resp.StatusCode)
	}
}

func TestTokenModeDeepLinkAndLogout(t *testing.T) {
	e := tokenEnv(t, nil)
	_, target := e.tokenLogin("siwalatri://login", challengeOf(verifier))
	if target.Scheme != "siwalatri" || target.Host != "login" || target.Query().Get("code") == "" {
		t.Fatalf("deep link = %s", target)
	}
	_, out := e.exchange(target.Query().Get("code"), verifier)
	token := out["token"].(string)

	req, _ := http.NewRequest(http.MethodPost, e.app.URL+"/sso/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, body := e.do(&http.Client{CheckRedirect: noFollow}, req)
	if resp.StatusCode != 200 || !strings.Contains(body, `"success":true`) {
		t.Fatalf("logout with token: %d %s", resp.StatusCode, body)
	}
	if resp, _ := e.bearer("/api/me", token); resp.StatusCode != 401 {
		t.Fatalf("token after logout: %d", resp.StatusCode)
	}
}

func TestTokenModeWrongVerifierEndsTheLogin(t *testing.T) {
	e := tokenEnv(t, nil)
	_, target := e.tokenLogin(frontend, challengeOf(verifier))
	code := target.Query().Get("code")
	if status, out := e.exchange(code, strings.Repeat("a", 43)); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", status, out)
	}
	if status, _ := e.exchange(code, verifier); status != 400 {
		t.Fatalf("code must be dead after a wrong verifier: %d", status)
	}
}

func TestTokenModeRejectsBadLoginRequests(t *testing.T) {
	e := tokenEnv(t, nil)
	c := challengeOf(verifier)
	for name, q := range map[string]url.Values{
		"foreign returnTo":   {"returnTo": {"https://evil.example/login"}, "code_challenge": {c}},
		"lookalike host":     {"returnTo": {"https://app.baliprov.go.id.evil.example/login"}, "code_challenge": {c}},
		"path outside entry": {"returnTo": {"https://app.baliprov.go.id/loginx"}, "code_challenge": {c}},
		"userinfo trick":     {"returnTo": {"https://app.baliprov.go.id@evil.example/login"}, "code_challenge": {c}},
		"other deep link":    {"returnTo": {"siwalatri://lain"}, "code_challenge": {c}},
		"missing returnTo":   {"code_challenge": {c}},
		"missing challenge":  {"returnTo": {frontend}},
		"plain challenge":    {"returnTo": {frontend}, "code_challenge": {c}, "code_challenge_method": {"plain"}},
	} {
		q.Set("mode", "token")
		resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, "/sso/login?"+q.Encode())
		if resp.StatusCode != 400 {
			t.Errorf("%s: status %d Location=%q", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestTokenModeIsOffByDefault(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	q := url.Values{"mode": {"token"}, "returnTo": {frontend}, "code_challenge": {challengeOf(verifier)}}
	if resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, "/sso/login?"+q.Encode()); resp.StatusCode != 400 {
		t.Fatalf("mode=token while disabled: %d", resp.StatusCode)
	}
	if status, _ := e.exchange(strings.Repeat("c", 43), verifier); status != 404 {
		t.Fatalf("exchange while disabled: %d", status)
	}
}

func TestTokenConfigValidation(t *testing.T) {
	base := ssobroker.Config{BrokerCode: "X"}
	base.Token.Enabled = true
	if _, err := ssobroker.New(base); err == nil {
		t.Fatal("token mode without AllowedReturnTo should fail")
	}
	for _, bad := range []string{"javascript:alert(1)", "/relative", "https://"} {
		cfg := base
		cfg.Token.AllowedReturnTo = []string{bad}
		if _, err := ssobroker.New(cfg); err == nil {
			t.Fatalf("AllowedReturnTo %q should be rejected", bad)
		}
	}
}
