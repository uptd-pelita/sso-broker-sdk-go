package ssobroker_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/memory"
)

// recordingStore remembers every key and value that reaches the store.
type recordingStore struct {
	*memory.Store
	mu   sync.Mutex
	seen []string
}

func (r *recordingStore) note(parts ...string) {
	r.mu.Lock()
	r.seen = append(r.seen, parts...)
	r.mu.Unlock()
}

func (r *recordingStore) Get(ctx context.Context, key string) ([]byte, error) {
	r.note(key)
	return r.Store.Get(ctx, key)
}

func (r *recordingStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	r.note(key, string(value))
	return r.Store.Set(ctx, key, value, ttl)
}

func (r *recordingStore) Delete(ctx context.Context, key string) error {
	r.note(key)
	return r.Store.Delete(ctx, key)
}

func (r *recordingStore) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.seen, "\n")
}

// An attacker who sends a forged Host header must not get a login redirect
// whose callback points at the attacker's host.
func TestHostHeaderIsNotTrusted(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	req, _ := http.NewRequest(http.MethodGet, e.app.URL+"/dashboard", nil)
	req.Host = "evil.example"
	resp, body := e.do(&http.Client{CheckRedirect: noFollow}, req)
	if resp.StatusCode != 500 || resp.Header.Get("Location") != "" {
		t.Fatalf("forged Host: %d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if strings.Contains(body, "APP_URL") || strings.Contains(body, "BaseURL") {
		t.Fatalf("error page leaks configuration details: %s", body)
	}
}

func TestForwardedHeadersAreValidated(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) { c.TrustProxy = true })
	for _, h := range [][2]string{{"X-Forwarded-Proto", "javascript"}, {"X-Forwarded-Host", "evil.example/path"}, {"X-Forwarded-Host", "a b"}} {
		resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, "/dashboard", h[0], h[1])
		if resp.StatusCode != 500 {
			t.Fatalf("%s: %s accepted: %d %s", h[0], h[1], resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	p := loginRedirectPayloadWith(t, e, "/sso/login", "X-Forwarded-Proto", "https", "X-Forwarded-Host", "survei.baliprov.go.id")
	if p["redirect"] != "https://survei.baliprov.go.id/sso/callback" {
		t.Fatalf("redirect = %v", p["redirect"])
	}
}

func TestProductionRequiresBaseURL(t *testing.T) {
	if _, err := ssobroker.New(ssobroker.Config{BrokerCode: "X", Production: true}); err == nil {
		t.Fatal("production without BaseURL should fail at startup")
	}
	if _, err := ssobroker.New(ssobroker.Config{BrokerCode: "X", Production: true, BaseURL: "https://survei.baliprov.go.id"}); err != nil {
		t.Fatal(err)
	}
}

func TestTokenIssuedForAnotherBrokerIsRejected(t *testing.T) {
	e := newEnv(t, ssotest.Options{ExtraPayload: map[string]any{"kode_broker": "APLIKASI-LAIN"}}, nil)
	resp, body := e.get(e.client, "/dashboard")
	if resp.StatusCode != 403 || !strings.Contains(body, "Invalid JWT data!") {
		t.Fatalf("foreign token: %d %s", resp.StatusCode, body)
	}
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("foreign token must not create a session")
	}
}

func TestStoreNeverSeesTheCookieValue(t *testing.T) {
	store := &recordingStore{Store: memory.New()}
	var sessionID string
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.Store = store
		c.Hooks.OnLogout = func(_ context.Context, s *ssobroker.Session, _ ssobroker.LogoutReason) { sessionID = s.ID }
	})
	e.get(e.client, "/dashboard")
	u, _ := url.Parse(e.app.URL)
	var cookie *http.Cookie
	for _, c := range e.client.Jar.Cookies(u) {
		if c.Name == "sso_session" {
			cookie = c
		}
	}
	if cookie == nil || len(cookie.Value) < 43 {
		t.Fatalf("session cookie = %+v", cookie)
	}
	e.get(e.client, "/sso/logout")
	if strings.Contains(store.all(), cookie.Value) {
		t.Fatal("the secret cookie value reached the store")
	}
	if sessionID == "" || sessionID == cookie.Value {
		t.Fatalf("Session.ID = %q must differ from the cookie value", sessionID)
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) { c.Cookie.Secure = ssobroker.SecureAlways })
	c := e.newClient(nil)
	var setCookies []string
	base := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		setCookies = append(setCookies, req.Response.Header.Values("Set-Cookie")...)
		return base(req, via)
	}
	e.get(c, "/dashboard")
	var session string
	for _, sc := range setCookies {
		if strings.HasPrefix(sc, "__Host-sso_session=") {
			session = sc
		}
	}
	for _, attr := range []string{"HttpOnly", "Secure", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(session, attr) {
			t.Fatalf("session cookie %q lacks %s", session, attr)
		}
	}
}

func TestRemoteLogoutRejectsMalformedID(t *testing.T) {
	store := &recordingStore{Store: memory.New()}
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) { c.Store = store })
	resp, body := e.get(&http.Client{}, "/sso/remote-logout?sessionId="+url.QueryEscape("../session:x"))
	if resp.StatusCode != 200 || !strings.Contains(body, `"destroyed":false`) {
		t.Fatalf("remote logout: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(store.all(), "session:x") {
		t.Fatal("a malformed sessionId reached the store")
	}
}

func TestResponsesCarrySecurityHeaders(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	resp, _ := e.get(e.client, "/sso/callback?authData=token-palsu")
	if resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers = %v", resp.Header)
	}
}

func TestRequireRoleWithoutRolesPanics(t *testing.T) {
	b, _ := ssobroker.New(ssobroker.Config{BrokerCode: "X"})
	defer func() {
		if recover() == nil {
			t.Fatal("RequireRole() without roles must panic")
		}
	}()
	b.RequireRole()
}

func loginRedirectPayloadWith(t *testing.T, e *testEnv, path string, header ...string) map[string]any {
	t.Helper()
	resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, path, header...)
	return decodeLoginRedirect(t, e, resp)
}
