package ssobroker_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/jwt"
	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
)

const secret = "rahasia-uji"

type testEnv struct {
	t      *testing.T
	mock   *ssotest.Server
	app    *httptest.Server
	broker *ssobroker.Broker
	user   atomic.Value // user id picked on the mock server
	offset atomic.Int64 // clock offset in nanoseconds
	client *http.Client
}

func newEnv(t *testing.T, mockOpts ssotest.Options, mutate func(*ssobroker.Config)) *testEnv {
	t.Helper()
	e := &testEnv{t: t}
	e.user.Store("1")
	mockOpts.JWTSecret = secret
	e.mock = ssotest.NewServer(mockOpts)
	t.Cleanup(e.mock.Close)

	cfg := ssobroker.Config{
		SSODomain:  e.mock.URL,
		BrokerCode: "SURVEI-UJI",
		JWTSecret:  secret,
		Now:        func() time.Time { return time.Now().Add(time.Duration(e.offset.Load())) },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := ssobroker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.broker = b

	mux := http.NewServeMux()
	b.Mount(mux)
	page := func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssobroker.FromContext(r.Context())
		fmt.Fprintf(w, "Halo %s, role %s, extra %v", s.User.Name, s.DefaultRole, s.Extra["userId"])
	}
	mux.Handle("/dashboard", b.RequireAuth(http.HandlerFunc(page)))
	mux.Handle("/e/", b.RequireAuth(http.HandlerFunc(page)))
	mux.Handle("/admin", b.RequireRole("admin")(http.HandlerFunc(page)))
	mux.Handle("/api/me", b.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssobroker.FromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]string{"id": s.SSOUserID})
	})))
	e.app = httptest.NewServer(mux)
	t.Cleanup(e.app.Close)
	e.client = e.newClient(nil)
	return e
}

// newClient follows redirects and picks e.user on the mock SSO server.
// stopAt stops before following a redirect to that path.
func (e *testEnv) newClient(stopAt func(*http.Request) bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if stopAt != nil && stopAt(req) {
			return http.ErrUseLastResponse
		}
		if strings.HasPrefix(req.URL.Path, "/authBroker/") {
			q := req.URL.Query()
			q.Set("user", e.user.Load().(string))
			req.URL.RawQuery = q.Encode()
		}
		return nil
	}}
}

func (e *testEnv) get(c *http.Client, path string, header ...string) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.app.URL+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return e.do(c, req)
}

func (e *testEnv) do(c *http.Client, req *http.Request) (*http.Response, string) {
	e.t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (e *testEnv) check(c *http.Client) map[string]any {
	e.t.Helper()
	_, body := e.get(c, "/sso/check")
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		e.t.Fatalf("check: %v: %s", err, body)
	}
	return m
}

func noFollow(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func TestLoginFlow(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	resp, body := e.get(e.client, "/dashboard?tab=ringkasan")
	if resp.StatusCode != 200 || !strings.Contains(body, "Halo Admin Demo, role admin") {
		t.Fatalf("dashboard: %d %s", resp.StatusCode, body)
	}
	if resp.Request.URL.RawQuery != "tab=ringkasan" {
		t.Fatalf("returned to %s; want the original URL", resp.Request.URL)
	}
	c := e.check(e.client)
	if c["authenticated"] != true || c["defaultRole"] != "admin" || fmt.Sprint(c["ssoUserId"]) != "1" {
		t.Fatalf("check = %v", c)
	}
	if user := c["user"].(map[string]any); user["nip"] != "198001012010011001" {
		t.Fatalf("user = %v", user)
	}
	if _, ok := c["id"]; ok {
		t.Fatal("check must not expose the session id")
	}
	if resp, _ := e.get(e.client, "/admin"); resp.StatusCode != 200 {
		t.Fatalf("admin: %d", resp.StatusCode)
	}

	u, _ := url.Parse(e.app.URL)
	var names []string
	for _, ck := range e.client.Jar.Cookies(u) {
		names = append(names, ck.Name)
	}
	if strings.Join(names, ",") != "sso_session" {
		t.Fatalf("cookies after login = %v; want only sso_session", names)
	}
	login := e.mock.Logins()[0].Broker
	if login.KodeBroker != "SURVEI-UJI" || login.LogoutLink != e.app.URL+"/sso/remote-logout" || login.Redirect != e.app.URL+"/sso/callback" {
		t.Fatalf("broker request = %+v", login)
	}
}

func TestRoleForbidden(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	e.user.Store("2")
	resp, body := e.get(e.client, "/admin")
	if resp.StatusCode != 403 || resp.Request.URL.Path != "/sso/forbidden" || !strings.Contains(body, "Anda tidak memiliki akses ke halaman ini") {
		t.Fatalf("admin as operator: %d %s %s", resp.StatusCode, resp.Request.URL, body)
	}
	resp, body = e.get(e.client, "/admin", "Accept", "application/json")
	if resp.StatusCode != 403 || !strings.Contains(body, "Unauthorized") {
		t.Fatalf("admin as operator (JSON): %d %s", resp.StatusCode, body)
	}
}

func TestUserWithoutRoles(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	e.user.Store("3")
	resp, body := e.get(e.client, "/dashboard")
	if resp.StatusCode != 403 || resp.Request.URL.Query().Get("reason") != "not_authorized" || !strings.Contains(body, "Anda tidak memiliki akses ke aplikasi ini") {
		t.Fatalf("no-role user: %d %s", resp.StatusCode, resp.Request.URL)
	}
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("no-role user must not get a session")
	}
}

func TestJSONUnauthenticated(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	resp, body := e.get(e.client, "/api/me", "Accept", "application/json")
	if resp.StatusCode != 401 || !strings.Contains(body, `"login":"/sso/login"`) {
		t.Fatalf("api: %d %s", resp.StatusCode, body)
	}
	resp, _ = e.get(e.client, "/api/me", "X-Requested-With", "XMLHttpRequest")
	if resp.StatusCode != 401 {
		t.Fatalf("xhr: %d", resp.StatusCode)
	}
	if resp, body := e.get(e.client, "/sso/user"); resp.StatusCode != 401 {
		t.Fatalf("/sso/user: %d %s", resp.StatusCode, body)
	}
}

func isCallback(r *http.Request) bool { return r.URL.Path == "/sso/callback" }

func TestSessionMismatch(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	resp, _ := e.get(e.newClient(isCallback), "/dashboard")
	callback := resp.Header.Get("Location")
	if !strings.Contains(callback, "/sso/callback?authData=") {
		t.Fatalf("expected a redirect to the callback, got %d %q", resp.StatusCode, callback)
	}
	// Another browser (no sso_state cookie) opens the callback URL.
	other := &http.Client{CheckRedirect: noFollow}
	req, _ := http.NewRequest(http.MethodGet, callback, nil)
	resp, body := e.do(other, req)
	if resp.StatusCode != 403 || !strings.Contains(body, "Invalid browser session!") {
		t.Fatalf("callback from another browser: %d %s", resp.StatusCode, body)
	}
}

func TestTwoTabs(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	c := e.newClient(isCallback)
	r1, _ := e.get(c, "/dashboard")
	r2, _ := e.get(c, "/dashboard")
	c.CheckRedirect = e.newClient(nil).CheckRedirect
	for i, r := range []*http.Response{r1, r2} {
		req, _ := http.NewRequest(http.MethodGet, r.Header.Get("Location"), nil)
		resp, body := e.do(c, req)
		if resp.StatusCode != 200 || !strings.Contains(body, "Halo Admin Demo") {
			t.Fatalf("tab %d: %d %s", i+1, resp.StatusCode, body)
		}
	}
}

func TestRemoteLogout(t *testing.T) {
	var mu sync.Mutex
	var reasons []ssobroker.LogoutReason
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.Hooks.OnLogout = func(_ context.Context, s *ssobroker.Session, reason ssobroker.LogoutReason) {
			mu.Lock()
			reasons = append(reasons, reason)
			mu.Unlock()
		}
	})
	e.get(e.client, "/dashboard")
	if e.check(e.client)["authenticated"] != true {
		t.Fatal("login failed")
	}
	if n := e.mock.LogoutAll(context.Background(), "1"); n != 1 {
		t.Fatalf("LogoutAll notified %d brokers; want 1", n)
	}
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("session must end after centralized logout")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reasons) != 1 || reasons[0] != ssobroker.LogoutByRemote {
		t.Fatalf("OnLogout reasons = %v", reasons)
	}
}

func TestUserLogout(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) { c.SSOLogoutURL = "https://sso.example.test/logout" })
	e.get(e.client, "/dashboard")
	c := e.newClient(nil)
	c.Jar = e.client.Jar
	c.CheckRedirect = noFollow
	resp, _ := e.get(c, "/sso/logout")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "https://sso.example.test/logout" {
		t.Fatalf("logout: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("session must end after logout")
	}
}

func loginRedirectPayload(t *testing.T, e *testEnv, path string) map[string]any {
	t.Helper()
	resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, path)
	return decodeLoginRedirect(t, e, resp)
}

func decodeLoginRedirect(t *testing.T, e *testEnv, resp *http.Response) map[string]any {
	t.Helper()
	loc := resp.Header.Get("Location")
	token := strings.TrimPrefix(loc, e.mock.URL+"/authBroker/")
	p, err := jwt.Decode(token, secret)
	if err != nil {
		t.Fatalf("login redirect %q: %v", loc, err)
	}
	return p
}

func TestReturnToOpenRedirect(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	if p := loginRedirectPayload(t, e, "/sso/login?returnTo="+url.QueryEscape("https://evil.example/x")); p["urlToRedirect"] != nil {
		t.Fatalf("foreign returnTo accepted: %v", p["urlToRedirect"])
	}
	if p := loginRedirectPayload(t, e, "/sso/login?returnTo="+url.QueryEscape("//evil.example/x")); p["urlToRedirect"] != nil {
		t.Fatalf("protocol-relative returnTo accepted: %v", p["urlToRedirect"])
	}
	p := loginRedirectPayload(t, e, "/sso/login?returnTo=/laporan")
	if p["urlToRedirect"] != e.app.URL+"/laporan" || p["kode_broker"] != "SURVEI-UJI" {
		t.Fatalf("payload = %v", p)
	}
}

func TestSSOServerDown(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.SSODomain = down.URL
		c.HTTPTimeout = 2 * time.Second
	})
	resp, _ := e.get(&http.Client{CheckRedirect: noFollow}, "/sso/callback?authData=apa-saja")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != down.URL {
		t.Fatalf("server down: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestInvalidToken(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	resp, body := e.get(e.client, "/sso/callback?authData=token-palsu")
	if resp.StatusCode != 403 || !strings.Contains(body, "Invalid JWT String data!") {
		t.Fatalf("invalid token: %d %s", resp.StatusCode, body)
	}
	resp, _ = e.get(&http.Client{CheckRedirect: noFollow}, "/sso/callback")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("missing token: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestSessionTimeouts(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.Session.IdleTimeout = 2 * time.Hour
		c.Session.AbsoluteTimeout = 3 * time.Hour
	})
	e.get(e.client, "/dashboard")
	e.offset.Store(int64(90 * time.Minute))
	if e.check(e.client)["authenticated"] != true {
		t.Fatal("session expired too early")
	}
	e.offset.Store(int64(3*time.Hour + time.Minute))
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("absolute timeout not enforced")
	}

	e.offset.Store(0)
	e.get(e.client, "/dashboard")
	e.offset.Store(int64(2*time.Hour + time.Minute))
	if e.check(e.client)["authenticated"] != false {
		t.Fatal("idle timeout not enforced")
	}
}

func TestSwitchRole(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	e.get(e.client, "/dashboard")
	post := func(contentType, body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, e.app.URL+"/sso/switch-role", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		return e.do(e.client, req)
	}
	if resp, body := post("application/json", `{"role":"operator"}`); resp.StatusCode != 200 || !strings.Contains(body, `"defaultRole":"operator"`) {
		t.Fatalf("switch to operator: %d %s", resp.StatusCode, body)
	}
	if _, body := e.get(e.client, "/dashboard"); !strings.Contains(body, "role operator") {
		t.Fatalf("active role not saved: %s", body)
	}
	if resp, _ := post("application/json", `{"role":"superadmin"}`); resp.StatusCode != 403 {
		t.Fatalf("unassigned role: %d", resp.StatusCode)
	}
	if resp, _ := post("application/x-www-form-urlencoded", `role=admin`); resp.StatusCode != 415 {
		t.Fatalf("form body: %d", resp.StatusCode)
	}
}

// Mirrors survei-baliprov: users without roles may still open /e/{slug}.
func TestAuthorizeAndOnLoginHooks(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, func(c *ssobroker.Config) {
		c.Hooks.Authorize = func(_ context.Context, hc ssobroker.HookContext) (bool, error) {
			if len(hc.Roles) > 0 {
				return true, nil
			}
			target, _ := hc.Payload["urlToRedirect"].(string)
			u, err := url.Parse(target)
			return err == nil && strings.HasPrefix(u.Path, "/e/"), nil
		}
		c.Hooks.OnLogin = func(_ context.Context, hc ssobroker.HookContext) (map[string]any, error) {
			if _, ok := ssobroker.HTTPRequest(hc.Request); !ok {
				return nil, errors.New("expected a net/http request")
			}
			return map[string]any{"userId": 42}, nil
		}
	})
	e.user.Store("3")
	resp, body := e.get(e.client, "/e/kepuasan-layanan")
	if resp.StatusCode != 200 || !strings.Contains(body, "Halo Tanpa Akses") || !strings.Contains(body, "extra 42") {
		t.Fatalf("respondent: %d %s", resp.StatusCode, body)
	}
}

func TestLaravelCallbackPathWithPathToken(t *testing.T) {
	e := newEnv(t, ssotest.Options{TokenStyle: "path"}, func(c *ssobroker.Config) { c.Routes.Callback = "/auth-data" })
	resp, body := e.get(e.client, "/dashboard")
	if resp.StatusCode != 200 || !strings.Contains(body, "Halo Admin Demo") {
		t.Fatalf("dashboard: %d %s", resp.StatusCode, body)
	}
	if got := e.mock.Logins()[0].Broker.Redirect; got != e.app.URL+"/auth-data" {
		t.Fatalf("redirect = %s", got)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	e := newEnv(t, ssotest.Options{}, nil)
	req, _ := http.NewRequest(http.MethodDelete, e.app.URL+"/sso/check", nil)
	resp, _ := e.do(e.client, req)
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("DELETE /sso/check: %d %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

// fakeCtx stands for the context type of a framework that is not net/http.
type fakeCtx struct {
	path, accept string
	written      *ssobroker.Result
	session      *ssobroker.Session
}

type fakeRequest struct{ c *fakeCtx }

func (r fakeRequest) Context() context.Context { return context.Background() }
func (r fakeRequest) Method() string           { return "GET" }
func (r fakeRequest) URL() *url.URL {
	return &url.URL{Scheme: "https", Host: "survei.baliprov.go.id", Path: r.c.path}
}
func (r fakeRequest) Header(name string) string {
	if strings.EqualFold(name, "Accept") {
		return r.c.accept
	}
	return ""
}
func (r fakeRequest) Cookie(string) (string, bool) { return "", false }
func (r fakeRequest) FormValue(string) string      { return "" }
func (r fakeRequest) DecodeJSON(any) error         { return io.EOF }

func TestGenericAdapter(t *testing.T) {
	b, err := ssobroker.New(ssobroker.Config{BrokerCode: "X", JWTSecret: secret, BaseURL: "https://survei.baliprov.go.id"})
	if err != nil {
		t.Fatal(err)
	}
	adapter := ssobroker.Adapter[*fakeCtx]{
		Request:    func(c *fakeCtx) ssobroker.Request { return fakeRequest{c} },
		Write:      func(c *fakeCtx, res *ssobroker.Result) error { c.written = res; return nil },
		SetSession: func(c *fakeCtx, s *ssobroker.Session) { c.session = s },
	}

	guard := ssobroker.Guard(b, adapter, ssobroker.GuardOptions{})
	c := &fakeCtx{path: "/laporan", accept: "application/json"}
	if ok, _ := guard(c); ok || c.written == nil || c.written.Status != 401 {
		t.Fatalf("guard (JSON) = %v %+v", ok, c.written)
	}
	c = &fakeCtx{path: "/laporan", accept: "text/html"}
	if ok, _ := guard(c); ok || c.written.Status != 302 || !strings.HasPrefix(c.written.Header.Get("Location"), ssobroker.DefaultSSODomain+"/authBroker/") {
		t.Fatalf("guard (browser) = %v %+v", ok, c.written)
	}
	if ck := c.written.Cookies; len(ck) != 1 || ck[0].Name != "__Host-sso_state" || !ck[0].Secure || !ck[0].HttpOnly || ck[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("state cookie = %+v", ck)
	}

	routes := ssobroker.RouteHandler(b, adapter)
	c = &fakeCtx{path: "/sso/check"}
	if handled, _ := routes(c); !handled || c.written.Status != 200 || !strings.Contains(string(c.written.Body), `"authenticated":false`) {
		t.Fatalf("routes /sso/check = %v %+v", handled, c.written)
	}
	if handled, _ := routes(&fakeCtx{path: "/laporan"}); handled {
		t.Fatal("non-SSO path must not be handled")
	}
}
