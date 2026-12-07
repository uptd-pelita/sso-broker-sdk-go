// Package adaptertest is a contract test suite for the glue between the SDK
// and a web framework (net/http, chi, Gin with broker.Check, Echo or Fiber
// with their net/http wrappers, or your own). Every setup must behave the
// same; this suite checks it through real HTTP requests against a mock SSO
// server.
//
//	func TestAdapter(t *testing.T) {
//		adaptertest.Run(t, func(b *ssobroker.Broker) http.Handler {
//			// build an app with your framework and return it as an http.Handler
//		})
//	}
//
// The app built by the factory must:
//
//   - serve every broker route (including "{callback}/{token}");
//   - serve GET /private for any logged-in user, answering
//     "user:<User.Name>|role:<DefaultRole>";
//   - serve GET /admin for users with the role "admin", answering "admin:<User.Name>".
package adaptertest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
)

const (
	secret   = "rahasia-adaptertest"
	frontend = "https://app.example.test/login"
	verifier = "adaptertest-pkce-verifier-0123456789-abcdefghijkl"
)

// Factory builds the app under test around b.
type Factory func(b *ssobroker.Broker) http.Handler

type env struct {
	t    *testing.T
	mock *ssotest.Server
	app  *httptest.Server
	user atomic.Value
}

func newEnv(t *testing.T, build Factory, mockOpts ssotest.Options, mutate func(*ssobroker.Config)) *env {
	t.Helper()
	e := &env{t: t}
	e.user.Store("1")
	mockOpts.JWTSecret = secret
	e.mock = ssotest.NewServer(mockOpts)
	t.Cleanup(e.mock.Close)
	cfg := ssobroker.Config{SSODomain: e.mock.URL, BrokerCode: "ADAPTER-UJI", JWTSecret: secret}
	cfg.Token = ssobroker.TokenConfig{Enabled: true, AllowedReturnTo: []string{frontend}}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := ssobroker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.app = httptest.NewServer(build(b))
	t.Cleanup(e.app.Close)
	return e
}

func (e *env) browser(stop func(*http.Request) bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if stop != nil && stop(req) {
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

func (e *env) do(c *http.Client, method, path, contentType, body string, header ...string) (*http.Response, string) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.app.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(raw)
}

func (e *env) get(c *http.Client, path string, header ...string) (*http.Response, string) {
	e.t.Helper()
	return e.do(c, http.MethodGet, path, "", "", header...)
}

func stopAll(*http.Request) bool { return true }

// Run runs the contract suite against the app built by build.
func Run(t *testing.T, build Factory) {
	t.Helper()

	t.Run("browser login returns to the requested page", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		c := e.browser(nil)
		resp, body := e.get(c, "/private?tab=ringkasan")
		if resp.StatusCode != 200 || body != "user:Admin Demo|role:admin" {
			t.Fatalf("GET /private: %d %q", resp.StatusCode, body)
		}
		if resp.Request.URL.Path != "/private" || resp.Request.URL.RawQuery != "tab=ringkasan" {
			t.Fatalf("landed on %s; want /private?tab=ringkasan", resp.Request.URL)
		}
		if resp, body := e.get(c, "/admin"); resp.StatusCode != 200 || body != "admin:Admin Demo" {
			t.Fatalf("GET /admin: %d %q", resp.StatusCode, body)
		}
		_, body = e.get(c, "/sso/check")
		var check map[string]any
		if json.Unmarshal([]byte(body), &check) != nil || check["authenticated"] != true || check["defaultRole"] != "admin" {
			t.Fatalf("/sso/check = %s", body)
		}
	})

	t.Run("session cookie keeps its attributes", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		var cookies []string
		c := e.browser(nil)
		follow := c.CheckRedirect
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			cookies = append(cookies, req.Response.Header.Values("Set-Cookie")...)
			return follow(req, via)
		}
		e.get(c, "/private")
		var session string
		for _, sc := range cookies {
			if strings.HasPrefix(sc, "sso_session=") || strings.HasPrefix(sc, "__Host-sso_session=") {
				session = sc
			}
		}
		for _, attr := range []string{"HttpOnly", "SameSite=Lax", "Path=/"} {
			if !strings.Contains(session, attr) {
				t.Fatalf("session cookie %q lacks %s", session, attr)
			}
		}
	})

	t.Run("API requests get JSON 401 instead of a redirect", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		resp, body := e.get(e.browser(stopAll), "/private", "Accept", "application/json")
		// Status 401 with a JSON body that names the reason; the exact shape is the app's choice.
		if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
			!strings.Contains(strings.ToLower(body), "unauthenticated") {
			t.Fatalf("GET /private (JSON): %d %q", resp.StatusCode, body)
		}
	})

	t.Run("missing role is refused", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		e.user.Store("2")
		c := e.browser(nil)
		resp, _ := e.get(c, "/admin")
		if resp.StatusCode != 403 || resp.Request.URL.Path != "/sso/forbidden" {
			t.Fatalf("GET /admin as operator: %d %s", resp.StatusCode, resp.Request.URL)
		}
		if resp, _ := e.get(c, "/private"); resp.StatusCode != 200 {
			t.Fatalf("GET /private as operator: %d", resp.StatusCode)
		}
	})

	t.Run("switch role reads a JSON body", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		c := e.browser(nil)
		e.get(c, "/private")
		resp, body := e.do(c, http.MethodPost, "/sso/switch-role", "application/json", `{"role":"operator"}`)
		if resp.StatusCode != 200 || !strings.Contains(body, `"defaultRole":"operator"`) {
			t.Fatalf("switch-role: %d %q", resp.StatusCode, body)
		}
		if _, body := e.get(c, "/private"); body != "user:Admin Demo|role:operator" {
			t.Fatalf("GET /private after switch = %q", body)
		}
	})

	t.Run("centralized logout reads a form body", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		c := e.browser(nil)
		e.get(c, "/private")
		if n := e.mock.LogoutAll(context.Background(), "1"); n != 1 {
			t.Fatalf("LogoutAll notified %d brokers; want 1", n)
		}
		if _, body := e.get(c, "/sso/check"); !strings.Contains(body, `"authenticated":false`) {
			t.Fatalf("/sso/check after centralized logout = %s", body)
		}
	})

	t.Run("user logout", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		c := e.browser(nil)
		e.get(c, "/private")
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if resp, _ := e.get(c, "/sso/logout"); resp.StatusCode != 302 {
			t.Fatalf("GET /sso/logout: %d", resp.StatusCode)
		}
		if _, body := e.get(c, "/sso/check"); !strings.Contains(body, `"authenticated":false`) {
			t.Fatalf("/sso/check after logout = %s", body)
		}
	})

	t.Run("callback with the token in the path", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{TokenStyle: "path"}, func(c *ssobroker.Config) { c.Routes.Callback = "/auth-data" })
		resp, body := e.get(e.browser(nil), "/private")
		if resp.StatusCode != 200 || body != "user:Admin Demo|role:admin" {
			t.Fatalf("GET /private: %d %q", resp.StatusCode, body)
		}
	})

	t.Run("token mode: exchange and Bearer header", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"mode": {"token"}, "returnTo": {frontend}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		leaves := func(r *http.Request) bool { return r.URL.Host == "app.example.test" }
		resp, _ := e.get(e.browser(leaves), "/sso/login?"+q.Encode())
		target, _ := url.Parse(resp.Header.Get("Location"))
		code := target.Query().Get("code")
		if resp.StatusCode != 302 || target.Host != "app.example.test" || code == "" {
			t.Fatalf("token login: %d %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		payload, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier})
		resp, body := e.do(&http.Client{}, http.MethodPost, "/sso/exchange", "application/json", string(payload))
		var out map[string]any
		_ = json.Unmarshal([]byte(body), &out)
		token, _ := out["token"].(string)
		if resp.StatusCode != 200 || token == "" {
			t.Fatalf("exchange: %d %q", resp.StatusCode, body)
		}
		resp, body = e.get(&http.Client{}, "/private", "Authorization", "Bearer "+token)
		if resp.StatusCode != 200 || body != "user:Admin Demo|role:admin" {
			t.Fatalf("GET /private with token: %d %q", resp.StatusCode, body)
		}
		if resp, _ := e.get(e.browser(stopAll), "/private", "Authorization", "Bearer "+strings.Repeat("x", 43)); resp.StatusCode != 401 {
			t.Fatalf("GET /private with a wrong token: %d", resp.StatusCode)
		}
	})

	t.Run("wrong method on a broker route", func(t *testing.T) {
		e := newEnv(t, build, ssotest.Options{}, nil)
		resp, _ := e.do(&http.Client{}, http.MethodGet, "/sso/switch-role", "", "")
		if resp.StatusCode != 405 {
			t.Fatalf("GET /sso/switch-role: %d; want 405", resp.StatusCode)
		}
	})
}
