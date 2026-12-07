package ssobroker_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/jwt"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/memory"
)

const plantedState = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// directBroker is a broker whose verify call returns a login for user 7 with
// the given sessionRequest, without a mock server.
func directBroker(t *testing.T, sessionRequest *string, mutate func(*ssobroker.Config)) *ssobroker.Broker {
	t.Helper()
	cfg := ssobroker.Config{BrokerCode: "SURVEI", JWTSecret: secret, BaseURL: "https://survei.baliprov.go.id"}
	cfg.Hooks.Verifier = func(context.Context, string) (*ssobroker.VerifyResponse, error) {
		data, _ := jwt.Encode(map[string]any{
			"user": map[string]any{"id": 7, "name": "Ni Luh Ayu"}, "roles": []string{"admin"},
			"sessionRequest": *sessionRequest, "kode_broker": "SURVEI",
		}, secret)
		return &ssobroker.VerifyResponse{Status: true, Data: data}, nil
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := ssobroker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func serve(b *ssobroker.Broker, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://survei.baliprov.go.id"+path, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.Handler().ServeHTTP(w, r)
	return w
}

func responseCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestCookieNamesGetHostPrefixOnHTTPS(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*ssobroker.Config)
		session string
	}{
		{"https", nil, "__Host-sso_session"},
		{"http", func(c *ssobroker.Config) { c.BaseURL = "http://127.0.0.1:8080" }, "sso_session"},
		{"shared domain", func(c *ssobroker.Config) { c.Cookie.Domain = "baliprov.go.id" }, "sso_session"},
		{"opt out", func(c *ssobroker.Config) { c.Cookie.NoHostPrefix = true }, "sso_session"},
		{"custom name", func(c *ssobroker.Config) { c.Cookie.Name = "survei_sso" }, "__Host-survei_sso"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sr := ""
			b := directBroker(t, &sr, tc.mutate)
			if got := b.Config().Cookie.Name; got != tc.session {
				t.Fatalf("Cookie.Name = %q; want %q", got, tc.session)
			}
		})
	}
}

// Another app on a sibling subdomain can write "sso_state" for the parent
// domain, but not "__Host-sso_state". Its planted value must be ignored, so
// it cannot log the victim into the attacker's account.
func TestPlantedStateCookieIsIgnored(t *testing.T) {
	sessionRequest := plantedState
	b := directBroker(t, &sessionRequest, nil)
	planted := &http.Cookie{Name: "sso_state", Value: plantedState}

	w := serve(b, "/sso/login", planted)
	token := strings.TrimPrefix(w.Header().Get("Location"), ssobroker.DefaultSSODomain+"/authBroker/")
	p, err := jwt.Decode(token, secret)
	if err != nil || p["sessionRequest"] == plantedState {
		t.Fatalf("login reused the planted state: %v %v", p["sessionRequest"], err)
	}

	w = serve(b, "/sso/callback?authData=token-milik-penyerang", planted)
	if c := responseCookie(w, "__Host-sso_session"); c != nil || w.Code == http.StatusFound {
		t.Fatalf("callback with a planted state created a session (status %d)", w.Code)
	}
}

// racingStore runs onSession right before the first write of a session
// record after it is armed, the way a logout on another request would.
type racingStore struct {
	*memory.Store
	armed     atomic.Bool
	onSession func(ctx context.Context, id string)
}

func (s *racingStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if id, ok := strings.CutPrefix(key, "session:"); ok && s.armed.CompareAndSwap(true, false) {
		s.onSession(ctx, id)
	}
	return s.Store.Set(ctx, key, value, ttl)
}

func TestLogoutDuringActivityRefreshDoesNotReviveSession(t *testing.T) {
	var offset atomic.Int64
	store := &racingStore{Store: memory.New()}
	sessionRequest := ""
	b := directBroker(t, &sessionRequest, func(c *ssobroker.Config) {
		c.Store = store
		c.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	})
	store.onSession = func(ctx context.Context, id string) {
		if err := b.DestroySession(ctx, id); err != nil {
			t.Error(err)
		}
	}

	w := serve(b, "/sso/login")
	state := responseCookie(w, "__Host-sso_state")
	sessionRequest = state.Value
	w = serve(b, "/sso/callback?authData=token-uji", state)
	cookie := responseCookie(w, "__Host-sso_session")
	if cookie == nil {
		t.Fatalf("login failed: %d %s", w.Code, w.Body)
	}
	r := httptest.NewRequest(http.MethodGet, "https://survei.baliprov.go.id/", nil)
	r.AddCookie(cookie)
	sess, err := b.SessionFromRequest(ssobroker.FromHTTPRequest(r))
	if err != nil || sess == nil {
		t.Fatalf("session = %v, %v", sess, err)
	}

	// Past the touch interval, the next read writes the session back. The
	// logout lands between that read and the write.
	offset.Store(int64(2 * time.Minute))
	store.armed.Store(true)
	ctx := context.Background()
	if got, err := b.GetSession(ctx, sess.ID); err != nil || got != nil {
		t.Fatalf("GetSession during logout = %v, %v; want nil", got, err)
	}
	if store.armed.Load() {
		t.Fatal("the race was not exercised")
	}
	if got, _ := b.GetSession(ctx, sess.ID); got != nil {
		t.Fatal("the session came back after logout")
	}
}
