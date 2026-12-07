// Package ssotest provides a local stand-in for the Bali Province SSO server,
// for development and automated tests. It implements the endpoints the broker
// talks to:
//
//   - GET  /authBroker/{jwt}         user picker, then redirect back with authData
//   - POST /api/v1/auth/jwt/verify   {"status": true, "data": "<signed JWT payload>"}
//   - GET  /mock/logout?user={id}    centralized logout of every broker session of a user
//
// It approximates the real server as used by the SDKs; it is not a copy of it.
// It is a port of the mock server of the Node.js SDK.
package ssotest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/uptd-pelita/sso-broker-sdk-go/jwt"
)

// DefaultJWTSecret matches ssobroker.DefaultJWTSecret.
const DefaultJWTSecret = "SSO-JWT-SECRET-KEY"

// User is a test user.
type User struct {
	ID    any // string or number, as the real server may send either
	Name  string
	Email string
	Roles []string
	// Extra fields merged into payload.user (nip, unit_kerja, ...).
	Extra map[string]any
}

// DefaultUsers are the same test users as the Node.js mock server.
var DefaultUsers = []User{
	{ID: 1, Name: "Admin Demo", Email: "admin@example.test", Roles: []string{"admin", "operator"}, Extra: map[string]any{"nip": "198001012010011001"}},
	{ID: 2, Name: "Operator Demo", Email: "operator@example.test", Roles: []string{"operator"}, Extra: map[string]any{"nip": "199002022015022002"}},
	{ID: 3, Name: "Tanpa Akses", Email: "norole@example.test", Roles: []string{}, Extra: map[string]any{"nip": "199503032020031003"}},
}

// Options configures the mock server.
type Options struct {
	// JWTSecret must equal the broker's secret. Default DefaultJWTSecret.
	JWTSecret string
	// Users default to DefaultUsers.
	Users []User
	// AutoLogin logs this user id in straight away (skips the picker).
	AutoLogin string
	// TokenStyle is "query" (?authData=, default) or "path" (/callback/{token}).
	TokenStyle string
	// ExtraPayload is merged into every login payload.
	ExtraPayload map[string]any
	// Client is used by LogoutAll. Default http.DefaultClient.
	Client *http.Client
}

// BrokerRequest is the JWT payload a broker sends to /authBroker/{jwt}.
type BrokerRequest struct {
	Redirect       string  `json:"redirect"`
	URLToRedirect  *string `json:"urlToRedirect"`
	LogoutLink     string  `json:"logoutLink"`
	KodeBroker     string  `json:"kode_broker"`
	SessionRequest string  `json:"sessionRequest"`
}

// Login records one completed login.
type Login struct {
	User   User
	Broker BrokerRequest
}

type tokenEntry struct {
	data      string
	expiresAt time.Time
}

// Mock is the mock SSO server as an http.Handler.
type Mock struct {
	opts   Options
	mu     sync.Mutex
	tokens map[string]tokenEntry
	logins []Login
}

// NewHandler returns the mock server as an http.Handler, for use with your
// own listener (see cmd/sso-mock-server).
func NewHandler(opts Options) *Mock {
	if opts.JWTSecret == "" {
		opts.JWTSecret = DefaultJWTSecret
	}
	if opts.Users == nil {
		opts.Users = DefaultUsers
	}
	if opts.Client == nil {
		opts.Client = http.DefaultClient
	}
	return &Mock{opts: opts, tokens: map[string]tokenEntry{}}
}

// Server is a mock SSO server listening on a random local port.
type Server struct {
	*Mock
	URL string
	srv *httptest.Server
}

// NewServer starts a mock SSO server. Call Close when done.
func NewServer(opts Options) *Server {
	m := NewHandler(opts)
	srv := httptest.NewServer(m)
	return &Server{Mock: m, URL: srv.URL, srv: srv}
}

// Close stops the server.
func (s *Server) Close() { s.srv.Close() }

// Logins returns the completed logins.
func (m *Mock) Logins() []Login {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Login(nil), m.logins...)
}

// LogoutAll simulates a logout on another application: it POSTs sessionId to
// the logoutLink of every login of userID (every login when userID is "").
// It returns the number of brokers that answered 2xx.
func (m *Mock) LogoutAll(ctx context.Context, userID string) int {
	ok := 0
	for _, l := range m.Logins() {
		if userID != "" && fmt.Sprint(l.User.ID) != userID {
			continue
		}
		body := url.Values{"sessionId": {l.Broker.SessionRequest}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.Broker.LogoutLink, strings.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := m.opts.Client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			ok++
		}
	}
	return ok
}

func (m *Mock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/authBroker/") && r.Method == http.MethodGet:
		m.authBroker(w, r)
	case r.URL.Path == "/api/v1/auth/jwt/verify" && r.Method == http.MethodPost:
		m.verify(w, r)
	case r.URL.Path == "/mock/logout":
		n := m.LogoutAll(r.Context(), r.URL.Query().Get("user"))
		writeJSON(w, http.StatusOK, map[string]any{"status": true, "notified": n})
	case r.URL.Path == "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page("Mock SSO server", `<p>Server SSO tiruan untuk development. Buka aplikasi broker untuk mulai login.</p>`))
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"status": false, "message": "Not found"})
	}
}

func (m *Mock) authBroker(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/authBroker/")
	var broker BrokerRequest
	if err := jwt.DecodeInto(token, m.opts.JWTSecret, &broker); err != nil || broker.Redirect == "" || broker.SessionRequest == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, page("Permintaan broker tidak valid", `<p>JWT tidak valid. Pastikan SSO_JWT_SECRET broker sama dengan secret mock server.</p>`))
		return
	}
	chosen := firstNonEmpty(r.URL.Query().Get("user"), m.opts.AutoLogin)
	if chosen == "" {
		var list strings.Builder
		for _, u := range m.opts.Users {
			q := r.URL.Query()
			q.Set("user", fmt.Sprint(u.ID))
			fmt.Fprintf(&list, `<li><a href="?%s">%s</a> <small>%s</small></li>`,
				html.EscapeString(q.Encode()), html.EscapeString(u.Name), html.EscapeString(strings.Join(u.Roles, ", ")))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page("Pilih user", fmt.Sprintf(`<p>Broker <b>%s</b> meminta login.</p><ul>%s</ul>`, html.EscapeString(broker.KodeBroker), list.String())))
		return
	}
	var user *User
	for i := range m.opts.Users {
		if fmt.Sprint(m.opts.Users[i].ID) == chosen {
			user = &m.opts.Users[i]
			break
		}
	}
	if user == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"status": false, "message": "User tidak ditemukan"})
		return
	}
	code, err := m.issue(broker, *user)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": false, "message": err.Error()})
		return
	}
	var target string
	if m.opts.TokenStyle == "path" {
		target = strings.TrimRight(broker.Redirect, "/") + "/" + url.PathEscape(code)
	} else {
		sep := "?"
		if strings.Contains(broker.Redirect, "?") {
			sep = "&"
		}
		target = broker.Redirect + sep + "authData=" + url.QueryEscape(code)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (m *Mock) issue(broker BrokerRequest, u User) (string, error) {
	profile := map[string]any{"id": u.ID, "name": u.Name}
	if u.Email != "" {
		profile["email"] = u.Email
	}
	for k, v := range u.Extra {
		profile[k] = v
	}
	roles := u.Roles
	if roles == nil {
		roles = []string{}
	}
	payload := map[string]any{
		"user":           profile,
		"roles":          roles,
		"sessionRequest": broker.SessionRequest,
		"urlToRedirect":  broker.URLToRedirect,
		"kode_broker":    broker.KodeBroker,
		"logoutLink":     broker.LogoutLink,
		"iat":            time.Now().Unix(),
	}
	for k, v := range m.opts.ExtraPayload {
		payload[k] = v
	}
	data, err := jwt.Encode(payload, m.opts.JWTSecret)
	if err != nil {
		return "", err
	}
	code := randomToken()
	m.mu.Lock()
	m.tokens[code] = tokenEntry{data: data, expiresAt: time.Now().Add(time.Minute)}
	m.logins = append(m.logins, Login{User: u, Broker: broker})
	m.mu.Unlock()
	return code, nil
}

func (m *Mock) verify(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue("token")
	m.mu.Lock()
	entry, ok := m.tokens[token]
	delete(m.tokens, token) // one-time use
	m.mu.Unlock()
	if !ok || time.Now().After(entry.expiresAt) {
		writeJSON(w, http.StatusOK, map[string]any{"status": false, "message": "Token tidak valid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": true, "data": entry.data})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func page(title, body string) string {
	return `<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><title>` + html.EscapeString(title) +
		`</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1f2933}a{color:#1f2933}</style></head><body><h1>` +
		html.EscapeString(title) + `</h1>` + body + `</body></html>`
}
