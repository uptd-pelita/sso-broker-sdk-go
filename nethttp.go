package ssobroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const maxBodyBytes = 1 << 20

// httpRequest adapts *http.Request to Request.
type httpRequest struct {
	r    *http.Request
	once sync.Once
	u    *url.URL

	bodyOnce sync.Once
	body     []byte
	bodyErr  error
}

// FromHTTPRequest wraps a net/http request. It also serves chi, gorilla/mux,
// Gin (c.Request) and Echo (c.Request()).
func FromHTTPRequest(r *http.Request) Request { return &httpRequest{r: r} }

// HTTPRequest returns the *http.Request behind req, when there is one.
func HTTPRequest(req Request) (*http.Request, bool) {
	h, ok := req.(*httpRequest)
	if !ok {
		return nil, false
	}
	return h.r, true
}

func (h *httpRequest) Context() context.Context  { return h.r.Context() }
func (h *httpRequest) Method() string            { return h.r.Method }
func (h *httpRequest) Header(name string) string { return h.r.Header.Get(name) }

func (h *httpRequest) URL() *url.URL {
	h.once.Do(func() {
		u := *h.r.URL
		if u.Scheme == "" {
			u.Scheme = "http"
			if h.r.TLS != nil {
				u.Scheme = "https"
			}
		}
		if u.Host == "" {
			u.Host = h.r.Host
		}
		h.u = &u
	})
	return h.u
}

func (h *httpRequest) Cookie(name string) (string, bool) {
	c, err := h.r.Cookie(name)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

func (h *httpRequest) readBody() ([]byte, error) {
	h.bodyOnce.Do(func() {
		if h.r.Body == nil {
			return
		}
		h.body, h.bodyErr = io.ReadAll(io.LimitReader(h.r.Body, maxBodyBytes+1))
		if h.bodyErr == nil && len(h.body) > maxBodyBytes {
			h.body, h.bodyErr = nil, errors.New("sso-broker: request body too large")
		}
	})
	return h.body, h.bodyErr
}

func (h *httpRequest) isJSON() bool {
	mt, _, _ := mime.ParseMediaType(h.r.Header.Get("Content-Type"))
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func (h *httpRequest) FormValue(name string) string {
	if v := h.URL().Query().Get(name); v != "" {
		return v
	}
	switch h.r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return ""
	}
	body, err := h.readBody()
	if err != nil || len(body) == 0 {
		return ""
	}
	if h.isJSON() {
		var m map[string]any
		if json.Unmarshal(body, &m) != nil {
			return ""
		}
		s, _ := m[name].(string)
		return s
	}
	mt, _, _ := mime.ParseMediaType(h.r.Header.Get("Content-Type"))
	if mt != "" && mt != "application/x-www-form-urlencoded" {
		return ""
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	return values.Get(name)
}

func (h *httpRequest) DecodeJSON(v any) error {
	body, err := h.readBody()
	if err != nil {
		return err
	}
	return json.NewDecoder(bytes.NewReader(body)).Decode(v)
}

// WriteHTTP writes a Result to a net/http response writer.
func WriteHTTP(w http.ResponseWriter, res *Result) {
	for k, values := range res.Header {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	for _, c := range res.Cookies {
		http.SetCookie(w, c)
	}
	status := res.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if len(res.Body) > 0 {
		_, _ = w.Write(res.Body)
	}
}

// Handler serves the broker routes and answers 404 for any other path.
// Mount it on the route prefix, e.g. mux.Handle("/sso/", broker.Handler()).
// When the callback lives outside the prefix (SSO_CALLBACK_ROUTE=/auth-data),
// use Mount instead.
func (b *Broker) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, handled := b.Dispatch(FromHTTPRequest(r))
		if !handled {
			http.NotFound(w, r)
			return
		}
		WriteHTTP(w, res)
	})
}

// Mount registers every broker route on mux, including "{callback}/{token}".
func (b *Broker) Mount(mux *http.ServeMux) {
	h := b.Handler()
	for _, p := range b.RoutePaths() {
		mux.Handle(p, h)
	}
	mux.Handle(b.cfg.Routes.Callback+"/", h)
}

// RoutePaths lists the paths of every broker route, without duplicates.
// Adapters register them on their router; the callback additionally accepts
// "{callback}/{token}".
func (b *Broker) RoutePaths() []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range routeOrder {
		if p := b.routePath(name); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Check is the guard for any framework that exposes the net/http writer and
// request (Gin, and others without a wrapper for net/http middleware). When
// the user may pass, it returns the request carrying the session (read it
// with FromContext) and true. Otherwise it has already written the redirect
// to the SSO server, or the 401/403 answer, and returns false: stop the
// handler chain.
//
//	req, ok := broker.Check(c.Writer, c.Request, ssobroker.GuardOptions{Roles: []string{"admin"}})
//	if !ok {
//		c.Abort()
//		return
//	}
//	c.Request = req
//	c.Next()
func (b *Broker) Check(w http.ResponseWriter, r *http.Request, opt GuardOptions) (*http.Request, bool) {
	sess, res := b.Authenticate(FromHTTPRequest(r), opt)
	if res != nil {
		WriteHTTP(w, res)
		return r, false
	}
	return r.WithContext(WithSession(r.Context(), sess)), true
}

// Protect returns net/http middleware that requires a session, and the roles
// in opt when given. Handlers read the session with FromContext.
func (b *Broker) Protect(opt GuardOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if req, ok := b.Check(w, r, opt); ok {
				next.ServeHTTP(w, req)
			}
		})
	}
}

// RequireAuth requires an authenticated session (Laravel middleware sso.auth).
func (b *Broker) RequireAuth(next http.Handler) http.Handler {
	return b.Protect(GuardOptions{})(next)
}

// RequireRole requires at least one of roles (Laravel middleware sso.role:a,b).
// It panics when called without roles: an empty list would silently let every
// logged-in user through.
func (b *Broker) RequireRole(roles ...string) func(http.Handler) http.Handler {
	if len(roles) == 0 {
		panic("ssobroker: RequireRole needs at least one role; use RequireAuth for any logged-in user")
	}
	return b.Protect(GuardOptions{Roles: roles})
}

// RequireAllRoles requires every role in roles.
func (b *Broker) RequireAllRoles(roles ...string) func(http.Handler) http.Handler {
	if len(roles) == 0 {
		panic("ssobroker: RequireAllRoles needs at least one role; use RequireAuth for any logged-in user")
	}
	return b.Protect(GuardOptions{Roles: roles, All: true})
}
