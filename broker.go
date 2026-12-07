// Package ssobroker is the Go SSO broker SDK for Bali Province applications.
// It speaks the same protocol, JWT format and SSO_* environment variables as
// the Laravel SDK (uptd-pelita/sso-broker-sdk) and the Node.js SDK
// (@pemprov-bali/sso-broker-sdk).
//
// The broker is framework-agnostic: all logic works on the neutral Request
// and Result types. Handler, Mount and the Require* middleware cover net/http
// (and therefore chi, gorilla/mux, Gin and Echo); Adapter, Guard and Routes
// let any other framework plug in with three small functions.
package ssobroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/uptd-pelita/sso-broker-sdk-go/jwt"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/memory"
)

const (
	sessionPrefix = "session:"
	refPrefix     = "ref:"
	// revokedPrefix marks a session that was ended, for a short while, so that
	// a request that read the session just before the logout cannot write it
	// back afterwards (see saveExisting).
	revokedPrefix = "revoked:"
	revokedTTL    = 5 * time.Minute
)

// RouteName names one of the broker routes.
type RouteName string

const (
	RouteLogin        RouteName = "login"
	RouteCallback     RouteName = "callback"
	RouteLogout       RouteName = "logout"
	RouteRemoteLogout RouteName = "remoteLogout"
	RouteCheck        RouteName = "check"
	RouteUser         RouteName = "user"
	RouteSwitchRole   RouteName = "switchRole"
	RouteForbidden    RouteName = "forbidden"
	RouteExchange     RouteName = "exchange"
)

var routeMethods = map[RouteName][]string{
	RouteLogin:        {"GET", "POST"},
	RouteCallback:     {"GET", "POST"},
	RouteLogout:       {"GET", "POST"},
	RouteRemoteLogout: {"GET", "POST"},
	RouteCheck:        {"GET", "HEAD"},
	RouteUser:         {"GET", "HEAD"},
	RouteSwitchRole:   {"POST"},
	RouteForbidden:    {"GET", "HEAD"},
	RouteExchange:     {"POST"},
}

// Broker is an SSO broker. It is safe for concurrent use.
type Broker struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger
}

// New validates cfg, fills defaults and returns a broker.
func New(cfg Config) (*Broker, error) {
	c, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	b := &Broker{cfg: c, log: c.Logger, client: c.HTTPClient}
	if b.client == nil {
		// The verify call carries the login token: never follow a redirect with it.
		b.client = &http.Client{
			Timeout:       c.HTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if c.Store == nil {
		b.cfg.Store = memory.New()
		if c.Production {
			b.log.Warn("[sso-broker] Using the in-memory session store in production. Centralized logout only reaches this process; configure a shared Store.")
		}
	}
	if c.Production && strings.HasPrefix(c.SSODomain, "http://") {
		b.log.Warn("[sso-broker] SSO_DOMAIN is not https in production. Login tokens travel unencrypted.")
	}
	return b, nil
}

// Config returns the resolved configuration.
func (b *Broker) Config() Config { return b.cfg }

// Store returns the session store.
func (b *Broker) Store() Store { return b.cfg.Store }

// ---------------------------------------------------------------------------
// Routing

func (b *Broker) routePath(name RouteName) string {
	r := b.cfg.Routes
	switch name {
	case RouteLogin:
		return r.Login
	case RouteCallback:
		return r.Callback
	case RouteLogout:
		return r.Logout
	case RouteRemoteLogout:
		return r.RemoteLogout
	case RouteCheck:
		return r.Check
	case RouteUser:
		return r.User
	case RouteSwitchRole:
		return r.SwitchRole
	case RouteForbidden:
		return r.Forbidden
	case RouteExchange:
		return r.Exchange
	}
	return ""
}

var routeOrder = []RouteName{RouteLogin, RouteCallback, RouteLogout, RouteRemoteLogout, RouteCheck, RouteUser, RouteSwitchRole, RouteForbidden, RouteExchange}

// MatchRoute finds the broker route for a path. token is set for
// "{callback}/{token}". ok is false when the path is not a broker route.
func (b *Broker) MatchRoute(path string) (name RouteName, token string, ok bool) {
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}
	for _, n := range routeOrder {
		if b.routePath(n) == path {
			return n, "", true
		}
	}
	prefix := b.cfg.Routes.Callback + "/"
	if raw, found := strings.CutPrefix(path, prefix); found && raw != "" && !strings.Contains(raw, "/") {
		if t, err := url.PathUnescape(raw); err == nil {
			raw = t
		}
		return RouteCallback, raw, true
	}
	return "", "", false
}

// Dispatch serves a broker route. handled is false when the path is not a
// broker route, so the caller can fall through to its own handlers.
func (b *Broker) Dispatch(req Request) (res *Result, handled bool) {
	name, token, ok := b.MatchRoute(req.URL().EscapedPath())
	if !ok {
		return nil, false
	}
	if allowed := routeMethods[name]; !slices.Contains(allowed, strings.ToUpper(req.Method())) {
		r := jsonResult(map[string]string{"error": "Method Not Allowed"}, http.StatusMethodNotAllowed)
		r.Header.Set("Allow", strings.Join(allowed, ", "))
		return r, true
	}
	return b.HandleRoute(name, req, token), true
}

// HandleRoute runs one broker route by name, for frameworks that already did the routing.
func (b *Broker) HandleRoute(name RouteName, req Request, token string) *Result {
	var (
		res *Result
		err error
	)
	switch name {
	case RouteLogin:
		if req.URL().Query().Get("mode") == "token" {
			res, err = b.startTokenLogin(req)
		} else {
			res, err = b.Login(req, LoginOptions{})
		}
	case RouteExchange:
		res, err = b.exchange(req)
	case RouteCallback:
		return b.Callback(req, token)
	case RouteLogout:
		res, err = b.Logout(req)
	case RouteRemoteLogout:
		res, err = b.RemoteLogout(req)
	case RouteCheck:
		res, err = b.check(req)
	case RouteUser:
		res, err = b.user(req)
	case RouteSwitchRole:
		res, err = b.switchRole(req)
	case RouteForbidden:
		return b.forbidden(req)
	default:
		return jsonResult(map[string]string{"error": "Not Found"}, http.StatusNotFound)
	}
	if err != nil {
		return b.handleError(req, err)
	}
	return res
}

// ---------------------------------------------------------------------------
// Guard

// GuardOptions configures Authenticate and the Require* middleware.
type GuardOptions struct {
	// Roles required. Empty means any authenticated user.
	Roles []string
	// All requires every role instead of any (Laravel sso.role:a,b means any).
	All bool
	// JSON forces 401/403 JSON answers instead of redirects. When nil it is
	// detected from the Accept and X-Requested-With headers.
	JSON *bool
	// ReturnTo is where to land after login. When nil, the current URL is
	// used for GET and HEAD requests.
	ReturnTo *string
}

// Authenticate checks the request (Laravel middleware sso.auth and sso.role).
// On success it returns the session and a nil Result. On failure the session
// may be nil and Result holds the redirect to the SSO server (browsers) or a
// 401/403 JSON answer (APIs), which the caller must write as-is.
func (b *Broker) Authenticate(req Request, opt GuardOptions) (*Session, *Result) {
	sess, err := b.SessionFromRequest(req)
	if err != nil {
		return nil, b.handleError(req, err)
	}
	wantJSON := ExpectsJSON(req)
	if _, bearer := b.bearerSessionID(req); bearer {
		wantJSON = true
	}
	if opt.JSON != nil {
		wantJSON = *opt.JSON
	}
	if sess == nil {
		if wantJSON {
			return nil, jsonResult(map[string]string{
				"error":   "Unauthenticated",
				"message": b.cfg.Messages.Unauthenticated,
				"login":   b.LoginURL(""),
			}, http.StatusUnauthorized)
		}
		var returnTo *string
		if opt.ReturnTo != nil {
			returnTo = opt.ReturnTo
		} else if m := strings.ToUpper(req.Method()); m == "GET" || m == "HEAD" {
			u := req.URL()
			current := u.EscapedPath()
			if u.RawQuery != "" {
				current += "?" + u.RawQuery
			}
			returnTo = &current
		} else {
			empty := ""
			returnTo = &empty
		}
		res, err := b.Login(req, LoginOptions{ReturnTo: returnTo, Force: true})
		if err != nil {
			return nil, b.handleError(req, err)
		}
		return nil, res
	}
	if len(opt.Roles) > 0 {
		allowed := sess.HasAnyRole(opt.Roles...)
		if opt.All {
			allowed = sess.HasAllRoles(opt.Roles...)
		}
		if !allowed {
			if wantJSON {
				return sess, jsonResult(map[string]string{"error": "Unauthorized", "message": b.cfg.Messages.NotAuthorizedPage}, http.StatusForbidden)
			}
			return sess, redirectResult(b.ForbiddenURL("forbidden"))
		}
	}
	return sess, nil
}

// ---------------------------------------------------------------------------
// Login and callback

// LoginOptions configures Login.
type LoginOptions struct {
	// ReturnTo is a same-origin path or URL to land on after login. When nil
	// the ?returnTo= query parameter is used.
	ReturnTo *string
	// Force starts a new SSO login even when a session already exists.
	Force bool
}

// redirectPayload is the JWT sent to the SSO server. Field order matches the
// Laravel SDK.
type redirectPayload struct {
	Redirect       string  `json:"redirect"`
	URLToRedirect  *string `json:"urlToRedirect"`
	LogoutLink     string  `json:"logoutLink"`
	KodeBroker     string  `json:"kode_broker"`
	SessionRequest string  `json:"sessionRequest"`
}

// Login redirects the browser to the SSO server (Laravel redirectToSSO).
func (b *Broker) Login(req Request, opt LoginOptions) (*Result, error) {
	base, err := b.PublicBase(req)
	if err != nil {
		return nil, err
	}
	requested := req.URL().Query().Get("returnTo")
	if opt.ReturnTo != nil {
		requested = *opt.ReturnTo
	}
	returnTo := safeRedirect(requested, base)

	if !opt.Force {
		sess, err := b.SessionFromRequest(req)
		if err != nil {
			return nil, err
		}
		if sess != nil {
			return redirectResult(firstNonEmpty(returnTo, b.cfg.RedirectAfterLogin)), nil
		}
	}

	state, _ := req.Cookie(b.cfg.Cookie.StateName)
	if !isValidID(state) {
		state = randomID()
	}
	res, err := b.ssoRedirect(req, state, returnTo)
	if err != nil {
		return nil, err
	}
	// A cookie-mode login replaces any token-mode login left in this browser.
	if _, pending := req.Cookie(b.tokenCookieName()); pending {
		res.Cookies = append(res.Cookies, b.deleteCookie(req, b.tokenCookieName()))
	}
	return res, nil
}

// ssoRedirect builds the redirect to the SSO server and sets the state cookie.
// returnTo is a validated same-origin path or URL, or "".
func (b *Broker) ssoRedirect(req Request, state, returnTo string) (*Result, error) {
	base, err := b.PublicBase(req)
	if err != nil {
		return nil, err
	}
	var urlToRedirect *string
	if returnTo != "" {
		abs := returnTo
		if strings.HasPrefix(abs, "/") {
			abs = base + abs
		}
		urlToRedirect = &abs
	}
	token, err := jwt.Encode(redirectPayload{
		Redirect:       base + b.cfg.Routes.Callback,
		URLToRedirect:  urlToRedirect,
		LogoutLink:     firstNonEmpty(b.cfg.LogoutLink, base+b.cfg.Routes.RemoteLogout),
		KodeBroker:     b.cfg.BrokerCode,
		SessionRequest: state,
	}, b.cfg.JWTSecret)
	if err != nil {
		return nil, err
	}
	res := redirectResult(b.cfg.SSODomain + "/authBroker/" + token)
	res.Cookies = append(res.Cookies, b.cookie(req, b.cfg.Cookie.StateName, state, b.cfg.Session.StateTTL))
	return res, nil
}

// Callback handles the redirect back from the SSO server (Laravel
// handleCallback). token is the path token ("{callback}/{token}"); when empty
// it is read from the authData parameter.
func (b *Broker) Callback(req Request, token string) *Result {
	res, err := b.callback(req, token)
	if err != nil {
		return b.handleError(req, err)
	}
	return res
}

func (b *Broker) callback(req Request, token string) (*Result, error) {
	ctx := req.Context()
	msg := b.cfg.Messages
	authData := firstNonEmpty(token, req.FormValue("authData"))
	if authData == "" {
		return nil, newError(CodeMissingToken, "Missing authentication token", nil, nil)
	}

	verified, err := b.verifyToken(ctx, authData)
	if err != nil {
		return nil, err
	}
	data, isString := verified.Data.(string)
	if isPHPEmpty(verified.Status) || isPHPEmpty(verified.Data) || !isString {
		return nil, newError(CodeInvalidToken, msg.InvalidToken, nil, nil)
	}
	claims, err := jwt.Decode(data, b.cfg.JWTSecret, jwt.DecodeOptions{Now: b.cfg.Now})
	if err != nil {
		return nil, newError(CodeInvalidToken, msg.InvalidTokenData, nil, err)
	}
	payload := Payload(claims)
	// A token issued for another application must not log the user in here.
	if kb, ok := payload["kode_broker"].(string); ok && kb != "" && kb != b.cfg.BrokerCode {
		return nil, newError(CodeInvalidToken, msg.InvalidTokenData, payload,
			fmt.Errorf("token was issued for broker %q, this app is %q", kb, b.cfg.BrokerCode))
	}

	base, err := b.PublicBase(req)
	if err != nil {
		return nil, err
	}
	target := firstNonEmpty(safeRedirect(payload.str("urlToRedirect"), base), b.cfg.RedirectAfterLogin)

	state, _ := req.Cookie(b.cfg.Cookie.StateName)
	if !isValidID(state) || payload.str("sessionRequest") != state {
		// A second tab that started login at the same time: the first callback
		// already created a session for the same user.
		existing, err := b.SessionFromRequest(req)
		if err != nil {
			return nil, err
		}
		if existing != nil && existing.SSOUserID != "" && existing.SSOUserID == idString(payload.UserMap()["id"]) {
			return redirectResult(target), nil
		}
		return nil, newError(CodeSessionMismatch, msg.InvalidSession, payload, nil)
	}

	roles := b.resolveRoles(payload)
	hc := HookContext{Payload: payload, Roles: roles, Request: req}
	allowed := len(roles) > 0
	if b.cfg.Hooks.Authorize != nil {
		allowed, err = b.cfg.Hooks.Authorize(ctx, hc)
		if err != nil {
			return nil, newError(CodeHookFailed, "The Authorize hook failed", payload, err)
		}
	}
	if !allowed {
		return nil, newError(CodeNotAuthorized, msg.NotAuthorizedApp, payload, nil)
	}
	extra := map[string]any{}
	if b.cfg.Hooks.OnLogin != nil {
		got, err := b.cfg.Hooks.OnLogin(ctx, hc)
		if err != nil {
			return nil, newError(CodeHookFailed, "The OnLogin hook failed", payload, err)
		}
		if got != nil {
			extra = got
		}
	}

	if tl := b.pendingTokenLogin(req, state); tl != nil {
		// Token mode: no cookie. The secret created here is thrown away; the
		// client gets its own token when it exchanges the code.
		provisional, err := b.createSession(ctx, payload, roles, state, extra)
		if err != nil {
			return nil, err
		}
		return b.finishTokenLogin(req, tl, hashID(provisional))
	}

	if previous, ok := b.cookieSessionID(req); ok {
		if _, err := b.removeSession(ctx, previous, nil); err != nil {
			return nil, err
		}
	}
	cookieValue, err := b.createSession(ctx, payload, roles, state, extra)
	if err != nil {
		return nil, err
	}
	res := redirectResult(target)
	res.Cookies = append(res.Cookies,
		b.cookie(req, b.cfg.Cookie.Name, cookieValue, b.cfg.Cookie.MaxAge),
		b.deleteCookie(req, b.cfg.Cookie.StateName),
	)
	return res, nil
}

func (b *Broker) verifyToken(ctx context.Context, token string) (*VerifyResponse, error) {
	if b.cfg.Hooks.Verifier != nil {
		v, err := b.cfg.Hooks.Verifier(ctx, token)
		if err != nil {
			var e *Error
			if errors.As(err, &e) {
				return nil, e
			}
			return nil, newError(CodeServerError, b.cfg.Messages.ServerError, nil, err)
		}
		if v == nil {
			v = &VerifyResponse{}
		}
		return v, nil
	}
	ctx, cancel := context.WithTimeout(ctx, b.cfg.HTTPTimeout)
	defer cancel()
	form := url.Values{"token": {token}}.Encode()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.SSODomain+"/api/v1/auth/jwt/verify", strings.NewReader(form))
	if err != nil {
		return nil, newError(CodeServerError, b.cfg.Messages.ServerError, nil, err)
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	resp, err := b.client.Do(httpReq)
	if err != nil {
		return nil, newError(CodeServerError, b.cfg.Messages.ServerError, nil, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, newError(CodeServerError, b.cfg.Messages.ServerError, nil, fmt.Errorf("SSO server answered HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, newError(CodeServerError, b.cfg.Messages.ServerError, nil, err)
	}
	var v VerifyResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return &VerifyResponse{}, nil
	}
	return &v, nil
}

func (b *Broker) resolveRoles(p Payload) []string {
	var roles []string
	if b.cfg.Hooks.ResolveRoles != nil {
		roles = b.cfg.Hooks.ResolveRoles(p)
	} else {
		roles = defaultResolveRoles(p)
	}
	if roles == nil {
		roles = []string{}
	}
	return roles
}

// ---------------------------------------------------------------------------
// Logout

// Logout ends the user's session (Laravel logoutAndRedirect) and redirects to
// SSOLogoutURL when set, else RedirectAfterLogout.
func (b *Broker) Logout(req Request) (*Result, error) {
	if id, ok := b.requestSessionID(req); ok {
		if _, err := b.endSession(req.Context(), id, LogoutByUser); err != nil {
			return nil, err
		}
	}
	target := firstNonEmpty(b.cfg.SSOLogoutURL, b.cfg.RedirectAfterLogout)
	var res *Result
	_, bearer := b.bearerSessionID(req)
	if bearer || ExpectsJSON(req) {
		res = jsonResult(map[string]any{"success": true, "redirect": target}, http.StatusOK)
	} else {
		res = redirectResult(target)
	}
	res.Cookies = append(res.Cookies, b.deleteCookie(req, b.cfg.Cookie.Name))
	return res, nil
}

// RemoteLogout is called by the SSO server for centralized logout (Laravel
// logout). It ends the session identified by the sessionId parameter (the
// sessionRequest sent at login) and the caller's own session, if any.
func (b *Broker) RemoteLogout(req Request) (*Result, error) {
	ctx := req.Context()
	destroyed := false
	// sessionRequest values are always generated by randomID; anything else is
	// rejected before it reaches the store.
	if sessionRequest := req.FormValue("sessionId"); isValidID(sessionRequest) {
		raw, err := b.cfg.Store.Get(ctx, refPrefix+sessionRequest)
		if err != nil {
			return nil, err
		}
		var ref struct {
			SessionID string `json:"sessionId"`
		}
		if raw != nil && json.Unmarshal(raw, &ref) == nil && isValidID(ref.SessionID) {
			ok, err := b.endSession(ctx, ref.SessionID, LogoutByRemote)
			if err != nil {
				return nil, err
			}
			destroyed = ok
		}
		if err := b.cfg.Store.Delete(ctx, refPrefix+sessionRequest); err != nil {
			return nil, err
		}
	}
	current, hasCurrent := b.cookieSessionID(req)
	if hasCurrent {
		ok, err := b.endSession(ctx, current, LogoutByRemote)
		if err != nil {
			return nil, err
		}
		destroyed = destroyed || ok
	}
	var res *Result
	if acceptsHTML(req) {
		res = redirectResult(b.cfg.RedirectAfterLogout)
	} else {
		res = jsonResult(map[string]any{"message": "Logged out successfully", "destroyed": destroyed}, http.StatusOK)
	}
	if hasCurrent {
		res.Cookies = append(res.Cookies, b.deleteCookie(req, b.cfg.Cookie.Name))
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// JSON routes and pages

func (b *Broker) check(req Request) (*Result, error) {
	sess, err := b.SessionFromRequest(req)
	if err != nil {
		return nil, err
	}
	return jsonResult(b.SerializeSession(sess), http.StatusOK), nil
}

func (b *Broker) user(req Request) (*Result, error) {
	sess, err := b.SessionFromRequest(req)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return jsonResult(map[string]string{"error": "Not authenticated"}, http.StatusUnauthorized), nil
	}
	return jsonResult(b.SerializeSession(sess), http.StatusOK), nil
}

func (b *Broker) switchRole(req Request) (*Result, error) {
	if !strings.Contains(strings.ToLower(req.Header("Content-Type")), "application/json") {
		return jsonResult(map[string]string{"error": "Unsupported Media Type", "message": `Send JSON: { "role": "..." }`}, http.StatusUnsupportedMediaType), nil
	}
	sess, err := b.SessionFromRequest(req)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return jsonResult(map[string]string{"error": "Not authenticated"}, http.StatusUnauthorized), nil
	}
	var body struct {
		Role any `json:"role"`
	}
	_ = req.DecodeJSON(&body)
	role, ok := body.Role.(string)
	if !ok || !sess.HasRole(role) {
		return jsonResult(map[string]string{"error": "Forbidden", "message": "Role is not assigned to this user"}, http.StatusForbidden), nil
	}
	updated, err := b.UpdateSession(req.Context(), sess.ID, SessionPatch{DefaultRole: &role})
	if err != nil {
		return nil, err
	}
	return jsonResult(b.SerializeSession(updated), http.StatusOK), nil
}

func (b *Broker) forbidden(req Request) *Result {
	message := b.cfg.Messages.NotAuthorizedPage
	if req.URL().Query().Get("reason") == "not_authorized" {
		message = b.cfg.Messages.NotAuthorizedApp
	}
	if ExpectsJSON(req) {
		return jsonResult(map[string]string{"error": "Forbidden", "message": message}, http.StatusForbidden)
	}
	return htmlResult(errorPage(http.StatusForbidden, "Akses Ditolak", message,
		link{b.cfg.RedirectAfterLogin, "Kembali"},
		link{b.RouteURL(RouteLogout), "Keluar"},
	), http.StatusForbidden)
}

// SerializeSession returns the JSON exposed to browsers. It never includes the session id.
func (b *Broker) SerializeSession(s *Session) any {
	if s == nil {
		return ClientSession{Roles: []string{}}
	}
	def := ClientSession{
		Authenticated: true,
		User:          s.User,
		Roles:         s.Roles,
		SSOUserID:     s.rawUserID,
	}
	if s.DefaultRole != "" {
		role := s.DefaultRole
		def.DefaultRole = &role
	}
	if b.cfg.Hooks.SerializeSession != nil {
		return b.cfg.Hooks.SerializeSession(s, def)
	}
	return def
}

// handleError turns an error into a response. Errors that are not *Error are
// logged and answered with 500.
func (b *Broker) handleError(req Request, err error) *Result {
	var e *Error
	if !errors.As(err, &e) {
		b.log.Error("[sso-broker] internal error", "error", err)
		if ExpectsJSON(req) {
			return jsonResult(map[string]string{"error": "Internal Server Error"}, http.StatusInternalServerError)
		}
		return htmlResult(errorPage(http.StatusInternalServerError, "Terjadi Kesalahan", "Silakan coba beberapa saat lagi.",
			link{b.RouteURL(RouteLogin), "Coba login lagi"}), http.StatusInternalServerError)
	}
	if b.cfg.Hooks.OnError != nil {
		if custom := b.cfg.Hooks.OnError(req, e); custom != nil {
			return custom
		}
	}
	level := slog.LevelWarn
	if e.Code == CodeServerError || e.Code == CodeMisconfigured || e.Code == CodeHookFailed {
		level = slog.LevelError
	}
	attrs := []any{"code", string(e.Code)}
	if e.Err != nil {
		attrs = append(attrs, "cause", e.Err)
	}
	b.log.Log(req.Context(), level, "[sso-broker] "+e.Message, attrs...)

	switch e.Code {
	case CodeMissingToken:
		return redirectResult(b.cfg.BaseURL + "/")
	case CodeServerError:
		return redirectResult(b.cfg.SSODomain)
	case CodeNotAuthorized:
		return redirectResult(b.ForbiddenURL("not_authorized"))
	}
	status := e.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	// Configuration and hook details go to the log, not to the visitor.
	message := e.Message
	if e.Code == CodeMisconfigured || e.Code == CodeHookFailed {
		message = "Login SSO belum dapat diproses. Silakan hubungi admin aplikasi."
	}
	if ExpectsJSON(req) {
		return jsonResult(map[string]string{"error": string(e.Code), "message": message}, status)
	}
	return htmlResult(errorPage(status, "Login Gagal", message, link{b.RouteURL(RouteLogin), "Coba login lagi"}), status)
}

// ---------------------------------------------------------------------------
// URLs

// RouteURL returns the path of a route, or an absolute URL when BaseURL is set.
func (b *Broker) RouteURL(name RouteName) string {
	return b.cfg.BaseURL + b.routePath(name)
}

// LoginURL is the login route, with ?returnTo= when returnTo is not empty.
func (b *Broker) LoginURL(returnTo string) string {
	u := b.RouteURL(RouteLogin)
	if returnTo != "" {
		u = appendQuery(u, "returnTo", returnTo)
	}
	return u
}

// LogoutURL is the user logout route.
func (b *Broker) LogoutURL() string { return b.RouteURL(RouteLogout) }

// ForbiddenURL is NotAuthorizedURL (or the built-in page) with ?reason=.
func (b *Broker) ForbiddenURL(reason string) string {
	return appendQuery(firstNonEmpty(b.cfg.NotAuthorizedURL, b.RouteURL(RouteForbidden)), "reason", reason)
}

// PublicBase returns the public base URL of the app for req, without a trailing slash.
func (b *Broker) PublicBase(req Request) (string, error) {
	if b.cfg.BaseURL != "" {
		return b.cfg.BaseURL, nil
	}
	if req == nil {
		return "", newError(CodeMisconfigured, "BaseURL is required when no request is available (set SSO_BASE_URL or APP_URL)", nil, nil)
	}
	u := req.URL()
	scheme, host := u.Scheme, u.Host
	if b.cfg.TrustProxy {
		if p := firstHeaderValue(req.Header("X-Forwarded-Proto")); p != "" {
			scheme = strings.ToLower(p)
		}
		if h := firstHeaderValue(req.Header("X-Forwarded-Host")); h != "" {
			host = h
		}
	} else if !isLoopbackHost(host) {
		// The Host header is chosen by the client. Using it for the callback
		// URL would let an attacker receive another user's login token.
		return "", newError(CodeMisconfigured, "BaseURL is required when the app is not opened on localhost (set APP_URL or SSO_BASE_URL)", nil, nil)
	}
	if scheme == "" {
		scheme = "http"
	}
	if (scheme != "http" && scheme != "https") || !hostPattern.MatchString(host) {
		return "", newError(CodeMisconfigured, "cannot determine the public URL of the app (set APP_URL or SSO_BASE_URL)", nil, nil)
	}
	return scheme + "://" + host, nil
}

var hostPattern = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$`)

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func firstHeaderValue(v string) string {
	return strings.TrimSpace(strings.SplitN(v, ",", 2)[0])
}

// ---------------------------------------------------------------------------
// Cookies

func (b *Broker) cookie(req Request, name, value string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     b.cfg.Cookie.Path,
		Domain:   b.cfg.Cookie.Domain,
		HttpOnly: true,
		SameSite: b.cfg.Cookie.SameSite,
		Secure:   b.secure(req),
	}
	if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
		if c.MaxAge == 0 {
			c.MaxAge = 1
		}
	}
	return c
}

func (b *Broker) deleteCookie(req Request, name string) *http.Cookie {
	c := b.cookie(req, name, "", 0)
	c.MaxAge = -1
	return c
}

func (b *Broker) secure(req Request) bool {
	switch b.cfg.Cookie.Secure {
	case SecureAlways:
		return true
	case SecureNever:
		return false
	}
	base, err := b.PublicBase(req)
	return err == nil && strings.HasPrefix(base, "https:")
}

// ---------------------------------------------------------------------------
// Sessions

// SessionFromRequest returns the session of the request's cookie, or nil.
// Sliding expiration is applied.
func (b *Broker) SessionFromRequest(req Request) (*Session, error) {
	id, ok := b.requestSessionID(req)
	if !ok {
		return nil, nil
	}
	return b.GetSession(req.Context(), id)
}

// requestSessionID reads the session id from "Authorization: Bearer" (token
// mode) or else from the session cookie.
func (b *Broker) requestSessionID(req Request) (string, bool) {
	if id, present := b.bearerSessionID(req); present {
		return id, id != ""
	}
	return b.cookieSessionID(req)
}

// cookieSessionID returns the session id for the request's session cookie.
// The cookie holds a random secret; the id is its SHA-256 hash. Only the hash
// is written to the store, so a leaked store or log cannot be used to take
// over a session.
func (b *Broker) cookieSessionID(req Request) (string, bool) {
	value, ok := req.Cookie(b.cfg.Cookie.Name)
	if !ok || !isValidID(value) {
		return "", false
	}
	return hashID(value), true
}

// GetSession loads a session by id (Session.ID). It returns nil when the session is
// missing or expired. Sliding expiration is applied.
func (b *Broker) GetSession(ctx context.Context, id string) (*Session, error) {
	if !isValidID(id) {
		return nil, nil
	}
	rec, err := b.loadSession(ctx, id, true)
	if err != nil || rec == nil {
		return nil, err
	}
	return rec.toSession(id), nil
}

// SessionPatch is a change applied by UpdateSession.
type SessionPatch struct {
	// Extra is shallow-merged into Session.Extra.
	Extra map[string]any
	// DefaultRole changes the active role. It must be one of the session's roles.
	DefaultRole *string
}

// UpdateSession changes the extra data and/or the active role of a session.
// It returns nil when the session does not exist.
func (b *Broker) UpdateSession(ctx context.Context, id string, patch SessionPatch) (*Session, error) {
	rec, err := b.loadSession(ctx, id, false)
	if err != nil || rec == nil {
		return nil, err
	}
	if patch.DefaultRole != nil {
		if !slices.Contains(rec.Roles, *patch.DefaultRole) {
			return nil, fmt.Errorf("sso-broker: role %q is not assigned to this session", *patch.DefaultRole)
		}
		role := *patch.DefaultRole
		rec.DefaultRole = &role
	}
	if len(patch.Extra) > 0 {
		if rec.Extra == nil {
			rec.Extra = map[string]any{}
		}
		for k, v := range patch.Extra {
			rec.Extra[k] = v
		}
	}
	now := b.cfg.Now()
	rec.LastActivityAt = now.UnixMilli()
	alive, err := b.saveExisting(ctx, id, rec, now)
	if err != nil || !alive {
		return nil, err
	}
	return rec.toSession(id), nil
}

// DestroySession deletes a session without running Hooks.OnLogout.
func (b *Broker) DestroySession(ctx context.Context, id string) error {
	_, err := b.removeSession(ctx, id, nil)
	return err
}

func (b *Broker) ttl(rec *record, now time.Time) time.Duration {
	s := b.cfg.Session
	remaining := min(s.IdleTimeout, time.UnixMilli(rec.LoginAt).Add(s.AbsoluteTimeout).Sub(now))
	if remaining < time.Second {
		remaining = time.Second
	}
	return remaining
}

func (b *Broker) saveRecord(ctx context.Context, id string, rec *record, now time.Time) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return b.cfg.Store.Set(ctx, sessionPrefix+id, raw, b.ttl(rec, now))
}

// saveExisting writes back a session that this request read earlier. When the
// session was ended in between (a logout on another request), the write would
// bring it back to life: the write is undone and alive is false.
func (b *Broker) saveExisting(ctx context.Context, id string, rec *record, now time.Time) (alive bool, err error) {
	if err := b.saveRecord(ctx, id, rec, now); err != nil {
		return false, err
	}
	revoked, err := b.cfg.Store.Get(ctx, revokedPrefix+id)
	if err != nil {
		return false, err
	}
	if revoked != nil {
		return false, b.cfg.Store.Delete(ctx, sessionPrefix+id)
	}
	return true, nil
}

// createSession stores a new session and returns the secret cookie value.
func (b *Broker) createSession(ctx context.Context, p Payload, roles []string, sessionRequest string, extra map[string]any) (string, error) {
	cookieValue := randomID()
	id := hashID(cookieValue)
	now := b.cfg.Now()
	rec := &record{
		V:              1,
		Payload:        p,
		Roles:          roles,
		SSOUserID:      p.UserMap()["id"],
		SessionRequest: sessionRequest,
		Extra:          extra,
		LoginAt:        now.UnixMilli(),
		LastActivityAt: now.UnixMilli(),
	}
	if len(roles) > 0 {
		role := roles[0]
		rec.DefaultRole = &role
	}
	if err := b.saveRecord(ctx, id, rec, now); err != nil {
		return "", err
	}
	ref, _ := json.Marshal(map[string]string{"sessionId": id})
	if err := b.cfg.Store.Set(ctx, refPrefix+sessionRequest, ref, b.cfg.Session.AbsoluteTimeout); err != nil {
		return "", err
	}
	return cookieValue, nil
}

func (b *Broker) readRecord(ctx context.Context, id string) (*record, error) {
	raw, err := b.cfg.Store.Get(ctx, sessionPrefix+id)
	if err != nil || raw == nil {
		return nil, err
	}
	var rec record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil || rec.V != 1 {
		return nil, nil
	}
	return &rec, nil
}

func (b *Broker) loadSession(ctx context.Context, id string, touch bool) (*record, error) {
	rec, err := b.readRecord(ctx, id)
	if err != nil || rec == nil {
		return nil, err
	}
	now := b.cfg.Now()
	s := b.cfg.Session
	if now.Sub(time.UnixMilli(rec.LastActivityAt)) > s.IdleTimeout || now.Sub(time.UnixMilli(rec.LoginAt)) > s.AbsoluteTimeout {
		if _, err := b.removeSession(ctx, id, rec); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if touch && now.Sub(time.UnixMilli(rec.LastActivityAt)) > s.TouchInterval {
		rec.LastActivityAt = now.UnixMilli()
		alive, err := b.saveExisting(ctx, id, rec, now)
		if err != nil {
			b.log.Warn("[sso-broker] could not refresh session activity", "error", err)
		} else if !alive {
			return nil, nil
		}
	}
	return rec, nil
}

func (b *Broker) removeSession(ctx context.Context, id string, known *record) (*record, error) {
	rec := known
	if rec == nil {
		var err error
		if rec, err = b.readRecord(ctx, id); err != nil {
			return nil, err
		}
	}
	// The mark goes first: a concurrent saveExisting that writes after the
	// Delete below is then sure to see it.
	if err := b.cfg.Store.Set(ctx, revokedPrefix+id, []byte("1"), revokedTTL); err != nil {
		return nil, err
	}
	if err := b.cfg.Store.Delete(ctx, sessionPrefix+id); err != nil {
		return nil, err
	}
	if rec != nil && rec.SessionRequest != "" {
		if err := b.cfg.Store.Delete(ctx, refPrefix+rec.SessionRequest); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

func (b *Broker) endSession(ctx context.Context, id string, reason LogoutReason) (bool, error) {
	rec, err := b.removeSession(ctx, id, nil)
	if err != nil || rec == nil {
		return false, err
	}
	if b.cfg.Hooks.OnLogout != nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					b.log.Error("[sso-broker] OnLogout hook panicked", "panic", r)
				}
			}()
			b.cfg.Hooks.OnLogout(ctx, rec.toSession(id), reason)
		}()
	}
	return true, nil
}
