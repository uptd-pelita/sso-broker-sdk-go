package ssobroker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Token mode serves backends that are only an API for a single-page app on
// another domain or for a mobile app. The SSO login still happens in the
// browser; what changes is how the session travels back:
//
//  1. The client opens {login}?mode=token&returnTo=...&code_challenge=...
//  2. After the SSO login the broker redirects to returnTo?code=...
//  3. The client POSTs {code, code_verifier} to the exchange route and gets a token.
//  4. API requests carry "Authorization: Bearer <token>".
//
// The token never appears in a URL, the code works once and for one minute,
// and PKCE (S256) is always required, so a stolen code is useless.

// TokenConfig enables token mode.
type TokenConfig struct {
	// Enabled turns on mode=token logins, the exchange route and Bearer
	// authentication (env SSO_TOKEN_MODE).
	Enabled bool
	// AllowedReturnTo lists where a login code may be sent: the URL of the
	// frontend ("https://app.baliprov.go.id") or the deep link of the mobile
	// app ("siwalatri://login"). returnTo must start with one of them
	// (env SSO_ALLOWED_RETURN_TO, comma separated). Required when Enabled.
	AllowedReturnTo []string
	// CodeTTL is how long a login code can be exchanged. Default 1 minute.
	CodeTTL time.Duration
}

// TakeStore is an optional Store extension: Take returns a value and deletes
// it in one atomic step (GETDEL in Redis, DELETE ... RETURNING in SQL). The
// broker uses it to make login codes strictly single-use; without it, it
// falls back to Get followed by Delete.
type TakeStore interface {
	Store
	Take(ctx context.Context, key string) ([]byte, error)
}

const codePrefix = "code:"

var (
	challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	verifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	forbiddenSchemes = map[string]bool{"javascript": true, "data": true, "file": true, "vbscript": true, "blob": true, "about": true}
)

func parseAllowedReturnTo(entries []string) ([]*url.URL, error) {
	var out []*url.URL
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || forbiddenSchemes[strings.ToLower(u.Scheme)] || u.User != nil {
			return nil, newError(CodeMisconfigured, "Token.AllowedReturnTo entry is not a valid URL: "+raw, nil, err)
		}
		if (u.Scheme == "http" || u.Scheme == "https") && u.Host == "" {
			return nil, newError(CodeMisconfigured, "Token.AllowedReturnTo entry needs a host: "+raw, nil, nil)
		}
		out = append(out, u)
	}
	return out, nil
}

// allowedReturnTo validates a token-mode returnTo against the allow-list.
func (b *Broker) allowedReturnTo(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 1024 {
		return "", false
	}
	for _, c := range raw {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.User != nil {
		return "", false
	}
	u.Fragment = ""
	for _, a := range b.cfg.allowedReturnTo {
		if !strings.EqualFold(u.Scheme, a.Scheme) || !strings.EqualFold(u.Host, a.Host) || u.Opaque != a.Opaque {
			continue
		}
		prefix := strings.TrimRight(a.Path, "/")
		if prefix == "" || u.Path == prefix || strings.HasPrefix(u.Path, prefix+"/") {
			return u.String(), true
		}
	}
	return "", false
}

// tokenLogin is what the browser carries through the SSO round trip in token mode.
type tokenLogin struct {
	State       string `json:"s"`
	ReturnTo    string `json:"r"`
	Challenge   string `json:"c"`
	ClientState string `json:"x,omitempty"`
}

func (b *Broker) tokenCookieName() string { return b.cfg.Cookie.StateName + "_token" }

func (b *Broker) badRequest(req Request, code, message string) *Result {
	if acceptsHTML(req) && !ExpectsJSON(req) {
		return htmlResult(errorPage(http.StatusBadRequest, "Permintaan Tidak Valid", message), http.StatusBadRequest)
	}
	return jsonResult(map[string]string{"error": code, "message": message}, http.StatusBadRequest)
}

// startTokenLogin handles {login}?mode=token.
func (b *Broker) startTokenLogin(req Request) (*Result, error) {
	if !b.cfg.Token.Enabled {
		return b.badRequest(req, "token_mode_disabled", "Mode token tidak diaktifkan pada aplikasi ini."), nil
	}
	q := req.URL().Query()
	returnTo, ok := b.allowedReturnTo(q.Get("returnTo"))
	if !ok {
		return b.badRequest(req, "invalid_return_to", "Alamat returnTo tidak terdaftar pada aplikasi ini."), nil
	}
	challenge := q.Get("code_challenge")
	if method := q.Get("code_challenge_method"); !challengePattern.MatchString(challenge) || (method != "" && method != "S256") {
		return b.badRequest(req, "invalid_code_challenge", "Parameter code_challenge (PKCE S256) wajib diisi."), nil
	}
	clientState := q.Get("state")
	if len(clientState) > 512 {
		return b.badRequest(req, "invalid_state", "Parameter state terlalu panjang."), nil
	}

	state, _ := req.Cookie(b.cfg.Cookie.StateName)
	if !isValidID(state) {
		state = randomID()
	}
	res, err := b.ssoRedirect(req, state, "")
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(tokenLogin{State: state, ReturnTo: returnTo, Challenge: challenge, ClientState: clientState})
	res.Cookies = append(res.Cookies, b.cookie(req, b.tokenCookieName(), base64.RawURLEncoding.EncodeToString(raw), b.cfg.Session.StateTTL))
	return res, nil
}

// pendingTokenLogin returns the token-mode login that belongs to state. The
// cookie is not signed, so returnTo is validated again here.
func (b *Broker) pendingTokenLogin(req Request, state string) *tokenLogin {
	if !b.cfg.Token.Enabled {
		return nil
	}
	value, ok := req.Cookie(b.tokenCookieName())
	if !ok {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil
	}
	var tl tokenLogin
	if json.Unmarshal(raw, &tl) != nil || tl.State != state || !challengePattern.MatchString(tl.Challenge) {
		return nil
	}
	returnTo, ok := b.allowedReturnTo(tl.ReturnTo)
	if !ok {
		return nil
	}
	tl.ReturnTo = returnTo
	return &tl
}

type codeRecord struct {
	SessionID string `json:"sessionId"`
	Challenge string `json:"challenge"`
}

// finishTokenLogin replaces the session cookie by a one-time code sent to returnTo.
func (b *Broker) finishTokenLogin(req Request, tl *tokenLogin, sessionID string) (*Result, error) {
	code := randomID()
	raw, _ := json.Marshal(codeRecord{SessionID: sessionID, Challenge: tl.Challenge})
	ttl := b.cfg.Token.CodeTTL
	if err := b.cfg.Store.Set(req.Context(), codePrefix+hashID(code), raw, ttl); err != nil {
		return nil, err
	}
	target := appendQuery(tl.ReturnTo, "code", code)
	if tl.ClientState != "" {
		target = appendQuery(target, "state", tl.ClientState)
	}
	res := redirectResult(target)
	res.Cookies = append(res.Cookies, b.deleteCookie(req, b.cfg.Cookie.StateName), b.deleteCookie(req, b.tokenCookieName()))
	return res, nil
}

func (b *Broker) take(ctx context.Context, key string) ([]byte, error) {
	if ts, ok := b.cfg.Store.(TakeStore); ok {
		return ts.Take(ctx, key)
	}
	raw, err := b.cfg.Store.Get(ctx, key)
	if err != nil || raw == nil {
		return nil, err
	}
	return raw, b.cfg.Store.Delete(ctx, key)
}

// exchange handles POST {exchange} with JSON {"code": "...", "code_verifier": "..."}.
func (b *Broker) exchange(req Request) (*Result, error) {
	if !b.cfg.Token.Enabled {
		return jsonResult(map[string]string{"error": "Not Found"}, http.StatusNotFound), nil
	}
	if !strings.Contains(strings.ToLower(req.Header("Content-Type")), "application/json") {
		return jsonResult(map[string]string{"error": "Unsupported Media Type", "message": `Send JSON: { "code": "...", "code_verifier": "..." }`}, http.StatusUnsupportedMediaType), nil
	}
	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	_ = req.DecodeJSON(&body)
	invalid := func(code string) *Result {
		return jsonResult(map[string]string{"error": code, "message": "Kode login tidak valid atau sudah kedaluwarsa."}, http.StatusBadRequest)
	}
	if !isValidID(body.Code) || !verifierPattern.MatchString(body.Verifier) {
		return invalid("invalid_request"), nil
	}
	ctx := req.Context()
	raw, err := b.take(ctx, codePrefix+hashID(body.Code))
	if err != nil {
		return nil, err
	}
	var cr codeRecord
	if raw == nil || json.Unmarshal(raw, &cr) != nil || !isValidID(cr.SessionID) {
		return invalid("invalid_grant"), nil
	}
	sum := sha256.Sum256([]byte(body.Verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(cr.Challenge)) != 1 {
		// Someone holds the code without the verifier: end the pending session.
		if _, err := b.removeSession(ctx, cr.SessionID, nil); err != nil {
			return nil, err
		}
		return invalid("invalid_grant"), nil
	}
	rec, err := b.loadSession(ctx, cr.SessionID, false)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return invalid("invalid_grant"), nil
	}

	// Give the session its final secret now, so the token is never stored.
	token := randomID()
	id := hashID(token)
	now := b.cfg.Now()
	rec.LastActivityAt = now.UnixMilli()
	if err := b.saveRecord(ctx, id, rec, now); err != nil {
		return nil, err
	}
	if err := b.cfg.Store.Delete(ctx, sessionPrefix+cr.SessionID); err != nil {
		return nil, err
	}
	remaining := time.UnixMilli(rec.LoginAt).Add(b.cfg.Session.AbsoluteTimeout).Sub(now)
	ref, _ := json.Marshal(map[string]string{"sessionId": id})
	if err := b.cfg.Store.Set(ctx, refPrefix+rec.SessionRequest, ref, max(remaining, time.Second)); err != nil {
		return nil, err
	}
	return jsonResult(map[string]any{
		"token":     token,
		"tokenType": "Bearer",
		"expiresIn": int(max(remaining, 0).Seconds()),
		"session":   b.SerializeSession(rec.toSession(id)),
	}, http.StatusOK), nil
}

// bearerSessionID returns the session id of an "Authorization: Bearer" header.
func (b *Broker) bearerSessionID(req Request) (id string, present bool) {
	if !b.cfg.Token.Enabled {
		return "", false
	}
	scheme, value, ok := strings.Cut(strings.TrimSpace(req.Header("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	value = strings.TrimSpace(value)
	if !isValidID(value) {
		return "", true
	}
	return hashID(value), true
}
