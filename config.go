package ssobroker

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultSSODomain is the production SSO server.
	DefaultSSODomain = "https://sso.baliprov.go.id"
	// DefaultJWTSecret is the default secret of the Laravel and Node.js SDKs,
	// and the one the SSO server uses unless it issued another to the app.
	DefaultJWTSecret = "SSO-JWT-SECRET-KEY"
)

// Routes are the paths served by the broker.
type Routes struct {
	Login        string // starts login, accepts ?returnTo=
	Callback     string // the SSO server redirects back here
	Logout       string // user-initiated logout
	RemoteLogout string // called by the SSO server (sent as logoutLink)
	Check        string // JSON authentication state, always 200
	User         string // JSON session, 401 when anonymous
	SwitchRole   string // POST JSON {"role": "..."}
	Forbidden    string // built-in 403 page
	Exchange     string // token mode: POST JSON {"code": "...", "code_verifier": "..."}
}

// DefaultRoutes keeps every route under /sso/*, like the Node.js SDK.
var DefaultRoutes = Routes{
	Login:        "/sso/login",
	Callback:     "/sso/callback",
	Logout:       "/sso/logout",
	RemoteLogout: "/sso/remote-logout",
	Check:        "/sso/check",
	User:         "/sso/user",
	SwitchRole:   "/sso/switch-role",
	Forbidden:    "/sso/forbidden",
	Exchange:     "/sso/exchange",
}

// SecureMode controls the Secure attribute of cookies.
type SecureMode int

const (
	// SecureAuto sets Secure when the public URL of the app is https.
	SecureAuto SecureMode = iota
	SecureAlways
	SecureNever
)

// CookieConfig configures the session and login-state cookies.
type CookieConfig struct {
	Name      string // default "sso_session" (env SSO_COOKIE_NAME)
	StateName string // default "sso_state"
	Domain    string // env SSO_COOKIE_DOMAIN, to share the session between subdomains
	Path      string // default "/"
	Secure    SecureMode
	// SameSite defaults to Lax. Strict breaks login, because the SSO server
	// redirects back from another site.
	SameSite http.SameSite
	// MaxAge of the session cookie. Zero means a browser-session cookie.
	MaxAge time.Duration
	// NoHostPrefix keeps the cookie names as they are. By default, when the
	// app runs on https with no Domain and Path "/", the names get the
	// "__Host-" prefix (sso_session becomes __Host-sso_session). Browsers do
	// not let another subdomain (another app on *.baliprov.go.id) write such a
	// cookie, so it cannot plant its own session or login state in this app.
	NoHostPrefix bool
}

const hostPrefix = "__Host-"

// useHostPrefix reports whether the cookies qualify for the "__Host-" prefix:
// always Secure, no Domain, Path "/".
func (c CookieConfig) useHostPrefix(baseURL string) bool {
	if c.NoHostPrefix || c.Domain != "" || c.Path != "/" || c.Secure == SecureNever {
		return false
	}
	return c.Secure == SecureAlways || strings.HasPrefix(baseURL, "https://")
}

func withHostPrefix(name string) string {
	if strings.HasPrefix(name, hostPrefix) || strings.HasPrefix(name, "__Secure-") {
		return name
	}
	return hostPrefix + name
}

// SessionConfig configures server-side session lifetimes.
type SessionConfig struct {
	IdleTimeout     time.Duration // default 2h (env SSO_SESSION_IDLE_TIMEOUT, seconds)
	AbsoluteTimeout time.Duration // default 12h (env SSO_SESSION_MAX_AGE, seconds)
	TouchInterval   time.Duration // activity is written back at most this often, default 1m
	StateTTL        time.Duration // lifetime of the login state cookie, default 1h
}

// Messages are the texts shown to users. Empty fields use the defaults.
type Messages struct {
	InvalidToken      string
	InvalidTokenData  string
	InvalidSession    string
	NotAuthorizedApp  string
	NotAuthorizedPage string
	Unauthenticated   string
	ServerError       string
}

// DefaultMessages are the texts used by the Laravel and Node.js SDKs.
var DefaultMessages = Messages{
	InvalidToken:      "Invalid JWT String data!",
	InvalidTokenData:  "Invalid JWT data!",
	InvalidSession:    "Invalid browser session!",
	NotAuthorizedApp:  "Anda tidak memiliki akses ke aplikasi ini",
	NotAuthorizedPage: "Anda tidak memiliki akses ke halaman ini",
	Unauthenticated:   "Unauthenticated",
	ServerError:       "Tidak dapat terhubung ke server SSO",
}

// LogoutReason tells Hooks.OnLogout who ended the session.
type LogoutReason string

const (
	LogoutByUser   LogoutReason = "user"
	LogoutByRemote LogoutReason = "remote"
)

// HookContext is passed to Hooks.Authorize and Hooks.OnLogin.
type HookContext struct {
	Payload Payload
	Roles   []string
	// Request is the callback request. Use HTTPRequest(hc.Request) to get the
	// *http.Request when the app runs on net/http, Gin, Echo or chi.
	Request Request
}

// VerifyResponse is the answer of POST {SSODomain}/api/v1/auth/jwt/verify.
type VerifyResponse struct {
	Status any `json:"status"`
	Data   any `json:"data"`
}

// Hooks customize the broker. They replace extending SSOBrokerManager
// (Laravel) or SSOBroker (Node.js). Every hook is optional.
type Hooks struct {
	// ResolveRoles extracts role names from the payload. Default: payload "roles".
	ResolveRoles func(p Payload) []string
	// Authorize decides whether the user may enter the application
	// (Laravel checkAuthorization). Default: at least one role.
	Authorize func(ctx context.Context, hc HookContext) (bool, error)
	// OnLogin runs after a successful login, before the session is saved
	// (Laravel afterSuccessfulAuth). The returned map is stored as Session.Extra.
	OnLogin func(ctx context.Context, hc HookContext) (map[string]any, error)
	// OnLogout runs when a session ends, by the user or by the SSO server.
	OnLogout func(ctx context.Context, s *Session, reason LogoutReason)
	// SerializeSession shapes the JSON of the check and user routes.
	SerializeSession func(s *Session, defaults ClientSession) any
	// OnError replaces the default error response. Return nil to keep the default.
	OnError func(req Request, err *Error) *Result
	// Verifier replaces the HTTP call to the SSO verify endpoint (tests, custom transport).
	Verifier func(ctx context.Context, token string) (*VerifyResponse, error)
}

// Store keeps sessions on the server. The broker only needs these three
// operations, so any database can be used (see package store/storetest).
type Store interface {
	// Get returns the stored value, or nil and no error when it is missing or expired.
	Get(ctx context.Context, key string) ([]byte, error)
	// Set creates or replaces a value that expires after ttl.
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Delete removes a value. It must not fail when the key does not exist.
	Delete(ctx context.Context, key string) error
}

// Config configures a Broker. Zero values are replaced by defaults in New.
// Use ConfigFromEnv to start from the SSO_* environment variables.
type Config struct {
	SSODomain  string // env SSO_DOMAIN, default https://sso.baliprov.go.id
	BrokerCode string // env SSO_BROKER_CODE, required
	JWTSecret  string // env SSO_JWT_SECRET, default SSO-JWT-SECRET-KEY
	// BaseURL is the public URL of the app, e.g. https://survei.baliprov.go.id
	// (env SSO_BASE_URL or APP_URL). It may be left empty only while developing
	// on localhost; for any other host it is required, because the Host header
	// of a request cannot be trusted.
	BaseURL string
	// TrustProxy derives the public URL from X-Forwarded-Proto/Host when
	// BaseURL is empty (env SSO_TRUST_PROXY). Enable it only when the reverse
	// proxy overwrites those headers.
	TrustProxy bool

	Routes              Routes
	RedirectAfterLogin  string // env SSO_REDIRECT_AFTER_LOGIN, default "/"
	RedirectAfterLogout string // env SSO_REDIRECT_AFTER_LOGOUT, default "/"
	NotAuthorizedURL    string // env SSO_NOT_AUTHORIZED_URL, empty = built-in page
	SSOLogoutURL        string // env SSO_LOGOUT_URL, SSO server logout after a local logout
	LogoutLink          string // env SSO_LOGOUT_LINK, default {BaseURL}{Routes.RemoteLogout}

	HTTPTimeout time.Duration // env SSO_HTTP_TIMEOUT (seconds), default 30s
	HTTPClient  *http.Client  // custom client (proxy, TLS); its Timeout is respected

	// Store keeps sessions. Default: in-memory store (development only).
	Store Store

	Cookie  CookieConfig
	Session SessionConfig
	// Token enables token mode for API backends (SPA on another domain, mobile apps).
	Token    TokenConfig
	Hooks    Hooks
	Messages Messages

	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Production enables warnings for unsafe settings. ConfigFromEnv sets it
	// when APP_ENV or GO_ENV is "production".
	Production bool

	// Now overrides the clock (tests).
	Now func() time.Time

	allowedReturnTo []*url.URL
}

// ConfigFromEnv reads the SSO_* environment variables used by the Laravel and
// Node.js SDKs, so an existing .env can be reused.
func ConfigFromEnv() Config {
	return configFromLookup(os.Getenv)
}

func configFromLookup(env func(string) string) Config {
	cfg := Config{
		SSODomain:           env("SSO_DOMAIN"),
		BrokerCode:          env("SSO_BROKER_CODE"),
		JWTSecret:           env("SSO_JWT_SECRET"),
		BaseURL:             firstNonEmpty(env("SSO_BASE_URL"), env("APP_URL")),
		TrustProxy:          parseBool(env("SSO_TRUST_PROXY")),
		RedirectAfterLogin:  env("SSO_REDIRECT_AFTER_LOGIN"),
		RedirectAfterLogout: env("SSO_REDIRECT_AFTER_LOGOUT"),
		NotAuthorizedURL:    env("SSO_NOT_AUTHORIZED_URL"),
		SSOLogoutURL:        env("SSO_LOGOUT_URL"),
		LogoutLink:          env("SSO_LOGOUT_LINK"),
		HTTPTimeout:         parseSeconds(env("SSO_HTTP_TIMEOUT")),
		Cookie: CookieConfig{
			Name:   env("SSO_COOKIE_NAME"),
			Domain: env("SSO_COOKIE_DOMAIN"),
		},
		Session: SessionConfig{
			IdleTimeout:     parseSeconds(env("SSO_SESSION_IDLE_TIMEOUT")),
			AbsoluteTimeout: parseSeconds(env("SSO_SESSION_MAX_AGE")),
		},
	}
	cfg.Token.Enabled = parseBool(env("SSO_TOKEN_MODE"))
	if list := env("SSO_ALLOWED_RETURN_TO"); list != "" {
		cfg.Token.AllowedReturnTo = strings.Split(list, ",")
	}
	if cb := env("SSO_CALLBACK_ROUTE"); cb != "" {
		cfg.Routes.Callback = cb
	}
	appEnv := strings.ToLower(firstNonEmpty(env("APP_ENV"), env("GO_ENV")))
	cfg.Production = appEnv == "production" || appEnv == "prod"
	return cfg
}

// withDefaults fills zero values and validates the configuration.
func (c Config) withDefaults() (Config, error) {
	c.SSODomain = strings.TrimRight(firstNonEmpty(c.SSODomain, DefaultSSODomain), "/")
	if err := checkAbsoluteURL("SSODomain", c.SSODomain); err != nil {
		return c, err
	}
	if strings.TrimSpace(c.BrokerCode) == "" {
		return c, newError(CodeMisconfigured, "SSO broker code is not configured (set SSO_BROKER_CODE or Config.BrokerCode)", nil, nil)
	}
	c.JWTSecret = firstNonEmpty(c.JWTSecret, DefaultJWTSecret)
	if c.BaseURL != "" {
		c.BaseURL = strings.TrimRight(c.BaseURL, "/")
		if err := checkAbsoluteURL("BaseURL", c.BaseURL); err != nil {
			return c, err
		}
	} else if c.Production && !c.TrustProxy {
		return c, newError(CodeMisconfigured, "BaseURL is required in production (set APP_URL or SSO_BASE_URL to the public URL of the app)", nil, nil)
	}

	d := DefaultRoutes
	r := &c.Routes
	for _, f := range []struct {
		v   *string
		def string
	}{
		{&r.Login, d.Login}, {&r.Callback, d.Callback}, {&r.Logout, d.Logout},
		{&r.RemoteLogout, d.RemoteLogout}, {&r.Check, d.Check}, {&r.User, d.User},
		{&r.SwitchRole, d.SwitchRole}, {&r.Forbidden, d.Forbidden}, {&r.Exchange, d.Exchange},
	} {
		p := firstNonEmpty(*f.v, f.def)
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if len(p) > 1 {
			p = strings.TrimRight(p, "/")
		}
		*f.v = p
	}

	c.RedirectAfterLogin = firstNonEmpty(c.RedirectAfterLogin, "/")
	c.RedirectAfterLogout = firstNonEmpty(c.RedirectAfterLogout, "/")
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = 30 * time.Second
	}

	c.Cookie.Name = firstNonEmpty(c.Cookie.Name, "sso_session")
	c.Cookie.StateName = firstNonEmpty(c.Cookie.StateName, "sso_state")
	c.Cookie.Path = firstNonEmpty(c.Cookie.Path, "/")
	if c.Cookie.SameSite == 0 || c.Cookie.SameSite == http.SameSiteDefaultMode {
		c.Cookie.SameSite = http.SameSiteLaxMode
	}
	if c.Cookie.useHostPrefix(c.BaseURL) {
		c.Cookie.Name = withHostPrefix(c.Cookie.Name)
		c.Cookie.StateName = withHostPrefix(c.Cookie.StateName)
	}

	s := &c.Session
	s.IdleTimeout = durationOr(s.IdleTimeout, 2*time.Hour)
	s.AbsoluteTimeout = durationOr(s.AbsoluteTimeout, 12*time.Hour)
	s.TouchInterval = durationOr(s.TouchInterval, time.Minute)
	s.StateTTL = durationOr(s.StateTTL, time.Hour)

	c.Token.CodeTTL = durationOr(c.Token.CodeTTL, time.Minute)
	if c.Token.Enabled {
		allowed, err := parseAllowedReturnTo(c.Token.AllowedReturnTo)
		if err != nil {
			return c, err
		}
		if len(allowed) == 0 {
			return c, newError(CodeMisconfigured, "token mode needs Token.AllowedReturnTo (set SSO_ALLOWED_RETURN_TO to the frontend URL or the app deep link)", nil, nil)
		}
		c.allowedReturnTo = allowed
	}

	m, dm := &c.Messages, DefaultMessages
	m.InvalidToken = firstNonEmpty(m.InvalidToken, dm.InvalidToken)
	m.InvalidTokenData = firstNonEmpty(m.InvalidTokenData, dm.InvalidTokenData)
	m.InvalidSession = firstNonEmpty(m.InvalidSession, dm.InvalidSession)
	m.NotAuthorizedApp = firstNonEmpty(m.NotAuthorizedApp, dm.NotAuthorizedApp)
	m.NotAuthorizedPage = firstNonEmpty(m.NotAuthorizedPage, dm.NotAuthorizedPage)
	m.Unauthenticated = firstNonEmpty(m.Unauthenticated, dm.Unauthenticated)
	m.ServerError = firstNonEmpty(m.ServerError, dm.ServerError)

	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c, nil
}

func checkAbsoluteURL(field, value string) error {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return newError(CodeMisconfigured, fmt.Sprintf("%s must be an absolute http(s) URL, got %q", field, value), nil, err)
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func durationOr(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func parseSeconds(v string) time.Duration {
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n * float64(time.Second))
}
