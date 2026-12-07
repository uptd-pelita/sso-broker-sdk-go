package ssobroker

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Payload is the decoded JWT payload returned by the SSO server after login.
// Numbers are json.Number.
type Payload map[string]any

// UserMap returns payload["user"] as a map, or nil.
func (p Payload) UserMap() map[string]any {
	u, _ := p["user"].(map[string]any)
	return u
}

func (p Payload) str(key string) string {
	s, _ := p[key].(string)
	return s
}

// User is the "user" object sent by the SSO server.
type User struct {
	ID    string // payload.user.id as a string ("" when missing)
	Name  string
	Email string
	// Raw holds every field sent by the server (nip, unit_kerja, ...).
	Raw map[string]any
}

// Decode unmarshals the raw user object into v, e.g. a struct with your own fields:
//
//	var p struct{ NIP string `json:"nip"` }
//	err := sess.User.Decode(&p)
func (u User) Decode(v any) error {
	b, err := json.Marshal(u.Raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// MarshalJSON writes the user exactly as the SSO server sent it.
func (u User) MarshalJSON() ([]byte, error) {
	if u.Raw == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(u.Raw)
}

func userFromPayload(p Payload) User {
	raw := p.UserMap()
	u := User{Raw: raw}
	if raw == nil {
		return u
	}
	u.ID = idString(raw["id"])
	u.Name, _ = raw["name"].(string)
	u.Email, _ = raw["email"].(string)
	return u
}

func idString(v any) string {
	switch id := v.(type) {
	case nil:
		return ""
	case string:
		return id
	case json.Number:
		return id.String()
	case float64:
		return fmt.Sprintf("%.0f", id)
	default:
		return fmt.Sprint(id)
	}
}

// Session is an authenticated session.
type Session struct {
	// ID identifies the session in the store. It is a hash of the secret cookie
	// value, so it is safe to log and cannot be used to take over the session.
	ID             string
	User           User
	Roles          []string
	DefaultRole    string // the active role; the first role at login, changeable via the switch-role route
	SSOUserID      string // payload.user.id as a string
	Payload        Payload
	Extra          map[string]any // value returned by Hooks.OnLogin, see Broker.UpdateSession
	LoginAt        time.Time
	LastActivityAt time.Time

	rawUserID any
}

// HasRole reports whether the session has role. Safe on a nil session.
func (s *Session) HasRole(role string) bool {
	return s != nil && slices.Contains(s.Roles, role)
}

// HasAnyRole reports whether the session has at least one of roles.
func (s *Session) HasAnyRole(roles ...string) bool {
	if s == nil {
		return false
	}
	for _, r := range roles {
		if slices.Contains(s.Roles, r) {
			return true
		}
	}
	return false
}

// HasAllRoles reports whether the session has every role in roles.
func (s *Session) HasAllRoles(roles ...string) bool {
	if s == nil {
		return false
	}
	for _, r := range roles {
		if !slices.Contains(s.Roles, r) {
			return false
		}
	}
	return true
}

// ClientSession is the JSON returned by the check and user routes. It has the
// same shape as the Node.js SDK, so its React, Vue and vanilla clients work
// against a Go backend.
type ClientSession struct {
	Authenticated bool     `json:"authenticated"`
	User          any      `json:"user"`
	Roles         []string `json:"roles"`
	DefaultRole   *string  `json:"defaultRole"`
	SSOUserID     any      `json:"ssoUserId"`
}

type ctxKey struct{}

// WithSession returns a copy of ctx that carries s. Adapters call it so that
// handlers can use FromContext.
func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// FromContext returns the session stored by the broker middleware.
func FromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(ctxKey{}).(*Session)
	return s, ok && s != nil
}

// record is the stored form of a session. The JSON shape is the same as the
// Node.js SDK (key "session:<id>").
type record struct {
	V              int            `json:"v"`
	Payload        Payload        `json:"payload"`
	Roles          []string       `json:"roles"`
	DefaultRole    *string        `json:"defaultRole"`
	SSOUserID      any            `json:"ssoUserId"`
	SessionRequest string         `json:"sessionRequest"`
	Extra          map[string]any `json:"extra"`
	LoginAt        int64          `json:"loginAt"`
	LastActivityAt int64          `json:"lastActivityAt"`
}

func (r *record) toSession(id string) *Session {
	s := &Session{
		ID:             id,
		User:           userFromPayload(r.Payload),
		Roles:          r.Roles,
		SSOUserID:      idString(r.SSOUserID),
		Payload:        r.Payload,
		Extra:          r.Extra,
		LoginAt:        time.UnixMilli(r.LoginAt),
		LastActivityAt: time.UnixMilli(r.LastActivityAt),
		rawUserID:      r.SSOUserID,
	}
	if s.Roles == nil {
		s.Roles = []string{}
	}
	if s.Extra == nil {
		s.Extra = map[string]any{}
	}
	if r.DefaultRole != nil {
		s.DefaultRole = *r.DefaultRole
	}
	return s
}

// defaultResolveRoles accepts strings, numbers or objects with
// name/code/kode/slug/id, like the Node.js SDK.
func defaultResolveRoles(p Payload) []string {
	raw, ok := p["roles"].([]any)
	if !ok {
		return []string{}
	}
	roles := make([]string, 0, len(raw))
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			roles = append(roles, v)
		case json.Number:
			roles = append(roles, v.String())
		case float64:
			roles = append(roles, idString(v))
		case map[string]any:
			if name, ok := roleName(v); ok {
				roles = append(roles, name)
			}
		}
	}
	return roles
}

// roleName takes the first present key, like `r.name ?? r.code ?? ...` in Node.
func roleName(v map[string]any) (string, bool) {
	for _, key := range []string{"name", "code", "kode", "slug", "id"} {
		val, ok := v[key]
		if !ok || val == nil {
			continue
		}
		switch val.(type) {
		case string, json.Number, float64:
			return idString(val), true
		}
		return "", false
	}
	return "", false
}
