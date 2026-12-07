// Package usersync keeps a local user table in sync with SSO logins. It is
// the equivalent of the HasSSOAuthentication trait of the Laravel SDK and of
// createUserSync in the Node.js SDK.
//
// The package does not depend on any ORM: implement Repository with GORM,
// sqlc, database/sql or anything else.
//
//	users := usersync.New[User](repo, usersync.Options{})
//	cfg.Hooks.OnLogin = func(ctx context.Context, hc ssobroker.HookContext) (map[string]any, error) {
//		u, err := users.Sync(ctx, hc.Payload)
//		if err != nil {
//			return nil, err
//		}
//		return map[string]any{"userId": u.ID}, nil
//	}
package usersync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
)

// ErrNoUser is returned when the payload has no user id.
var ErrNoUser = errors.New("usersync: the SSO payload has no user id")

// Repository is the persistence contract for local users of type T.
type Repository[T any] interface {
	// FindBySSOID returns the user with this SSO id, or nil when there is none.
	FindBySSOID(ctx context.Context, ssoUserID string) (*T, error)
	// Create inserts a user from column/field values.
	Create(ctx context.Context, data map[string]any) (*T, error)
	// Update changes the given fields of an existing user.
	Update(ctx context.Context, user *T, data map[string]any) (*T, error)
}

// Source says where a local attribute comes from.
type Source struct {
	// Path inside payload.user; dots walk into objects ("unit_kerja.nama").
	Path string
	// Func computes the value from the whole payload. It wins over Path.
	Func func(p ssobroker.Payload) any
}

// Field maps a local attribute to a field of payload.user.
func Field(path string) Source { return Source{Path: path} }

// Value maps a local attribute to a computed value.
func Value(fn func(p ssobroker.Payload) any) Source { return Source{Func: fn} }

// Mapping maps local attribute names to their sources.
type Mapping map[string]Source

// Options configures a Syncer.
type Options struct {
	// SSOIDField is the local attribute that holds the SSO user id. Default "sso_user_id".
	SSOIDField string
	// CreateMapping lists the attributes of a new user (Laravel
	// getSSOAttributeMapping). Default: {SSOIDField: id, name: name, email: email}.
	CreateMapping Mapping
	// UpdateMapping lists the attributes refreshed on every login (Laravel
	// getSSOUpdateMapping). Default: {name: name, email: email}.
	UpdateMapping Mapping
	// NoUpdate keeps existing users untouched.
	NoUpdate bool
}

// Syncer finds, creates and updates local users of type T.
type Syncer[T any] struct {
	repo Repository[T]
	opt  Options
}

// New returns a Syncer for repo.
func New[T any](repo Repository[T], opt Options) *Syncer[T] {
	if opt.SSOIDField == "" {
		opt.SSOIDField = "sso_user_id"
	}
	if opt.CreateMapping == nil {
		opt.CreateMapping = Mapping{"name": Field("name"), "email": Field("email")}
	}
	if opt.UpdateMapping == nil {
		opt.UpdateMapping = Mapping{"name": Field("name"), "email": Field("email")}
	}
	return &Syncer[T]{repo: repo, opt: opt}
}

// Sync returns the local user for a login payload, creating it at the first
// login and refreshing it afterwards (Laravel User::findOrCreateFromSSO).
func (s *Syncer[T]) Sync(ctx context.Context, p ssobroker.Payload) (*T, error) {
	id := ssoID(p)
	if id == "" {
		return nil, ErrNoUser
	}
	user, err := s.repo.FindBySSOID(ctx, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		data := MapAttributes(p, s.opt.CreateMapping)
		data[s.opt.SSOIDField] = id
		created, createErr := s.repo.Create(ctx, data)
		if createErr == nil {
			return created, nil
		}
		// Two first logins at the same time: the other one created the user.
		if user, err = s.repo.FindBySSOID(ctx, id); err != nil || user == nil {
			return nil, createErr
		}
	}
	if s.opt.NoUpdate {
		return user, nil
	}
	data := MapAttributes(p, s.opt.UpdateMapping)
	delete(data, s.opt.SSOIDField)
	if len(data) == 0 {
		return user, nil
	}
	return s.repo.Update(ctx, user, data)
}

// FindBySession returns the local user of a session, or nil (Laravel User::currentSSOUser).
func (s *Syncer[T]) FindBySession(ctx context.Context, sess *ssobroker.Session) (*T, error) {
	if sess == nil || sess.SSOUserID == "" {
		return nil, nil
	}
	return s.repo.FindBySSOID(ctx, sess.SSOUserID)
}

// FindBySSOID returns the local user with this SSO id, or nil.
func (s *Syncer[T]) FindBySSOID(ctx context.Context, ssoUserID string) (*T, error) {
	return s.repo.FindBySSOID(ctx, ssoUserID)
}

// MapAttributes applies a mapping to a payload. Paths that are missing or
// null in the payload are skipped, so they never overwrite local data.
func MapAttributes(p ssobroker.Payload, m Mapping) map[string]any {
	out := make(map[string]any, len(m))
	user := p.UserMap()
	for attr, src := range m {
		if src.Func != nil {
			out[attr] = src.Func(p)
			continue
		}
		if v, ok := lookup(user, src.Path); ok {
			out[attr] = plain(v)
		}
	}
	return out
}

func lookup(obj map[string]any, path string) (any, bool) {
	var cur any = obj
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return nil, false
		}
		if cur, ok = m[part]; !ok || cur == nil {
			return nil, false
		}
	}
	return cur, true
}

// plain turns json.Number into int64 or float64 so database drivers accept it.
func plain(v any) any {
	n, ok := v.(json.Number)
	if !ok {
		return v
	}
	if i, err := n.Int64(); err == nil {
		return i
	}
	if f, err := n.Float64(); err == nil {
		return f
	}
	return n.String()
}

func ssoID(p ssobroker.Payload) string {
	switch id := p.UserMap()["id"].(type) {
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
