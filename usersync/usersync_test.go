package usersync_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/usersync"
)

type user struct {
	ID   int
	Data map[string]any
}

type memRepo struct {
	users      []*user
	failCreate bool
	onCreate   func()
}

func (r *memRepo) FindBySSOID(_ context.Context, id string) (*user, error) {
	for _, u := range r.users {
		if u.Data["sso_user_id"] == id {
			return u, nil
		}
	}
	return nil, nil
}

func (r *memRepo) Create(_ context.Context, data map[string]any) (*user, error) {
	if r.onCreate != nil {
		r.onCreate()
	}
	if r.failCreate {
		return nil, errors.New("duplicate key")
	}
	u := &user{ID: len(r.users) + 1, Data: data}
	r.users = append(r.users, u)
	return u, nil
}

func (r *memRepo) Update(_ context.Context, u *user, data map[string]any) (*user, error) {
	for k, v := range data {
		u.Data[k] = v
	}
	return u, nil
}

func payload(name string) ssobroker.Payload {
	return ssobroker.Payload{"user": map[string]any{
		"id": json.Number("7"), "name": name, "email": "ayu@baliprov.go.id",
		"nip": "198001012010011001", "unit_kerja": map[string]any{"nama": "Dinas Kominfos"}, "telepon": nil,
	}, "roles": []any{"admin"}}
}

func TestSyncCreatesThenUpdates(t *testing.T) {
	repo := &memRepo{}
	s := usersync.New[user](repo, usersync.Options{
		CreateMapping: usersync.Mapping{
			"name": usersync.Field("name"), "email": usersync.Field("email"), "nip": usersync.Field("nip"),
			"opd":     usersync.Field("unit_kerja.nama"),
			"telepon": usersync.Field("telepon"),
			"role":    usersync.Value(func(p ssobroker.Payload) any { return p["roles"].([]any)[0] }),
		},
	})
	ctx := context.Background()
	u, err := s.Sync(ctx, payload("Ni Luh Ayu"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"sso_user_id": "7", "name": "Ni Luh Ayu", "email": "ayu@baliprov.go.id", "nip": "198001012010011001", "opd": "Dinas Kominfos", "role": "admin"}
	if len(u.Data) != len(want) {
		t.Fatalf("created = %v", u.Data)
	}
	for k, v := range want {
		if u.Data[k] != v {
			t.Fatalf("created[%s] = %v; want %v", k, u.Data[k], v)
		}
	}

	u2, err := s.Sync(ctx, payload("Ni Luh Ayu Lestari"))
	if err != nil || u2.ID != u.ID || len(repo.users) != 1 {
		t.Fatalf("second login: %v %v users=%d", u2, err, len(repo.users))
	}
	if u2.Data["name"] != "Ni Luh Ayu Lestari" || u2.Data["role"] != "admin" {
		t.Fatalf("updated = %v", u2.Data)
	}

	found, _ := s.FindBySession(ctx, &ssobroker.Session{SSOUserID: "7"})
	if found == nil || found.ID != u.ID {
		t.Fatalf("FindBySession = %v", found)
	}
	if none, _ := s.FindBySession(ctx, nil); none != nil {
		t.Fatal("FindBySession(nil) must return nil")
	}
}

func TestSyncWithoutUserID(t *testing.T) {
	s := usersync.New[user](&memRepo{}, usersync.Options{})
	if _, err := s.Sync(context.Background(), ssobroker.Payload{"user": map[string]any{"name": "x"}}); !errors.Is(err, usersync.ErrNoUser) {
		t.Fatalf("err = %v", err)
	}
}

func TestSyncSurvivesConcurrentFirstLogin(t *testing.T) {
	repo := &memRepo{failCreate: true}
	repo.onCreate = func() { // another request inserts the same user first
		repo.users = append(repo.users, &user{ID: 1, Data: map[string]any{"sso_user_id": "7", "name": "lama"}})
	}
	s := usersync.New[user](repo, usersync.Options{})
	u, err := s.Sync(context.Background(), payload("Ni Luh Ayu"))
	if err != nil || u.ID != 1 || u.Data["name"] != "Ni Luh Ayu" {
		t.Fatalf("u = %+v err = %v", u, err)
	}
}

func TestNoUpdate(t *testing.T) {
	repo := &memRepo{users: []*user{{ID: 1, Data: map[string]any{"sso_user_id": "7", "name": "lama"}}}}
	s := usersync.New[user](repo, usersync.Options{NoUpdate: true})
	if u, _ := s.Sync(context.Background(), payload("baru")); u.Data["name"] != "lama" {
		t.Fatalf("NoUpdate changed the user: %v", u.Data)
	}
}
