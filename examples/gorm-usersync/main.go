package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/sqlstore"
	"github.com/uptd-pelita/sso-broker-sdk-go/usersync"
)

// newBroker wires GORM, usersync and sqlstore together.
func newBroker(db *gorm.DB, cfg ssobroker.Config) (*ssobroker.Broker, *usersync.Syncer[User], error) {
	if err := db.AutoMigrate(&User{}); err != nil {
		return nil, nil, err
	}

	// Sessions live in the same database. With PostgreSQL use sqlstore.Postgres,
	// with MySQL/MariaDB use sqlstore.MySQL.
	sqlDB, err := db.DB()
	if err != nil {
		return nil, nil, err
	}
	store, err := sqlstore.New(sqlDB, sqlstore.SQLite)
	if err != nil {
		return nil, nil, err
	}
	if err := store.Migrate(context.Background()); err != nil {
		return nil, nil, err
	}
	cfg.Store = store

	users := usersync.New[User](UserRepository{DB: db}, usersync.Options{
		CreateMapping: usersync.Mapping{
			"name":  usersync.Field("name"),
			"email": usersync.Field("email"),
			"nip":   usersync.Field("nip"),
			"opd":   usersync.Field("unit_kerja.nama"),
		},
		UpdateMapping: usersync.Mapping{
			"name":  usersync.Field("name"),
			"email": usersync.Field("email"),
			"opd":   usersync.Field("unit_kerja.nama"),
		},
	})
	cfg.Hooks.OnLogin = func(ctx context.Context, hc ssobroker.HookContext) (map[string]any, error) {
		u, err := users.Sync(ctx, hc.Payload)
		if err != nil {
			return nil, err
		}
		return map[string]any{"userId": u.ID}, nil
	}

	broker, err := ssobroker.New(cfg)
	return broker, users, err
}

func main() {
	db, err := gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
	if err != nil {
		log.Fatal(err)
	}
	broker, users, err := newBroker(db, ssobroker.ConfigFromEnv())
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	broker.Mount(mux)
	mux.Handle("/profil", broker.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssobroker.FromContext(r.Context())
		u, err := users.FindBySession(r.Context(), s)
		if err != nil || u == nil {
			http.Error(w, "user lokal tidak ditemukan", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "User lokal #%d: %s, NIP %s, OPD %s\n", u.ID, u.Name, u.NIP, u.OPD)
	})))
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", mux))
}
