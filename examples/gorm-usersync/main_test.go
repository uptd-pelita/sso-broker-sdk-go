package main

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
)

func TestLoginCreatesAndUpdatesLocalUser(t *testing.T) {
	users := []ssotest.User{{ID: 7, Name: "Ni Luh Ayu", Email: "ayu@baliprov.go.id", Roles: []string{"admin"},
		Extra: map[string]any{"nip": "198001012010011001", "unit_kerja": map[string]any{"nama": "Dinas Kominfos"}}}}
	mock := ssotest.NewServer(ssotest.Options{JWTSecret: "uji", Users: users, AutoLogin: "7"})
	defer mock.Close()

	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/app.db"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	broker, syncer, err := newBroker(db, ssobroker.Config{SSODomain: mock.URL, BrokerCode: "DEV-APP", JWTSecret: "uji"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	broker.Mount(mux)
	mux.Handle("/profil", broker.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssobroker.FromContext(r.Context())
		u, _ := syncer.FindBySession(r.Context(), s)
		io.WriteString(w, u.Name+"|"+u.NIP+"|"+u.OPD)
	})))
	app := httptest.NewServer(mux)
	defer app.Close()

	login := func() string {
		jar, _ := cookiejar.New(nil)
		resp, err := (&http.Client{Jar: jar}).Get(app.URL + "/profil")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := login(); got != "Ni Luh Ayu|198001012010011001|Dinas Kominfos" {
		t.Fatalf("first login: %q", got)
	}

	// The name changes on the SSO server; the next login refreshes the local row.
	users[0].Name = "Ni Luh Ayu Lestari"
	if got := login(); !strings.HasPrefix(got, "Ni Luh Ayu Lestari|") {
		t.Fatalf("second login: %q", got)
	}
	var count int64
	db.Model(&User{}).Count(&count)
	if count != 1 {
		t.Fatalf("users = %d; want 1", count)
	}
}
