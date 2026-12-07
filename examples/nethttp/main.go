// Example net/http app protected by the SSO broker.
//
// Start the mock SSO server and this app:
//
//	go run ./cmd/sso-mock-server -port 4000
//	SSO_DOMAIN=http://127.0.0.1:4000 SSO_BROKER_CODE=DEV-APP go run ./examples/nethttp
//
// Then open http://127.0.0.1:8080/dashboard.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
)

func main() {
	cfg := ssobroker.ConfigFromEnv()
	// In production, set a shared store, e.g. cfg.Store = myRedisStore.
	broker, err := ssobroker.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	broker.Mount(mux)

	mux.Handle("/dashboard", broker.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssobroker.FromContext(r.Context())
		fmt.Fprintf(w, "Halo %s (role aktif: %s). Keluar: %s\n", s.User.Name, s.DefaultRole, broker.LogoutURL())
	})))
	mux.Handle("/admin", broker.RequireRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Halaman khusus admin")
	})))

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Println("listening on http://" + addr)
	log.Fatal(srv.ListenAndServe())
}
