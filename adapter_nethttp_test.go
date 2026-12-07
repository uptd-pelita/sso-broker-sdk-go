package ssobroker_test

import (
	"fmt"
	"net/http"
	"testing"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/adaptertest"
)

func TestNetHTTPAdapterContract(t *testing.T) {
	adaptertest.Run(t, func(b *ssobroker.Broker) http.Handler {
		mux := http.NewServeMux()
		b.Mount(mux)
		mux.Handle("/private", b.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, _ := ssobroker.FromContext(r.Context())
			fmt.Fprintf(w, "user:%s|role:%s", s.User.Name, s.DefaultRole)
		})))
		mux.Handle("/admin", b.RequireRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, _ := ssobroker.FromContext(r.Context())
			fmt.Fprintf(w, "admin:%s", s.User.Name)
		})))
		return mux
	})
}
