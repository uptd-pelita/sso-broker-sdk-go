// Command sso-mock-server runs a local stand-in for the SSO server.
//
//	go run github.com/uptd-pelita/sso-broker-sdk-go/cmd/sso-mock-server -port 4000
//
// Then point the broker at it:
//
//	SSO_DOMAIN=http://127.0.0.1:4000
//	SSO_BROKER_CODE=DEV-APP
//	SSO_JWT_SECRET=SSO-JWT-SECRET-KEY
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/uptd-pelita/sso-broker-sdk-go/ssotest"
)

func main() {
	host := flag.String("host", "127.0.0.1", "listen address")
	port := flag.Int("port", 4000, "listen port")
	secret := flag.String("secret", os.Getenv("SSO_JWT_SECRET"), "JWT secret (default: SSO_JWT_SECRET or SSO-JWT-SECRET-KEY)")
	autoLogin := flag.String("auto-login", "", "log this user id in without the picker")
	tokenStyle := flag.String("token-style", "query", `"query" (?authData=) or "path" (/callback/{token})`)
	flag.Parse()

	mock := ssotest.NewHandler(ssotest.Options{JWTSecret: *secret, AutoLogin: *autoLogin, TokenStyle: *tokenStyle})
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	fmt.Printf("Mock SSO server: http://%s\n", addr)
	fmt.Println("Test users: 1 Admin Demo (admin, operator), 2 Operator Demo (operator), 3 Tanpa Akses (no roles)")
	fmt.Printf("Broker .env: SSO_DOMAIN=http://%s\n", addr)
	srv := &http.Server{Addr: addr, Handler: mock, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
