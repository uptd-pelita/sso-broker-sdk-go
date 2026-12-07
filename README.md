# SSO Broker SDK untuk Go

SDK broker SSO Pemerintah Provinsi Bali untuk aplikasi Go. Protokol, format JWT, dan variabel `SSO_*` sama
dengan SDK Laravel (`uptd-pelita/sso-broker-sdk`) dan SDK Node.js (`@pemprov-bali/sso-broker-sdk`).

- Satu package `ssobroker` untuk semua framework: `net/http`, chi, Gin, Echo, Fiber, dan lainnya.
- Bebas penyimpanan session: memory, Redis, PostgreSQL, MySQL/MariaDB, SQLite, atau store buatan sendiri.
- Mode cookie untuk aplikasi web, dan mode token (PKCE + Bearer) untuk SPA beda domain dan aplikasi mobile.
- Sinkron user SSO ke tabel lokal untuk ORM apa pun.
- Mock server SSO untuk development dan test.

**Panduan lengkap: [docs/panduan.md](docs/panduan.md).**

## Mulai cepat

```bash
go get github.com/uptd-pelita/sso-broker-sdk-go
```

```env
SSO_BROKER_CODE=SURVEI
APP_URL=https://survei.baliprov.go.id
SSO_JWT_SECRET=secret-dari-pengelola-sso
```

```go
broker, err := ssobroker.New(ssobroker.ConfigFromEnv())
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
broker.Mount(mux) // route /sso/login, /sso/callback, /sso/logout, ...

mux.Handle("/dashboard", broker.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	s, _ := ssobroker.FromContext(r.Context())
	fmt.Fprintf(w, "Halo %s, role aktif %s", s.User.Name, s.DefaultRole)
})))
mux.Handle("/admin/", broker.RequireRole("admin")(adminHandler))
```

Go tidak membaca `.env` secara otomatis; muat dengan `godotenv` atau set di environment server.
Di production, isi juga `cfg.Store` dengan Redis atau database (lihat panduan bagian 8).

## Framework

Semua framework memakai fungsi `broker` yang sama; yang berbeda hanya baris penghubung milik framework itu.

| Framework | Middleware |
|---|---|
| `net/http`, chi, gorilla/mux | `broker.RequireRole("admin")(handler)` |
| Echo v4 | `echo.WrapMiddleware(broker.RequireRole("admin"))` |
| Fiber v2 | `adaptor.HTTPMiddleware(broker.RequireRole("admin"))` |
| Gin | `ssoGuard("admin")`, fungsi 4 baris dengan `broker.Check` (panduan bagian 5) |

Semua pola di atas diuji dengan test kontrak yang sama di `tests/frameworks`.

## Mencoba tanpa server SSO asli

```bash
go run ./cmd/sso-mock-server -port 4000
SSO_DOMAIN=http://127.0.0.1:4000 SSO_BROKER_CODE=DEV-APP go run ./examples/nethttp
# buka http://127.0.0.1:8080/dashboard
```

## Dokumen

- [Panduan pemakaian](docs/panduan.md)
- [Rancangan dan keputusan desain](docs/design/sso-broker-go.md)
