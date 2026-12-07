# Panduan SSO Broker SDK untuk Go

Panduan ini menjelaskan cara memasang login SSO Pemerintah Provinsi Bali di aplikasi Go, dari instalasi
sampai production. Contoh di sini memakai nama aplikasi dan data contoh; ganti dengan milik aplikasi Anda.

Daftar isi:

1. [Cara kerja singkat](#1-cara-kerja-singkat)
2. [Instalasi](#2-instalasi)
3. [Konfigurasi](#3-konfigurasi)
4. [Mulai cepat dengan net/http](#4-mulai-cepat-dengan-nethttp)
5. [Memakai framework: chi, Gin, Echo, Fiber, dan lainnya](#5-memakai-framework)
6. [Membaca user dan role di handler](#6-membaca-user-dan-role-di-handler)
7. [Route bawaan SDK](#7-route-bawaan-sdk)
8. [Penyimpanan session](#8-penyimpanan-session)
9. [Mode token untuk SPA beda domain dan aplikasi mobile](#9-mode-token)
10. [Sinkron user ke tabel lokal](#10-sinkron-user-ke-tabel-lokal)
11. [Kustomisasi dengan hooks](#11-kustomisasi-dengan-hooks)
12. [Frontend di domain yang sama](#12-frontend-di-domain-yang-sama)
13. [Development dan testing tanpa server SSO asli](#13-development-dan-testing)
14. [Checklist production](#14-checklist-production)
15. [Pindah dari SDK Laravel](#15-pindah-dari-sdk-laravel)
16. [Troubleshooting](#16-troubleshooting)
17. [Untuk maintainer SDK](#17-untuk-maintainer-sdk)

---

## 1. Cara kerja singkat

1. User membuka halaman yang dilindungi, misalnya `/dashboard`.
2. Karena belum login, SDK mengarahkan browser ke server SSO (`{SSO_DOMAIN}/authBroker/...`).
3. User login di server SSO, lalu server SSO mengembalikan browser ke `/sso/callback` di aplikasi Anda.
4. SDK memverifikasi token ke server SSO, mengecek role, menyimpan session, lalu mengembalikan user ke `/dashboard`.
5. Saat user logout di aplikasi lain, server SSO memanggil `/sso/remote-logout`, dan SDK mengakhiri session di aplikasi Anda.

Protokolnya sama dengan SDK Laravel dan SDK Node.js, jadi server SSO tidak membedakan aplikasi Go dari aplikasi lain.
Session disimpan di server (di store yang Anda pilih); browser hanya memegang cookie `sso_session` berisi id acak.
Saat `APP_URL` memakai https, nama cookie menjadi `__Host-sso_session` dan `__Host-sso_state`, supaya aplikasi lain di
subdomain `*.baliprov.go.id` tidak bisa menulis cookie login aplikasi Anda.

## 2. Instalasi

Membutuhkan Go 1.22 atau lebih baru.

```bash
go get github.com/uptd-pelita/sso-broker-sdk-go
```

Module tambahan hanya dipasang bila dipakai, supaya aplikasi tidak ikut mengunduh dependency yang tidak perlu:

| Kebutuhan | Module |
|---|---|
| Session di Redis | `go get github.com/uptd-pelita/sso-broker-sdk-go/store/redisstore` |
| Session di PostgreSQL, MySQL, MariaDB, SQLite | `go get github.com/uptd-pelita/sso-broker-sdk-go/store/sqlstore` |

Semua framework (`net/http`, chi, gorilla/mux, Gin, Echo, Fiber) cukup memakai module utama (bagian 5). Sinkron user (`usersync`) dan mock server (`ssotest`) juga sudah termasuk.

## 3. Konfigurasi

SDK membaca variabel yang sama dengan SDK Laravel, jadi `.env` lama bisa dipakai ulang.

**Yang wajib diisi hanya dua:**

```env
SSO_BROKER_CODE=SURVEI          # kode broker dari pengelola SSO
APP_URL=https://survei.baliprov.go.id   # URL publik aplikasi; boleh kosong hanya saat development di localhost
```

**Yang sangat disarankan di production:**

```env
APP_ENV=production
```

`SSO_JWT_SECRET` tidak perlu diisi selama pengelola SSO tidak memberi secret khusus untuk aplikasi Anda. Nilai
default-nya sama dengan yang dipakai server SSO dan SDK Laravel.

Go tidak membaca file `.env` secara otomatis seperti Laravel. Muat sendiri, misalnya dengan
`github.com/joho/godotenv` (`godotenv.Load()` di awal `main`), atau set variabelnya lewat environment
server, Docker, atau systemd.

Daftar lengkap:

| Variabel | Default | Keterangan |
|---|---|---|
| `SSO_DOMAIN` | `https://sso.baliprov.go.id` | URL server SSO |
| `SSO_BROKER_CODE` | (wajib) | Kode broker aplikasi |
| `SSO_JWT_SECRET` | `SSO-JWT-SECRET-KEY` | Secret JWT. Isi hanya bila pengelola SSO memberi secret khusus untuk aplikasi Anda |
| `APP_URL` atau `SSO_BASE_URL` | (wajib di luar localhost) | URL publik aplikasi, tanpa `/` di akhir |
| `APP_ENV` atau `GO_ENV` | | Isi `production` untuk mengaktifkan pemeriksaan production |
| `SSO_TRUST_PROXY` | `false` | Pakai header `X-Forwarded-Proto/Host` bila `APP_URL` kosong |
| `SSO_REDIRECT_AFTER_LOGIN` | `/` | Tujuan setelah login bila tidak ada halaman asal |
| `SSO_REDIRECT_AFTER_LOGOUT` | `/` | Tujuan setelah logout |
| `SSO_NOT_AUTHORIZED_URL` | halaman bawaan `/sso/forbidden` | Halaman untuk user tanpa akses (`?reason=` ditambahkan) |
| `SSO_LOGOUT_URL` | | URL logout server SSO; bila diisi, logout di aplikasi juga mengakhiri login SSO |
| `SSO_LOGOUT_LINK` | `{APP_URL}/sso/remote-logout` | URL yang dipanggil server SSO untuk logout terpusat |
| `SSO_CALLBACK_ROUTE` | `/sso/callback` | Path callback. Isi `/auth-data` untuk memakai path SDK Laravel |
| `SSO_HTTP_TIMEOUT` | `30` | Detik menunggu server SSO |
| `SSO_COOKIE_NAME` | `sso_session` | Nama cookie session. Di https diberi prefix `__Host-` |
| `SSO_COOKIE_DOMAIN` | | Domain cookie, untuk berbagi session antar subdomain. Bila diisi, prefix `__Host-` tidak dipakai dan semua subdomain bisa menulis cookie ini |
| `SSO_SESSION_IDLE_TIMEOUT` | `7200` | Detik tanpa aktivitas sebelum session berakhir |
| `SSO_SESSION_MAX_AGE` | `43200` | Umur maksimal session dalam detik |
| `SSO_TOKEN_MODE` | `false` | Aktifkan mode token (bagian 9) |
| `SSO_ALLOWED_RETURN_TO` | | Mode token: alamat frontend/deep link yang boleh menerima kode login, dipisah koma |

Semua nilai juga bisa diatur di kode. Pola umumnya: baca env, ubah yang perlu, lalu buat broker.

```go
cfg := ssobroker.ConfigFromEnv()
cfg.RedirectAfterLogin = "/beranda"
cfg.Store = store // lihat bagian 8
broker, err := ssobroker.New(cfg)
if err != nil {
	log.Fatal(err) // konfigurasi salah langsung ketahuan saat aplikasi start
}
```

`New` gagal bila `SSO_BROKER_CODE` kosong, URL tidak valid, mode token aktif tanpa `SSO_ALLOWED_RETURN_TO`,
atau `APP_ENV=production` tanpa `APP_URL`.

## 4. Mulai cepat dengan net/http

```go
package main

import (
	"fmt"
	"log"
	"net/http"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
)

func main() {
	broker, err := ssobroker.New(ssobroker.ConfigFromEnv())
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	broker.Mount(mux) // mendaftarkan semua route /sso/*

	mux.Handle("/dashboard", broker.RequireAuth(http.HandlerFunc(dashboard)))
	mux.Handle("/admin/", broker.RequireRole("admin")(http.HandlerFunc(admin)))

	log.Fatal(http.ListenAndServe(":8080", mux))
}

func dashboard(w http.ResponseWriter, r *http.Request) {
	s, _ := ssobroker.FromContext(r.Context())
	fmt.Fprintf(w, "Halo %s, role aktif %s", s.User.Name, s.DefaultRole)
}

func admin(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "Halaman khusus admin")
}
```

Tiga middleware yang tersedia:

| Middleware | Setara di Laravel | Siapa yang lolos |
|---|---|---|
| `broker.RequireAuth(h)` | `sso.auth` | Semua user yang sudah login |
| `broker.RequireRole("admin", "operator")(h)` | `sso.role:admin,operator` | User yang punya **salah satu** role |
| `broker.RequireAllRoles("admin", "verifikator")(h)` | | User yang punya **semua** role |

Perilaku saat tidak lolos:

- Browser yang belum login diarahkan ke server SSO, lalu kembali ke halaman semula setelah login.
- Request API (`Accept: application/json` atau `X-Requested-With: XMLHttpRequest`) mendapat
  `401 {"error":"Unauthenticated","login":"/sso/login",...}`, bukan redirect.
- User yang sudah login tapi role-nya tidak cocok diarahkan ke halaman 403, atau mendapat `403` JSON untuk request API.

`RequireRole()` tanpa role sengaja dibuat panic saat aplikasi start, supaya tidak ada route yang tanpa sengaja
terbuka untuk semua user. Pakai `RequireAuth` untuk "semua user yang login".

Untuk opsi lain (misalnya memaksa respons JSON atau menentukan halaman tujuan setelah login), pakai `Protect`:

```go
api := broker.Protect(ssobroker.GuardOptions{Roles: []string{"operator"}, JSON: ptr(true)})
mux.Handle("/api/laporan", api(http.HandlerFunc(laporan)))

func ptr[T any](v T) *T { return &v }
```

## 5. Memakai framework

SDK cukup satu package, `ssobroker`, untuk framework apa pun. Semua pemakaian lewat fungsi milik `broker`:

| Kebutuhan | Fungsi |
|---|---|
| Route `/sso/login`, `/sso/callback`, `/sso/logout`, dst. | `broker.Mount(mux)` atau `broker.Handler()` |
| Wajib login | `broker.RequireAuth` |
| Wajib salah satu role | `broker.RequireRole("admin", "operator")` |
| Wajib semua role | `broker.RequireAllRoles("admin", "verifikator")` |
| Opsi lain (paksa JSON, tujuan setelah login) | `broker.Protect(ssobroker.GuardOptions{...})` |
| Cek login dan role untuk framework tanpa pembungkus `net/http` (Gin) | `broker.Check(w, r, ssobroker.GuardOptions{...})` |
| Membaca user | `ssobroker.FromContext(ctx)` |

Yang berbeda antar framework hanya baris penghubung milik framework itu sendiri. Semua pola di bawah sudah diuji
dengan test kontrak yang sama (`tests/frameworks`): login, role, ganti role, logout terpusat, dan mode token.

| Framework | Route SSO | Middleware | Membaca user di handler |
|---|---|---|---|
| `net/http` | `broker.Mount(mux)` | `broker.RequireRole("admin")(h)` | `ssobroker.FromContext(r.Context())` |
| chi | `r.Handle("/sso/*", broker.Handler())` | `r.With(broker.RequireRole("admin"))` | `ssobroker.FromContext(r.Context())` |
| Echo v4 | `e.Any("/sso/*", echo.WrapHandler(broker.Handler()))` | `echo.WrapMiddleware(broker.RequireRole("admin"))` | `ssobroker.FromContext(c.Request().Context())` |
| Fiber v2 | `app.All("/sso/*", adaptor.HTTPHandler(broker.Handler()))` | `adaptor.HTTPMiddleware(broker.RequireRole("admin"))` | `ssobroker.FromContext(c.Context())` |
| Gin | `r.Any("/sso/*path", gin.WrapH(broker.Handler()))` | `ssoGuard("admin")` (4 baris di bawah) | `ssobroker.FromContext(c.Request.Context())` |

`adaptor` adalah package bawaan Fiber: `github.com/gofiber/fiber/v2/middleware/adaptor`.

Bila `SSO_CALLBACK_ROUTE=/auth-data` (path SDK Laravel, di luar `/sso`), daftarkan juga `/auth-data` dan
`/auth-data/*` ke handler yang sama.

### net/http dan chi

Lihat bagian 4. Untuk chi:

```go
r := chi.NewRouter()
r.Handle("/sso/*", broker.Handler())
r.With(broker.RequireAuth).Get("/dashboard", dashboard)
r.With(broker.RequireRole("admin")).Get("/admin", admin)
```

### Echo v4

```go
e := echo.New()
e.Any("/sso/*", echo.WrapHandler(broker.Handler()))

e.GET("/dashboard", func(c echo.Context) error {
	s, _ := ssobroker.FromContext(c.Request().Context())
	return c.String(200, "Halo "+s.User.Name)
}, echo.WrapMiddleware(broker.RequireAuth))

admin := e.Group("/admin", echo.WrapMiddleware(broker.RequireRole("admin")))
admin.GET("/laporan", laporanHandler)
```

### Fiber v2

```go
import "github.com/gofiber/fiber/v2/middleware/adaptor"

app := fiber.New()
app.All("/sso/*", adaptor.HTTPHandler(broker.Handler()))

app.Get("/dashboard", adaptor.HTTPMiddleware(broker.RequireAuth), func(c *fiber.Ctx) error {
	s, _ := ssobroker.FromContext(c.Context())
	return c.SendString("Halo " + s.User.Name)
})

admin := app.Group("/admin", adaptor.HTTPMiddleware(broker.RequireRole("admin")))
admin.Get("/laporan", laporanHandler)
```

### Gin

Gin tidak punya pembungkus bawaan untuk middleware `net/http` (`gin.WrapH` hanya untuk handler, dan tidak menghentikan
rantai saat user belum login). Tulis fungsi kecil ini sekali di aplikasi, lalu pakai di semua route:

```go
func ssoGuard(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		req, ok := broker.Check(c.Writer, c.Request, ssobroker.GuardOptions{Roles: roles})
		if !ok {
			c.Abort() // redirect ke SSO atau 401/403 sudah dikirim
			return
		}
		c.Request = req
		c.Next()
	}
}

r := gin.Default()
r.Any("/sso/*path", gin.WrapH(broker.Handler()))

r.GET("/dashboard", ssoGuard(), func(c *gin.Context) {
	s, _ := ssobroker.FromContext(c.Request.Context())
	c.String(200, "Halo %s", s.User.Name)
})

admin := r.Group("/admin", ssoGuard("admin"))
admin.GET("/laporan", laporanHandler)
```

`ssoGuard()` tanpa role berarti cukup login; `ssoGuard("admin", "operator")` berarti salah satu role.

### Framework lain

Framework yang memberi akses ke `http.ResponseWriter` dan `*http.Request` memakai pola Gin di atas dengan
`broker.Check`. Framework yang punya pembungkus middleware `net/http` memakai pola Echo/Fiber. Setelah memasang,
uji aplikasi Anda dengan suite yang sama:

```go
func TestSSO(t *testing.T) {
	adaptertest.Run(t, func(broker *ssobroker.Broker) http.Handler {
		// bangun aplikasi dengan framework Anda; lihat dokumentasi package adaptertest
	})
}
```

## 6. Membaca user dan role di handler

```go
s, ok := ssobroker.FromContext(r.Context())           // net/http, chi
s, ok := ssobroker.FromContext(c.Request.Context())   // Gin
s, ok := ssobroker.FromContext(c.Request().Context()) // Echo
s, ok := ssobroker.FromContext(c.Context())           // Fiber
```

Isi `*ssobroker.Session`:

| Field | Isi | Setara di Laravel |
|---|---|---|
| `User.ID`, `User.Name`, `User.Email` | Data user dari server SSO | `authUserData->user` |
| `User.Raw` | Semua field user dari server (misalnya `nip`, `unit_kerja`) | |
| `Roles` | Daftar role user di aplikasi ini | `getRoles()` |
| `DefaultRole` | Role aktif; awalnya role pertama | `defaultRole` |
| `SSOUserID` | Id user di SSO, dalam bentuk string | `getSSOUserId()` |
| `Payload` | Payload lengkap dari server SSO | |
| `Extra` | Data aplikasi yang disimpan saat login (hasil hook `OnLogin`) | |
| `ID` | Id session di store (hash, aman ditulis ke log) | |

Field tambahan dari server bisa dibaca ke struct milik aplikasi:

```go
var pegawai struct {
	NIP       string `json:"nip"`
	UnitKerja struct {
		Nama string `json:"nama"`
	} `json:"unit_kerja"`
}
if err := s.User.Decode(&pegawai); err != nil { ... }
```

Cek role di dalam handler:

```go
if s.HasRole("admin") { ... }
if s.HasAnyRole("admin", "operator") { ... }
if s.HasAllRoles("admin", "verifikator") { ... }
```

Untuk mengubah data session dari kode (misalnya menyimpan pilihan OPD aktif):

```go
role := "operator"
broker.UpdateSession(ctx, s.ID, ssobroker.SessionPatch{
	DefaultRole: &role,
	Extra:       map[string]any{"opdAktif": "Dinas Kominfos"},
})
```

## 7. Route bawaan SDK

| Method | Path | Fungsi |
|---|---|---|
| GET, POST | `/sso/login?returnTo=/laporan` | Mulai login. Pakai `broker.LoginURL("/laporan")` untuk membuat link |
| GET, POST | `/sso/callback` atau `/sso/callback/{token}` | Dipanggil server SSO setelah login |
| GET, POST | `/sso/logout` | Logout user. Pakai `broker.LogoutURL()` untuk tombol Keluar |
| GET, POST | `/sso/remote-logout` | Dipanggil server SSO untuk logout terpusat |
| GET | `/sso/check` | JSON status login, selalu 200 |
| GET | `/sso/user` | JSON user, 401 bila belum login |
| POST | `/sso/switch-role` | JSON `{"role":"operator"}`, mengganti role aktif |
| GET | `/sso/forbidden` | Halaman 403 bawaan |
| POST | `/sso/exchange` | Mode token: menukar kode login dengan token (bagian 9) |

Contoh respons `/sso/check`:

```json
{
  "authenticated": true,
  "user": {"id": 1, "name": "Admin Demo", "email": "admin@example.test", "nip": "198001012010011001"},
  "roles": ["admin", "operator"],
  "defaultRole": "admin",
  "ssoUserId": 1
}
```

Semua path bisa diganti lewat `cfg.Routes`, misalnya `cfg.Routes.Login = "/masuk"`.

## 8. Penyimpanan session

SDK tidak memaksa satu database. Aplikasi mengisi `cfg.Store` dengan store siap pakai atau buatan sendiri.

| Store | Kapan dipakai |
|---|---|
| Memory (default) | Development dan test. Session hilang saat restart dan tidak dibagi antar instance |
| `redisstore` | Production, terutama bila aplikasi berjalan lebih dari satu instance |
| `sqlstore` | Production tanpa Redis; memakai database yang sudah ada |

Bila Anda tidak mengisi `cfg.Store`, SDK memakai memory dan mencatat warning saat `APP_ENV=production`.

### Redis

```go
import (
	"github.com/redis/go-redis/v9"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/redisstore"
)

rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379", Password: os.Getenv("REDIS_PASSWORD")})
cfg.Store = redisstore.New(rdb) // key diberi prefix "sso:"; ganti dengan redisstore.WithPrefix("survei:sso:")
```

Membutuhkan Redis 6.2 atau lebih baru. Redis Cluster juga didukung (`redis.NewClusterClient`).

### PostgreSQL, MySQL, MariaDB, SQLite

```go
import "github.com/uptd-pelita/sso-broker-sdk-go/store/sqlstore"

store, err := sqlstore.New(db, sqlstore.Postgres) // atau sqlstore.MySQL, sqlstore.SQLite
if err != nil { ... }
if err := store.Migrate(ctx); err != nil { ... } // membuat tabel sso_sessions bila belum ada
cfg.Store = store
```

- `db` adalah `*sql.DB` dari driver mana pun (`pgx`, `lib/pq`, `go-sql-driver/mysql`, `modernc.org/sqlite`).
  Bila memakai GORM, ambil dengan `sqlDB, _ := gormDB.DB()`.
- Bila tabel dibuat lewat tool migration sendiri (golang-migrate, goose, Atlas), ambil SQL-nya dari
  `store.Schema()` dan jangan panggil `Migrate`.
- Nama tabel bisa diganti dengan `sqlstore.WithTable("sso_sessions_survei")`.
- Baris kedaluwarsa tidak terbaca, tetapi tetap ada di tabel. Jalankan `store.Prune(ctx)` secara berkala:

```go
go func() {
	for range time.Tick(time.Hour) {
		if n, err := store.Prune(context.Background()); err != nil {
			log.Println("prune sso_sessions:", err)
		} else if n > 0 {
			log.Println("prune sso_sessions:", n, "baris dihapus")
		}
	}
}()
```

Sudah diuji ke PostgreSQL 16, MySQL 5.7, MariaDB 10.11, dan SQLite.

### Store buatan sendiri

Implementasikan tiga method, lalu uji dengan suite kontrak:

```go
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error) // nil, nil bila tidak ada atau kedaluwarsa
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error // ttl <= 0 berarti hapus
	Delete(ctx context.Context, key string) error // tidak error bila key tidak ada
}
```

```go
func TestMyStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Store { return mystore.New(...) })
}
```

Bila store Anda bisa mengambil sekaligus menghapus nilai secara atomik, tambahkan method
`Take(ctx, key) ([]byte, error)`. SDK memakainya supaya kode login mode token benar-benar sekali pakai.

## 9. Mode token

Mode token untuk backend Go yang hanya menyediakan API, sedangkan tampilannya ada di tempat lain:

- SPA (React/Vue) di domain berbeda, misalnya frontend `https://app.baliprov.go.id` dan API `https://api.baliprov.go.id`.
- Aplikasi mobile, misalnya aplikasi Flutter `siwalatri_mobile`.

Bila frontend berada di domain atau subdomain yang sama dengan backend, mode cookie biasa lebih aman dan lebih sederhana
(lihat bagian 12).

### Alur

1. Aplikasi klien membuat `code_verifier` acak dan `code_challenge = base64url(SHA-256(code_verifier))` (PKCE).
2. Klien membuka `{API}/sso/login?mode=token&returnTo=...&code_challenge=...&code_challenge_method=S256&state=...`
   di browser (SPA: pindah halaman; mobile: browser sistem, bukan WebView).
3. User login di server SSO seperti biasa.
4. Backend mengarahkan browser ke `returnTo?code=...&state=...`. Kode ini berlaku 1 menit dan hanya bisa dipakai sekali.
5. Klien mengirim `POST {API}/sso/exchange` dengan JSON `{"code": "...", "code_verifier": "..."}` dan mendapat:

```json
{"token": "....", "tokenType": "Bearer", "expiresIn": 43200, "session": {"authenticated": true, "user": {...}, "roles": [...]}}
```

6. Setiap request API mengirim header `Authorization: Bearer <token>`. Middleware yang sama
   (`RequireAuth`, `RequireRole`, `Check`) membaca token ini tanpa kode tambahan.
7. Logout: `POST {API}/sso/logout` dengan header yang sama. Logout terpusat dari server SSO juga mengakhiri token.

Token tidak pernah muncul di URL, dan store hanya menyimpan hash-nya. Tidak ada refresh token: bila API membalas
`401`, klien mengulang login.

### Konfigurasi backend

```env
SSO_TOKEN_MODE=true
SSO_ALLOWED_RETURN_TO=https://app.baliprov.go.id/login/callback,siwalatri://login
```

`SSO_ALLOWED_RETURN_TO` wajib diisi. Kode login hanya dikirim ke alamat yang diawali salah satu entri ini,
sehingga penyerang tidak bisa meminta kode dikirim ke domainnya sendiri.

SPA di domain lain memanggil API lewat `fetch`, jadi backend perlu CORS untuk origin frontend, termasuk
header `Authorization` dan `Content-Type`. SDK tidak mengatur CORS; pakai middleware framework Anda, misalnya:

```go
// net/http dengan github.com/rs/cors
handler := cors.New(cors.Options{
	AllowedOrigins: []string{"https://app.baliprov.go.id"},
	AllowedMethods: []string{"GET", "POST"},
	AllowedHeaders: []string{"Authorization", "Content-Type"},
}).Handler(mux)
```

Aplikasi mobile tidak membutuhkan CORS.

### Contoh klien SPA (JavaScript)

```js
const API = 'https://api.baliprov.go.id';
const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Dipanggil saat user menekan tombol "Masuk".
export async function login() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  sessionStorage.setItem('sso_verifier', verifier);
  sessionStorage.setItem('sso_state', state);
  location.href = `${API}/sso/login?` + new URLSearchParams({
    mode: 'token',
    returnTo: `${location.origin}/login/callback`,
    code_challenge: b64url(new Uint8Array(digest)),
    code_challenge_method: 'S256',
    state,
  });
}

// Dijalankan di halaman /login/callback.
export async function finishLogin() {
  const params = new URLSearchParams(location.search);
  history.replaceState(null, '', location.pathname); // hapus kode dari address bar
  if (params.get('state') !== sessionStorage.getItem('sso_state')) throw new Error('state tidak cocok');
  const res = await fetch(`${API}/sso/exchange`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: params.get('code'), code_verifier: sessionStorage.getItem('sso_verifier') }),
  });
  sessionStorage.removeItem('sso_verifier');
  sessionStorage.removeItem('sso_state');
  if (!res.ok) throw new Error('login gagal');
  return res.json(); // { token, expiresIn, session }; simpan token di memori aplikasi
}

// Request API berikutnya.
fetch(`${API}/api/laporan`, { headers: { Authorization: `Bearer ${token}` } });
```

Simpan token di memori aplikasi (state React/Vue/Pinia). `localStorage` membuat token bisa dicuri bila
halaman terkena XSS.

### Contoh klien Flutter

Memakai package `flutter_web_auth_2`, `crypto`, `http`, dan `flutter_secure_storage`. Deep link
`siwalatri://login` harus didaftarkan di konfigurasi Android dan iOS sesuai dokumentasi `flutter_web_auth_2`.

```dart
import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';
import 'package:http/http.dart' as http;

const api = 'https://api.baliprov.go.id';

String _b64url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Future<String> loginSSO() async {
  final rnd = Random.secure();
  final verifier = _b64url(List<int>.generate(32, (_) => rnd.nextInt(256)));
  final state = _b64url(List<int>.generate(16, (_) => rnd.nextInt(256)));
  final challenge = _b64url(sha256.convert(utf8.encode(verifier)).bytes);

  final url = Uri.parse('$api/sso/login').replace(queryParameters: {
    'mode': 'token',
    'returnTo': 'siwalatri://login',
    'code_challenge': challenge,
    'code_challenge_method': 'S256',
    'state': state,
  });
  final result = await FlutterWebAuth2.authenticate(url: url.toString(), callbackUrlScheme: 'siwalatri');
  final params = Uri.parse(result).queryParameters;
  if (params['state'] != state) throw Exception('state tidak cocok');

  final res = await http.post(
    Uri.parse('$api/sso/exchange'),
    headers: {'Content-Type': 'application/json'},
    body: jsonEncode({'code': params['code'], 'code_verifier': verifier}),
  );
  if (res.statusCode != 200) throw Exception('login gagal');
  return jsonDecode(res.body)['token'] as String; // simpan dengan flutter_secure_storage
}
```

Contoh JavaScript dan Flutter di atas mengikuti kontrak yang sudah diuji di sisi Go, tetapi kodenya sendiri
belum dijalankan di browser atau perangkat.

## 10. Sinkron user ke tabel lokal

Package `usersync` membuat user di tabel aplikasi saat login pertama, dan memperbarui datanya setiap login
berikutnya. Ini setara trait `HasSSOAuthentication` di Laravel.

Langkah 1, implementasikan repository untuk ORM Anda. Contoh GORM (versi lengkapnya di `examples/gorm-usersync`):

```go
type User struct {
	ID        uint   `gorm:"primaryKey"`
	SSOUserID string `gorm:"column:sso_user_id;uniqueIndex;size:64"`
	Name      string
	Email     string
	NIP       string `gorm:"column:nip;size:32"`
	OPD       string `gorm:"column:opd"`
}

type UserRepository struct{ DB *gorm.DB }

func (r UserRepository) FindBySSOID(ctx context.Context, id string) (*User, error) {
	var u User
	err := r.DB.WithContext(ctx).Where("sso_user_id = ?", id).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &u, err
}

func (r UserRepository) Create(ctx context.Context, data map[string]any) (*User, error) {
	if err := r.DB.WithContext(ctx).Model(&User{}).Create(data).Error; err != nil {
		return nil, err
	}
	return r.FindBySSOID(ctx, data["sso_user_id"].(string))
}

func (r UserRepository) Update(ctx context.Context, u *User, data map[string]any) (*User, error) {
	return u, r.DB.WithContext(ctx).Model(u).Updates(data).Error
}
```

Untuk sqlc atau `database/sql`, tulis tiga method yang sama dengan query biasa.

Langkah 2, sambungkan ke hook `OnLogin`:

```go
users := usersync.New[User](UserRepository{DB: db}, usersync.Options{
	CreateMapping: usersync.Mapping{
		"name":  usersync.Field("name"),
		"email": usersync.Field("email"),
		"nip":   usersync.Field("nip"),
		"opd":   usersync.Field("unit_kerja.nama"), // titik untuk masuk ke objek
	},
	UpdateMapping: usersync.Mapping{
		"name": usersync.Field("name"),
		"opd":  usersync.Field("unit_kerja.nama"),
	},
})

cfg.Hooks.OnLogin = func(ctx context.Context, hc ssobroker.HookContext) (map[string]any, error) {
	u, err := users.Sync(ctx, hc.Payload)
	if err != nil {
		return nil, err // login dibatalkan dan error dicatat di log
	}
	return map[string]any{"userId": u.ID}, nil // tersimpan di Session.Extra
}
```

Langkah 3, ambil user lokal di handler:

```go
u, err := users.FindBySession(r.Context(), s) // setara User::currentSSOUser()
```

Catatan:

- Kolom id SSO default-nya `sso_user_id`; ganti dengan `Options.SSOIDField`.
- Default mapping: saat dibuat `name` dan `email`, saat login berikutnya `name` dan `email` diperbarui.
- Field yang kosong di payload dilewati, jadi tidak menimpa data lokal.
- `usersync.Value(func(p ssobroker.Payload) any {...})` untuk nilai hasil hitungan.
- `Options.NoUpdate: true` bila data lokal tidak boleh berubah setelah dibuat.
- Kolom `sso_user_id` sebaiknya unik. Bila dua login pertama terjadi bersamaan, `Sync` mengambil baris yang dibuat request lain.

## 11. Kustomisasi dengan hooks

Hooks menggantikan cara "extend `SSOBrokerManager`" di Laravel. Semua hook opsional.

### Siapa yang boleh masuk aplikasi (`Authorize`)

Default: user boleh masuk bila punya minimal satu role untuk kode broker ini. Contoh aturan seperti
aplikasi Survei, yaitu user tanpa role tetap boleh mengisi formulir `/e/{slug}`:

```go
cfg.Hooks.Authorize = func(ctx context.Context, hc ssobroker.HookContext) (bool, error) {
	if len(hc.Roles) > 0 {
		return true, nil
	}
	target, _ := hc.Payload["urlToRedirect"].(string)
	u, err := url.Parse(target)
	return err == nil && strings.HasPrefix(u.Path, "/e/"), nil
}
```

User yang ditolak diarahkan ke halaman 403 dengan pesan "Anda tidak memiliki akses ke aplikasi ini".

### Daftar hook

| Hook | Kapan dipanggil | Kegunaan |
|---|---|---|
| `ResolveRoles(payload) []string` | Saat login | Mengambil role dari bentuk payload yang berbeda |
| `Authorize(ctx, hc) (bool, error)` | Saat login | Menentukan siapa yang boleh masuk aplikasi |
| `OnLogin(ctx, hc) (map[string]any, error)` | Setelah lolos `Authorize` | Sinkron user, menyimpan data ke `Session.Extra` |
| `OnLogout(ctx, session, reason)` | Session berakhir (`user` atau `remote`) | Audit log, membersihkan cache |
| `SerializeSession(session, default) any` | `/sso/check`, `/sso/user`, `/sso/exchange` | Mengubah bentuk JSON untuk frontend |
| `OnError(req, err) *Result` | Login gagal | Mengganti halaman error bawaan; kembalikan `nil` untuk memakai default |
| `Verifier(ctx, token)` | Saat callback | Mengganti panggilan ke server SSO (proxy khusus, test) |

`hc.Request` adalah request callback. Untuk aplikasi `net/http`, Gin, atau Echo, `ssobroker.HTTPRequest(hc.Request)`
memberikan `*http.Request` aslinya.

### Pesan dan halaman

```go
cfg.Messages.NotAuthorizedApp = "Akun Anda belum didaftarkan untuk aplikasi Survei."
cfg.NotAuthorizedURL = "/akses-ditolak" // halaman 403 milik aplikasi; ?reason=forbidden atau not_authorized ditambahkan
```

## 12. Frontend di domain yang sama

Bila halaman frontend dilayani dari domain yang sama dengan backend Go (atau subdomain dengan
`SSO_COOKIE_DOMAIN=.baliprov.go.id`), cukup pakai mode cookie:

```js
const res = await fetch('/sso/check', { credentials: 'include' });
const { authenticated, user, roles, defaultRole } = await res.json();
if (!authenticated) location.href = '/sso/login?returnTo=' + encodeURIComponent(location.pathname);

// Ganti role aktif
await fetch('/sso/switch-role', {
  method: 'POST', credentials: 'include',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ role: 'operator' }),
});
```

Request `fetch` ke API yang dilindungi otomatis mendapat `401` JSON bila header `Accept: application/json` dikirim.

Bentuk JSON `/sso/check` sama dengan SDK Node.js, sehingga komponen `@pemprov-bali/sso-broker-sdk/react`,
`/vue`, dan `/client` seharusnya bisa dipakai terhadap backend Go. Kombinasi ini belum diuji langsung.

## 13. Development dan testing

### Mock server SSO

Anda tidak perlu kode broker asli untuk mulai development.

```bash
# dari folder repo SDK
go run ./cmd/sso-mock-server -port 4000
# atau, setelah SDK dipublikasikan, dari folder mana pun
go run github.com/uptd-pelita/sso-broker-sdk-go/cmd/sso-mock-server@latest -port 4000
```

```env
SSO_DOMAIN=http://127.0.0.1:4000
SSO_BROKER_CODE=DEV-APP
```

User uji: **1** Admin Demo (`admin`, `operator`), **2** Operator Demo (`operator`), **3** Tanpa Akses (tanpa role).
Opsi: `-auto-login 1` untuk melewati halaman pilih user, `-token-style path` untuk meniru callback `/auth-data/{token}`,
`-secret` bila `SSO_JWT_SECRET` diisi. Simulasi logout terpusat: buka `http://127.0.0.1:4000/mock/logout?user=1`.

Buka aplikasi di `localhost` atau `127.0.0.1` secara konsisten. Keduanya dianggap host berbeda oleh browser.

### Test otomatis aplikasi Anda

```go
func TestDashboard(t *testing.T) {
	mock := ssotest.NewServer(ssotest.Options{
		JWTSecret: "uji",
		AutoLogin: "7",
		Users: []ssotest.User{{ID: 7, Name: "Ni Luh Ayu", Roles: []string{"admin"},
			Extra: map[string]any{"nip": "198001012010011001"}}},
	})
	defer mock.Close()

	broker, _ := ssobroker.New(ssobroker.Config{SSODomain: mock.URL, BrokerCode: "DEV-APP", JWTSecret: "uji"})
	app := httptest.NewServer(newRouter(broker)) // router aplikasi Anda
	defer app.Close()

	jar, _ := cookiejar.New(nil)
	resp, _ := (&http.Client{Jar: jar}).Get(app.URL + "/dashboard") // login otomatis lewat mock
	// periksa resp ...

	mock.LogoutAll(context.Background(), "7") // simulasi logout di aplikasi lain
}
```

## 14. Checklist production

- [ ] `APP_URL` berisi URL publik aplikasi dengan `https://`.
- [ ] `APP_ENV=production`, supaya SDK menolak konfigurasi berbahaya saat start.
- [ ] `cfg.Store` memakai Redis atau database, bukan memory, terutama bila aplikasi lebih dari satu instance.
- [ ] Bila memakai `sqlstore`, `Prune` dijalankan berkala.
- [ ] URL callback (`{APP_URL}/sso/callback`) dan logout link (`{APP_URL}/sso/remote-logout`) sudah dikonfirmasi ke pengelola SSO.
- [ ] `SSO_TRUST_PROXY=true` hanya bila `APP_URL` dikosongkan dan reverse proxy menimpa `X-Forwarded-*`.
- [ ] Route sensitif memakai `RequireRole`, bukan hanya `RequireAuth`.
- [ ] Mode token: `SSO_ALLOWED_RETURN_TO` hanya berisi alamat frontend/deep link resmi, dan CORS hanya untuk origin frontend.

Yang sudah aktif otomatis tanpa pengaturan: cookie `HttpOnly` dan `SameSite=Lax` (`Secure` di https), session id
diganti setiap login, store hanya menyimpan hash, `returnTo` dibatasi ke domain aplikasi, header `Host` tidak dipercaya,
token untuk kode broker lain ditolak, serta batas idle 2 jam dan absolut 12 jam.

## 15. Pindah dari SDK Laravel

| Laravel | Go |
|---|---|
| `config/sso-broker.php`, `.env` `SSO_*` | `ssobroker.ConfigFromEnv()` dengan variabel yang sama |
| `Route::middleware('sso.auth')` | `broker.RequireAuth`; untuk Gin `ssoGuard()` (bagian 5) |
| `Route::middleware('sso.role:admin,editor')` | `broker.RequireRole("admin", "editor")` |
| `SSOBroker::getUser()`, `getRoles()`, `getDefaultRole()` | `s.User`, `s.Roles`, `s.DefaultRole` |
| `SSOBroker::hasRole()`, `hasAnyRole()` | `s.HasRole()`, `s.HasAnyRole()` |
| `SSOBroker::getSSOUserId()` | `s.SSOUserID` |
| `SSOBroker::setIntendedUrl('/x')` | `/sso/login?returnTo=/x` atau `broker.LoginURL("/x")` |
| `extends SSOBrokerManager` + `checkAuthorization` | `cfg.Hooks.Authorize` |
| `afterSuccessfulAuth` | `cfg.Hooks.OnLogin` |
| Trait `HasSSOAuthentication` | `usersync.New(...)` |
| `/sso/authenticate` | `/sso/login` |
| `/auth-data/{authData?}` | `/sso/callback/{token}`; set `SSO_CALLBACK_ROUTE=/auth-data` untuk path lama |
| `POST /sso/logout` (dari server SSO) | `/sso/remote-logout` |
| `GET /logout` | `/sso/logout` |
| `SSO_NOT_AUTHORIZED_ROUTE` (nama route) | `SSO_NOT_AUTHORIZED_URL` (URL) |

Perbedaan perilaku: session id diganti setiap login, `returnTo` dibatasi ke domain aplikasi, ada batas waktu session,
dan logout terpusat langsung berfungsi karena `logoutLink` default-nya route yang memang ada. Pada SDK Laravel,
`logoutLink` default-nya `/keluar` yang tidak disediakan package.

## 16. Troubleshooting

**Aplikasi gagal start: "BaseURL is required in production".** Isi `APP_URL`.

**Halaman error 500 "Login SSO belum dapat diproses" di server, tetapi jalan di laptop.** `APP_URL` kosong dan aplikasi
dibuka lewat domain, bukan `localhost`. Isi `APP_URL`. Detailnya tercatat di log aplikasi.

**"Invalid browser session!" setelah login.** Cookie `sso_state` (di https: `__Host-sso_state`) tidak kembali ke callback. Penyebab umum: aplikasi dibuka
di host yang berbeda dari `APP_URL` (`localhost` dan `127.0.0.1` dianggap berbeda), `SameSite` diubah ke `Strict`,
atau cookie `Secure` dipakai di `http`.

**Redirect ke callback yang salah di belakang nginx.** Isi `APP_URL`. Bila tidak bisa, aktifkan `SSO_TRUST_PROXY=true`
dan pastikan nginx mengirim `proxy_set_header X-Forwarded-Proto $scheme;` dan `proxy_set_header X-Forwarded-Host $host;`.

**"Invalid JWT data!".** `SSO_JWT_SECRET` berbeda dengan server SSO, atau token diterbitkan untuk kode broker lain.

**"Anda tidak memiliki akses ke aplikasi ini".** User tidak punya role untuk kode broker ini di server SSO, atau
hook `Authorize` mengembalikan `false`.

**User kadang ter-logout sendiri, atau logout terpusat tidak berpengaruh.** Aplikasi berjalan lebih dari satu instance
dengan store memory. Pakai `redisstore` atau `sqlstore`.

**Server SSO tidak bisa dihubungi.** User diarahkan ke halaman server SSO dan log mencatat `server_error`. Periksa koneksi
dari server aplikasi ke `SSO_DOMAIN` dan nilai `SSO_HTTP_TIMEOUT`.

**Mode token: `invalid_return_to`.** `returnTo` tidak diawali salah satu entri `SSO_ALLOWED_RETURN_TO`. Pencocokan memperhatikan
skema, host, dan awal path.

**Mode token: `invalid_grant` saat exchange.** Kode sudah dipakai, lewat dari 1 menit, atau `code_verifier` tidak cocok
dengan `code_challenge` yang dikirim saat login.

**Mode token: browser memblokir `fetch` ke `/sso/exchange`.** CORS belum diatur untuk origin frontend.

## 17. Untuk maintainer SDK

Struktur module:

| Path | Isi | Dependency eksternal |
|---|---|---|
| `/` | Core, `jwt`, `store/memory`, `store/storetest`, `usersync`, `ssotest`, `adaptertest`, `cmd/sso-mock-server` | Tidak ada |
| `/tests/frameworks` | Test pola penghubung chi, Gin, Echo, Fiber (tidak dirilis) | chi, Gin, Echo, Fiber |
| `/store/redisstore` | Store Redis | go-redis v9 |
| `/store/sqlstore` | Store SQL | Tidak ada (driver hanya untuk test) |
| `/examples/*` | Contoh aplikasi | Sesuai contoh |

Menjalankan semua test:

```bash
./scripts/test-all.sh
# termasuk database asli:
SSO_TEST_REDIS_ADDR=127.0.0.1:6379 \
SSO_TEST_POSTGRES_DSN='postgres://user:pass@127.0.0.1:5432/db?sslmode=disable' \
SSO_TEST_MYSQL_DSN='user:pass@tcp(127.0.0.1:3306)/db' \
./scripts/test-all.sh
```

Rilis: tag module utama dulu (`v0.1.0`), lalu tiap submodule dengan prefix path-nya (`store/redisstore/v0.1.0`,
`store/sqlstore/v0.1.0`). `tests/` dan `examples/` tidak diberi tag. Directive `replace` di `go.mod` submodule hanya berlaku di repo ini dan diabaikan
oleh aplikasi pemakai, jadi versi di `require` harus menunjuk tag yang sudah dipublikasikan.

Rancangan dan keputusan desain ada di [docs/design/sso-broker-go.md](design/sso-broker-go.md).
