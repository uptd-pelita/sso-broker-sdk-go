# Rancangan SSO Broker SDK untuk Go

Status: **S1 sampai S5 selesai** (3 Des 2026): core, review keamanan, mode token, `usersync`, store Redis/SQL, adapter Gin/Echo/Fiber, contoh, dan panduan (`docs/panduan.md`). OPEN-5 masih menunggu informasi dari pengelola server SSO.

Catatan implementasi S1: fungsi generik untuk route bernama `RouteHandler` (bukan `Routes`, karena nama itu sudah dipakai tipe konfigurasi route). Fixture interop JWT dibuat dengan skrip Python yang meniru `JWT::encode` Laravel dan `JWT.encode` Node; uji silang dengan kode PHP/Node asli belum dijalankan.
Tanggal: 3 Desember 2026

## Keputusan

- **D1 (3 Des 2026, dari user).** SDK agnostik framework. Pemakai bebas memilih framework HTTP.
  Pelaksanaannya dijelaskan di bagian 4.1.
- **D2 (3 Des 2026, dari user).** SDK bisa dipakai aplikasi web penuh (browser langsung membuka aplikasi Go)
  maupun backend yang hanya menyediakan API untuk SPA atau aplikasi mobile. Pelaksanaannya dijelaskan di bagian 6.1.
- **D3 (3 Des 2026, dari user).** Module path `github.com/uptd-pelita/sso-broker-sdk-go`.
- **D4 (3 Des 2026, dari user).** "Bukan backend" berarti aplikasi web penuh. Alur CLI/desktop tidak dirancang.
- **D7 (3 Des 2026, dari user).** SDK kembali menjadi satu package `ssobroker` untuk semua framework. Adapter
  `adapter/gin|echo|fiber` dan package `framework` dihapus. Penghubung per framework ditulis di aplikasi: Echo dan
  Fiber memakai pembungkus `net/http` bawaannya, Gin memakai `broker.Check` (fungsi baru). Pola ini diuji di
  `tests/frameworks`. Bagian 4.1 di bawah adalah catatan rancangan lama yang digantikan D7.
- **D6 (dibatalkan oleh D7).** Lapisan framework opsional di submodule
  `framework`, meniru pola framework internal yang membungkus router (satu `Context`, satu bentuk handler dan
  middleware). Inti SDK tetap khusus SSO. Mesin default `net/http` dan bisa diganti (`framework/engine/gin`).
  Cakupan versi pertama: routing, `Context`, middleware SSO (`Auth`, `Role`, `ActiveRole`), error JSON seragam,
  request id, log, dan graceful shutdown. Belum termasuk validasi dan CRUD otomatis.
- **D5 (3 Des 2026, dari user).** Penyimpanan juga agnostik. SDK hanya menetapkan kontrak `Store` dan
  `usersync.Repository`; aplikasi pemakai yang memilih Redis, PostgreSQL, MySQL, atau penyimpanan lain (bagian 7 dan 8).

Dokumen ini adalah satu-satunya sumber spesifikasi package Go. Label yang dipakai:
**FACT** (terlihat di source referensi), **PROPOSAL** (usulan), **ASSUMPTION**
(dugaan yang belum dikonfirmasi), **OPEN** (keputusan yang ditunggu dari tim).

## 1. Sumber yang dianalisis

| Sumber | Versi | Isi yang dibaca |
|---|---|---|
| `uptd-pelita/sso-broker-sdk` (Laravel) | 1.4, commit `6563a01` | seluruh `src/`, `config/`, `routes/` |
| `@pemprov-bali/sso-broker-sdk` (Node.js) | 1.0.0 (rilis 3 Des 2026) | `README`, `CHANGELOG`, file `.d.ts`, dan source TypeScript asli dari source map (`broker.ts`, `jwt.ts`, `config.ts`, `redirect.ts`, `roles.ts`, `encoding.ts`) |
| `survei-baliprov` (pemakai Laravel SDK) | lokal | `EvaluationSSOBrokerManager`, `RequireSurveyAdmin`, `routes/sso.php`, `.env.example` |

Server SSO (`sso.baliprov.go.id`) tidak dianalisis langsung. Semua yang ditulis tentang
server di bawah adalah perilaku yang **dipakai oleh kedua SDK**, bukan spesifikasi resmi server.

## 2. Protokol SSO (kontrak yang wajib sama)

Bagian ini adalah kontrak integrasi. Package Go harus mengikutinya persis, karena server SSO
tidak membedakan broker PHP, Node.js, atau Go (FACT, README Node "How it works").

```mermaid
sequenceDiagram
  participant B as Browser
  participant G as Aplikasi Go (broker)
  participant S as Server SSO
  B->>G: GET /dashboard (tanpa session)
  G-->>B: 302 ke /sso/login?returnTo=/dashboard
  B->>G: GET /sso/login
  G-->>B: 302 ke {SSO_DOMAIN}/authBroker/<JWT> + Set-Cookie sso_state
  B->>S: GET /authBroker/<JWT>, user login di server SSO
  S-->>B: 302 ke {redirect}?authData=<token>
  B->>G: GET /sso/callback?authData=<token>
  G->>S: POST /api/v1/auth/jwt/verify (form: token)
  S-->>G: {"status": ..., "data": "<JWT payload>"}
  G->>G: verifikasi HS256, cek sessionRequest == cookie sso_state, cek role
  G-->>B: 302 ke urlToRedirect + Set-Cookie sso_session
  S->>G: POST /sso/remote-logout (sessionId=<sessionRequest>) saat user logout di aplikasi lain
```

**FACT, sama di Laravel dan Node:**

1. **JWT keluar (broker ke server).** HS256, header `{"alg":"HS256","typ":"JWT"}`, base64url tanpa padding,
   ditandatangani dengan `SSO_JWT_SECRET`. Payload:
   `redirect` (URL callback absolut), `urlToRedirect` (URL tujuan setelah login atau `null`),
   `logoutLink` (URL yang dipanggil server untuk logout terpusat), `kode_broker`, `sessionRequest`.
   Browser diarahkan ke `{SSO_DOMAIN}/authBroker/{jwt}`.
2. **Callback.** Token datang lewat `?authData=`, segmen path `/callback/{token}`, atau body POST `authData`.
3. **Verifikasi token.** `POST {SSO_DOMAIN}/api/v1/auth/jwt/verify` dengan body
   `application/x-www-form-urlencoded` `token=<authData>`. Response JSON `{status, data}`.
   Token dianggap gagal bila `status` atau `data` "kosong" menurut aturan PHP `empty()`
   (`null`, `false`, `0`, `""`, `"0"`, array kosong). `data` adalah string JWT HS256 dengan secret yang sama.
4. **Payload login** yang dibaca SDK: `user` (objek, minimal `id`, `name`, `email`), `roles` (array),
   `sessionRequest`, `urlToRedirect`. Server boleh mengirim field lain; SDK menyimpan payload utuh.
5. **Validasi browser.** `payload.sessionRequest` harus sama dengan nilai yang dibuat broker saat login.
6. **Otorisasi default.** User boleh masuk bila `roles` tidak kosong. `defaultRole` adalah role pertama.
7. **Logout terpusat.** Server memanggil `logoutLink` dengan parameter `sessionId` yang isinya `sessionRequest`.
   Endpoint ini **tidak membawa tanda tangan atau token** apa pun (lihat risiko R3).
8. **Env.** Nama variabel `SSO_*` sama di kedua SDK sehingga `.env` lama bisa dipakai ulang.

**OPEN-5 (bisa menyusul):** bentuk `roles` di server asli. Node menerima string, angka, atau objek
dan mengambil `name`/`code`/`kode`/`slug`/`id`. Go mengikuti aturan yang sama sampai ada contoh payload asli.

## 3. Perbedaan Laravel dan Node, dan pilihan Go

| Topik | Laravel 1.4 | Node 1.0 | Go (PROPOSAL) |
|---|---|---|---|
| Penyimpanan session | session Laravel, `sessionRequest` = session id Laravel | store server-side, cookie `sso_session` berisi id acak | ikut Node |
| Rotasi session id saat login | tidak ada (rawan session fixation) | id baru setiap login, `sessionRequest` di cookie `sso_state` | ikut Node |
| `logoutLink` default | `{host}/keluar` (bukan route package, jadi logout terpusat tidak jalan tanpa setup) | `{baseUrl}/sso/remote-logout` | ikut Node |
| Route default | `/sso/authenticate`, `/auth-data/{token?}`, `/logout`, `POST /sso/logout` | semua di `/sso/*` | ikut Node, `SSO_CALLBACK_ROUTE=/auth-data` tetap didukung |
| Cek open redirect `returnTo`/`urlToRedirect` | tidak ada | hanya path same-origin | ikut Node |
| Timeout session | ikut session Laravel | idle 7200 dtk, absolut 43200 dtk | ikut Node |
| Login di dua tab bersamaan | gagal "Invalid browser session" | callback kedua memakai session yang sudah ada | ikut Node |
| Kustomisasi | extend `SSOBrokerManager` | `hooks` atau subclass | `Hooks` (Go tidak punya inheritance) |
| Ganti role aktif | tidak ada | `POST /sso/switch-role` (JSON) | ikut Node |

Alasan utama mengikuti Node: Node sudah menutup celah Laravel (fixation, open redirect, logout terpusat
yang tidak jalan) dan tetap kompatibel dengan server SSO yang sama.

Satu keuntungan tambahan: bila route dan bentuk JSON `/sso/check` di Go sama persis dengan Node,
frontend React/Vue di depan backend Go bisa langsung memakai `@pemprov-bali/sso-broker-sdk/react`,
`/vue`, atau `/client` tanpa SDK frontend baru.

## 4. Struktur package

**PROPOSAL.** Core hanya memakai standard library supaya aplikasi yang memakai Gin tidak ikut
menarik Echo, Redis, dan sebagainya. Adapter dan store yang butuh dependency eksternal dibuat
sebagai module Go terpisah (`go.mod` sendiri) di repo yang sama.

```
sso-broker-sdk-go/                     module github.com/uptd-pelita/sso-broker-sdk-go (D3)
├── ssobroker.go, config.go, ...       package ssobroker: Broker, Config, Session, Hooks, Error, middleware net/http
├── jwt/                               HS256 encode/decode, kompatibel Laravel JWT::encode/decode dan Node JWT
├── store/storetest/                   test suite kontrak untuk implementasi Store apa pun
├── store/memory/                      MemoryStore (dev, satu proses)
├── store/redisstore/      (go.mod)    go-redis v9
├── store/sqlstore/        (go.mod)    database/sql: PostgreSQL dan MySQL
├── tests/frameworks/       (go.mod)    test pola penghubung chi, Gin, Echo, Fiber (D7), tidak dirilis
├── usersync/                          sinkron user lokal (setara trait HasSSOAuthentication)
├── ssotest/                           mock server SSO berbasis httptest untuk test
├── adaptertest/                       test suite kontrak yang wajib dilulusi setiap adapter
├── cmd/sso-mock-server/               binary mock server untuk development
├── examples/nethttp, examples/gorm-usersync
└── docs/design/sso-broker-go.md       dokumen ini
```

### 4.1 Mekanisme wrapping agar agnostik framework (D1) — digantikan D7

> Catatan: adapter per framework di bawah sudah dihapus (D7). Yang tetap berlaku: kontrak netral `Request`/`Result`,
> `Adapter[C]`, dan `adaptertest`.

Prinsipnya: **seluruh logika SSO hanya ditulis satu kali di core**, dan core tidak pernah menyentuh
tipe milik framework. Setiap framework cukup "dibungkus" oleh adapter yang mengerjakan tiga hal:

1. mengubah request asli framework menjadi `ssobroker.Request`,
2. menulis `ssobroker.Result` ke response asli framework,
3. menaruh `*Session` di context framework supaya handler aplikasi bisa membacanya.

Adapter `net/http` juga dibangun dengan cara ini, jadi tidak ada jalur kode khusus untuk framework tertentu.

```mermaid
flowchart LR
  subgraph Framework
    A[net/http / chi] --> W1[adapter nethttp<br/>di core]
    B[Gin] --> W2[adapter gin]
    C[Echo] --> W3[adapter echo]
    D[Fiber] --> W4[adapter fiber]
    E[framework lain] --> W5[adapter buatan pemakai]
  end
  W1 & W2 & W3 & W4 & W5 -->|ssobroker.Request| K[Core Broker<br/>login, callback, guard, logout]
  K -->|ssobroker.Result| W1 & W2 & W3 & W4 & W5
  K --> S[(Store)]
```

#### Kontrak netral di core

```go
// Request dibuat berupa interface (bukan struct) supaya adapter tidak perlu menyalin
// seluruh request. Body hanya dibaca saat route membutuhkannya (callback POST, exchange, switch-role).
type Request interface {
    Context() context.Context
    Method() string
    URL() *url.URL                       // URL lengkap: path + query
    Header(name string) string           // Accept, Authorization, X-Forwarded-*, Content-Type
    Cookie(name string) (string, bool)
    FormValue(name string) string        // query string lalu body form (authData, sessionId)
    DecodeJSON(v any) error              // body JSON (switch-role, exchange)
}

// Result adalah "rencana response". Core tidak pernah menulis response sendiri.
type Result struct {
    Status  int            // 200, 302, 401, 403, ...
    Header  http.Header    // Location, Content-Type, Allow
    Cookies []*http.Cookie // sso_session, sso_state
    Body    []byte
}

func (b *Broker) Dispatch(req Request) (*Result, bool)                     // false = path bukan route SSO
func (b *Broker) Authenticate(req Request, opt GuardOptions) (*Session, *Result) // Session != nil berarti lolos
```

#### Kerangka adapter generik

Bagian yang sama untuk semua framework (cek session, tulis respons gagal, simpan session) ditulis
sekali di core memakai generics. Adapter framework hanya mengisi tiga fungsi kecil.

```go
type Adapter[C any] struct {
    Request    func(c C) Request                // bungkus request asli
    Write      func(c C, res *Result) error     // tulis Result ke response asli
    SetSession func(c C, s *Session)            // simpan session ke context framework
}

// Middleware mengembalikan fungsi guard untuk tipe context framework C.
// ok=false berarti response (redirect/401/403) sudah ditulis dan handler berikutnya tidak boleh jalan.
func Guard[C any](b *Broker, a Adapter[C], opt GuardOptions) func(c C) (ok bool, err error)

// Routes melayani semua route /sso/*. handled=false berarti path bukan milik SSO.
func RouteHandler[C any](b *Broker, a Adapter[C]) func(c C) (handled bool, err error)
```

#### Contoh adapter per framework

**net/http dan chi** (ada di core, tanpa dependency):

```go
mux.Handle("/sso/", broker.Handler())
mux.Handle("GET /dashboard", broker.RequireAuth(dashboardHandler))
mux.Handle("GET /admin", broker.RequireRole("admin")(adminHandler))

func dashboardHandler(w http.ResponseWriter, r *http.Request) {
    sess, _ := ssobroker.FromContext(r.Context())
    fmt.Fprintf(w, "Halo %s, role aktif %s", sess.User.Name, sess.DefaultRole)
}
```

**Gin** (`adapter/gin`). Gin memakai `*http.Request`, jadi `Request` dibungkus dari `c.Request`.
Setelah response gagal ditulis, adapter memanggil `c.Abort()`.

```go
var ginAdapter = ssobroker.Adapter[*gin.Context]{
    Request:    func(c *gin.Context) ssobroker.Request { return ssobroker.FromHTTPRequest(c.Request) },
    Write:      func(c *gin.Context, res *ssobroker.Result) error { ssobroker.WriteHTTP(c.Writer, res); c.Abort(); return nil },
    SetSession: func(c *gin.Context, s *ssobroker.Session) {
        c.Set("sso", s)
        c.Request = c.Request.WithContext(ssobroker.WithSession(c.Request.Context(), s))
    },
}

// Pemakaian di aplikasi:
r.Any("/sso/*path", ssogin.Handler(broker))
r.GET("/admin", ssogin.RequireRole(broker, "admin"), func(c *gin.Context) {
    sess := ssogin.Session(c)
    c.JSON(200, gin.H{"nama": sess.User.Name})
})
```

**Echo** (`adapter/echo`). Sama seperti Gin. Bedanya, handler Echo mengembalikan `error`, jadi `Write`
memakai `c.Blob` dan middleware berbentuk `echo.MiddlewareFunc`.

```go
e.Any("/sso/*", ssoecho.Handler(broker))
e.GET("/admin", adminHandler, ssoecho.RequireRole(broker, "admin"))
```

**Fiber** (`adapter/fiber`). Fiber memakai fasthttp, bukan `net/http`. Adapter mengimplementasikan
`Request` langsung dari `*fiber.Ctx` dan **menyalin setiap string** yang dibaca, karena fasthttp memakai
ulang buffer request setelah handler selesai. Session disimpan di `c.Locals("sso")` dan `c.UserContext()`.

```go
app.All("/sso/*", ssofiber.Handler(broker))
app.Get("/admin", ssofiber.RequireRole(broker, "admin"), func(c *fiber.Ctx) error {
    return c.JSON(fiber.Map{"nama": ssofiber.Session(c).User.Name})
})
```

**Framework lain.** Pemakai menulis `Adapter[C]` sendiri untuk tipe context framework-nya
(sekitar 30–50 baris), atau memanggil `broker.Dispatch` dan `broker.Authenticate` langsung.
README menyediakan resep langkah demi langkah.

#### Menjaga perilaku semua adapter tetap sama

Package `adaptertest` berisi satu test suite kontrak: `adaptertest.Run(t, func(b *Broker) http.Handler)`.
Setiap adapter wajib lulus suite yang sama (login, callback, remote logout, mode token, request JSON
mendapat 401/403, `returnTo` ke domain lain ditolak). Adapter buatan pemakai juga bisa diuji dengan suite ini.
Dengan cara ini, perubahan aturan di core otomatis berlaku untuk semua framework, dan perbedaan perilaku
antar adapter langsung ketahuan saat test.

Adapter Gin, Echo, dan Fiber dibuat sebagai module Go terpisah supaya aplikasi Gin tidak ikut
mengunduh Echo atau Fiber.

Target Go: 1.22 ke atas (pola route `GET /path` di `http.ServeMux`, `log/slog`). Mesin lokal memakai Go 1.26.3.

## 5. API publik

### 5.1 Konfigurasi

```go
type Config struct {
    SSODomain           string        // SSO_DOMAIN, default https://sso.baliprov.go.id
    BrokerCode          string        // SSO_BROKER_CODE, wajib
    JWTSecret           string        // SSO_JWT_SECRET, default SSO-JWT-SECRET-KEY
    BaseURL             string        // SSO_BASE_URL atau APP_URL; sangat disarankan di belakang reverse proxy
    TrustProxy          bool          // SSO_TRUST_PROXY, pakai X-Forwarded-Proto/Host
    Routes              Routes        // default /sso/*
    RedirectAfterLogin  string        // SSO_REDIRECT_AFTER_LOGIN, default "/"
    RedirectAfterLogout string        // SSO_REDIRECT_AFTER_LOGOUT, default "/"
    NotAuthorizedURL    string        // SSO_NOT_AUTHORIZED_URL, kosong = halaman 403 bawaan
    SSOLogoutURL        string        // SSO_LOGOUT_URL
    LogoutLink          string        // SSO_LOGOUT_LINK, default {BaseURL}/sso/remote-logout
    HTTPTimeout         time.Duration // SSO_HTTP_TIMEOUT (detik), default 30s
    HTTPClient          *http.Client  // untuk proxy, TLS khusus, atau test
    Store               Store         // default memory.New() + warning di production
    Cookie              CookieConfig  // sso_session, sso_state, Path /, Secure auto, SameSite Lax
    Session             SessionConfig // idle 2j, absolut 12j, touch 60dtk, state 1j
    Hooks               Hooks
    Messages            Messages      // teks pesan bahasa Indonesia, bisa diganti
    Logger              *slog.Logger
}

func ConfigFromEnv() Config                   // membaca SSO_* seperti Laravel/Node
func New(cfg Config) (*Broker, error)         // isi default, validasi BrokerCode, return error bila salah
```

Urutan prioritas sama seperti Node: nilai di `Config` mengalahkan env, env mengalahkan default.
Di Go, env tidak dibaca diam-diam oleh `New`. Aplikasi memanggil `cfg := ssobroker.ConfigFromEnv()`, mengubah
field yang perlu (misalnya `cfg.Store = redisstore.New(rdb)`), lalu `ssobroker.New(cfg)`. Field yang kosong diisi default.
`New` mengembalikan error saat konfigurasi salah (fail fast saat aplikasi start), berbeda dengan
Node yang baru error saat request login pertama.

### 5.2 Broker dan middleware

```go
func (b *Broker) Handler() http.Handler       // melayani semua route /sso/*, 404 untuk path lain
func (b *Broker) Mount(mux *http.ServeMux)    // daftarkan route satu per satu ke mux

func (b *Broker) RequireAuth(next http.Handler) http.Handler            // setara middleware sso.auth
func (b *Broker) RequireRole(roles ...string) func(http.Handler) http.Handler     // sso.role:a,b (any)
func (b *Broker) RequireAllRoles(roles ...string) func(http.Handler) http.Handler

func FromContext(ctx context.Context) (*Session, bool)  // session yang dipasang middleware
func (b *Broker) GetSession(r *http.Request) (*Session, error)
func (b *Broker) Guard(w http.ResponseWriter, r *http.Request, opt GuardOptions) (*Session, bool)
func (b *Broker) LoginURL(returnTo string) string
func (b *Broker) LogoutURL() string
func (b *Broker) UpdateSession(ctx context.Context, id string, p SessionPatch) (*Session, error)
func (b *Broker) DestroySession(ctx context.Context, id string) error
```

Middleware memakai bentuk standar `func(http.Handler) http.Handler`, jadi langsung jalan di
`net/http`, chi, dan gorilla/mux. Adapter Gin/Echo/Fiber hanya membungkus fungsi yang sama.

Perilaku guard (FACT dari Node, diikuti):
- Request yang mengharapkan JSON (`Accept: application/json` atau `X-Requested-With: XMLHttpRequest`)
  mendapat `401 {"error":"Unauthenticated","message":...,"login":"/sso/login"}` atau `403`.
- Request browser tanpa session diarahkan ke server SSO dengan `returnTo` = URL saat ini (hanya untuk GET/HEAD).
- Role tidak cocok diarahkan ke `NotAuthorizedURL?reason=forbidden`.

### 5.3 Session dan payload

```go
type Session struct {
    ID             string         `json:"-"`
    User           User           // payload.user
    Roles          []string
    DefaultRole    string         // role aktif, bisa diganti lewat /sso/switch-role
    SSOUserID      string         // payload.user.id dinormalisasi ke string
    Payload        Payload        // payload utuh (map[string]any)
    Extra          map[string]any // hasil Hooks.OnLogin
    LoginAt        time.Time
    LastActivityAt time.Time
}

type User struct {
    ID    json.RawMessage // server bisa mengirim angka atau string
    Name  string
    Email string
    Raw   map[string]any  // semua field user dari server (nip, unit_kerja, ...)
}

func (s *Session) HasRole(role string) bool
func (s *Session) HasAnyRole(roles ...string) bool
func (s *Session) HasAllRoles(roles ...string) bool
func (u User) Decode(v any) error  // unmarshal Raw ke struct milik aplikasi
```

`User.Decode` menggantikan "declaration merging" di Node. Contoh:
`var p struct{ NIP string \`json:"nip"\` }; sess.User.Decode(&p)`.

### 5.4 Hooks (pengganti override class)

```go
type HookContext struct {
    Payload Payload
    Roles   []string
    Request Request // kontrak netral (bagian 4.1); ssobroker.HTTPRequest(hc.Request) memberi *http.Request bila ada
}

type Hooks struct {
    ResolveRoles     func(Payload) []string
    Authorize        func(ctx context.Context, hc HookContext) (bool, error)          // Laravel checkAuthorization
    OnLogin          func(ctx context.Context, hc HookContext) (map[string]any, error) // Laravel afterSuccessfulAuth
    OnLogout         func(ctx context.Context, s *Session, reason LogoutReason)        // "user" atau "remote"
    SerializeSession func(s *Session, def ClientSession) any                           // bentuk JSON /sso/check
    OnError          func(req Request, err *Error) *Result                             // nil = pakai respons default
    Verifier         TokenVerifier                                                     // ganti POST /jwt/verify (test, proxy khusus)
}
```

`Authorize` menerima request karena pemakai nyata membutuhkannya: `survei-baliprov`
mengizinkan user tanpa role masuk bila tujuan login adalah `/e/{slug}` (FACT,
`app/Services/EvaluationSSOBrokerManager.php`). Di Go, aplikasi seperti itu memakai cookie
atau `returnTo` dari `hc.Request` atau `hc.Payload["urlToRedirect"]`.

### 5.5 Error

```go
type ErrorCode string // missing_token, invalid_token, session_mismatch, not_authorized,
                      // server_error, misconfigured, hook_failed (sama dengan Node)
type Error struct { Code ErrorCode; Status int; Message string; Payload Payload; Err error }
func (e *Error) Error() string
func (e *Error) Unwrap() error
```

Respons default per kode mengikuti Node: `missing_token` redirect ke `/`, `server_error` redirect
ke `SSO_DOMAIN`, `not_authorized` redirect ke halaman 403, kode lain menampilkan halaman error HTML
atau JSON sesuai header `Accept`.

## 6. Route default

| Method | Path | Fungsi |
|---|---|---|
| GET, POST | `/sso/login?returnTo=/path` | mulai login, redirect ke server SSO |
| GET, POST | `/sso/callback?authData=…` atau `/sso/callback/{token}` | callback dari server SSO |
| GET, POST | `/sso/logout` | logout user; lanjut ke `SSO_LOGOUT_URL` bila diisi |
| GET, POST | `/sso/remote-logout` | dipanggil server SSO dengan `sessionId` |
| GET, HEAD | `/sso/check` | JSON `{authenticated, user, roles, defaultRole, ssoUserId}`, selalu 200 |
| GET, HEAD | `/sso/user` | JSON session, 401 bila belum login |
| POST | `/sso/switch-role` | JSON `{"role":"operator"}`, hanya menerima `application/json` |
| GET, HEAD | `/sso/forbidden` | halaman 403 bawaan |

| POST | `/sso/exchange` | khusus mode token (bagian 6.1): tukar `code` sekali pakai dengan token |

Semua path bisa diganti lewat `Config.Routes`. Untuk aplikasi yang pindah dari Laravel dan URL
callback-nya sudah terdaftar di server SSO, cukup set `SSO_CALLBACK_ROUTE=/auth-data`.

### 6.1 Mode cookie dan mode token (D2)

Login SSO selalu lewat browser, karena user harus mengisi form login di server SSO. Yang berbeda
antara aplikasi web dan backend API hanya cara session dikirim kembali ke aplikasi setelah callback.
Kedua mode memakai store server-side yang sama, jadi logout terpusat tetap jalan di keduanya.

**Mode cookie (default).** Dipakai saat browser membuka aplikasi Go secara langsung: aplikasi
server-rendered, atau SPA di domain atau subdomain yang sama (memakai `SSO_COOKIE_DOMAIN`).
Alurnya persis seperti bagian 2.

**Mode token.** Dipakai saat backend Go hanya menyediakan API untuk SPA di domain lain atau aplikasi mobile.

1. Frontend membuka `GET /sso/login?mode=token&returnTo=https://app-frontend.baliprov.go.id/login/callback`
   (aplikasi mobile memakai deep link, contoh `siwalatri://login`). Mobile membuka halaman ini di browser
   sistem, bukan WebView.
2. Login di server SSO berjalan seperti biasa dan kembali ke `/sso/callback` di backend Go.
3. Backend membuat session di store, lalu redirect ke `returnTo?code=<code>`. `code` berlaku 60 detik
   dan hanya bisa dipakai sekali. Token asli tidak pernah muncul di URL.
4. Frontend mengirim `POST /sso/exchange` dengan JSON `{"code":"…"}` dan mendapat
   `{"token":"…","expiresIn":43200,"session":{…}}`.
5. Request API berikutnya membawa header `Authorization: Bearer <token>`. Middleware yang sama
   (`RequireAuth`, `RequireRole`) membaca token dari header ini.
6. Logout memakai `POST /sso/logout` dengan header yang sama, dan mendapat respons JSON.

Konfigurasi tambahan:

```go
type TokenConfig struct {
    Enabled            bool          // SSO_TOKEN_MODE, default false
    AllowedReturnTo    []string      // SSO_ALLOWED_RETURN_TO: origin frontend dan skema deep link yang diizinkan
    CodeTTL            time.Duration // default 60s
    RequirePKCE        bool          // wajib untuk client mobile, lihat di bawah
}
```

Aturan keamanan mode token:
- `returnTo` absolut hanya diterima bila origin atau skemanya ada di `AllowedReturnTo`. Tanpa daftar ini,
  mode token menolak semua request login (mencegah code dikirim ke domain penyerang).
- Untuk mobile, `code` dilindungi PKCE: aplikasi mengirim `code_challenge` (SHA-256) saat login dan
  `code_verifier` saat exchange. Tanpa PKCE, aplikasi lain yang mendaftarkan skema deep link yang sama bisa mencuri `code`.
- Key store baru: `code:{code}` berisi `{"sessionId":"…","challenge":"…"}`. Key dihapus saat dipakai.
  Store yang mendukung operasi ambil-dan-hapus atomik (`GETDEL` di Redis, `DELETE … RETURNING` di PostgreSQL)
  memakainya lewat interface opsional `TakeStore`.
- Token disimpan frontend di memori atau secure storage (Keychain/Keystore di mobile). Simpan di
  `localStorage` hanya bila tim menerima risiko XSS. Bila SPA bisa berada di subdomain yang sama,
  mode cookie tetap lebih aman.

Middleware memilih sumber session dengan urutan: header `Authorization: Bearer` lebih dulu, lalu cookie.
Aplikasi yang hanya ingin satu mode bisa mengunci sumber lewat `Config.SessionSource`.

## 7. Session store

```go
type Store interface {
    Get(ctx context.Context, key string) ([]byte, error)   // nil, nil bila tidak ada atau kedaluwarsa
    Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
    Delete(ctx context.Context, key string) error          // tidak error bila key tidak ada
}
```

Sesuai D5, SDK tidak memilih penyimpanan. Satu-satunya syarat adalah interface `Store` di atas, dan aplikasi
mengisi `Config.Store` dengan implementasi yang dipilihnya. Store di tabel bawah hanya implementasi siap pakai
yang opsional. Aplikasi yang memakai penyimpanan lain (MongoDB, Memcached, tabel buatan sendiri) cukup
menulis tiga method tersebut dan mengujinya dengan test suite kontrak `storetest.Run(t, store)`.

Key dan isi mengikuti Node (PROPOSAL, supaya bisa dibaca lintas bahasa bila suatu saat perlu):
- `session:{id}` berisi JSON `{"v":1,"payload":…,"roles":[…],"defaultRole":…,"ssoUserId":…,"sessionRequest":…,"extra":{…},"loginAt":<epoch ms>,"lastActivityAt":<epoch ms>}`.
  TTL = sisa terkecil antara idle timeout dan absolute timeout.
- `ref:{sessionRequest}` berisi `{"sessionId":"…"}`, TTL = absolute timeout. Key ini yang membuat
  remote logout bisa menemukan session dari `sessionId` yang dikirim server SSO.
- Id session dan state: 32 byte acak (`crypto/rand`), base64url, divalidasi dengan pola `^[A-Za-z0-9_-]{32,128}$`.

Store yang disediakan:

| Store | Kapan dipakai | Catatan |
|---|---|---|
| `memory` | development, test, satu proses | `sync.Mutex` + pembersihan berkala; warning bila dipakai di production |
| `redisstore` | production, banyak instance | TTL native Redis |
| `sqlstore` | production tanpa Redis | tabel `sso_sessions(key VARCHAR(255) PK, value TEXT, expires_at TIMESTAMP)` + index `expires_at`; method `Prune(ctx)` untuk hapus baris kedaluwarsa |

Production wajib memakai store bersama. Dengan `memory`, logout terpusat hanya mengenai instance
yang kebetulan menerima panggilan server SSO (FACT, README Node "Troubleshooting").

## 8. Sinkron user lokal (`usersync`)

Setara trait `HasSSOAuthentication` (Laravel) dan `createUserSync` (Node).

```go
type Repository[T any] interface {
    FindBySSOID(ctx context.Context, ssoUserID string) (*T, error)
    Create(ctx context.Context, data map[string]any) (*T, error)
    Update(ctx context.Context, user *T, data map[string]any) (*T, error)
}

type Options struct {
    SSOIDField    string            // default "sso_user_id"
    CreateMapping map[string]Source // default {sso_user_id: "id", name: "name", email: "email"}
    UpdateMapping map[string]Source // default {name: "name", email: "email"}; nil map kosong = tanpa update
}
type Source struct { Path string; Func func(Payload) any } // Path boleh dot notation, contoh "unit_kerja.nama"

func New[T any](repo Repository[T], opt Options) *Syncer[T]
func (s *Syncer[T]) Sync(ctx context.Context, p Payload) (*T, error)        // findOrCreateFromSSO
func (s *Syncer[T]) FindBySession(ctx context.Context, sess *Session) (*T, error) // currentSSOUser
```

Sesuai D5, `usersync` hanya bergantung pada interface `Repository`, jadi aplikasi bebas memakai GORM, sqlc,
`database/sql`, atau ORM lain. SDK menyertakan satu contoh implementasi GORM di `examples/`, bukan sebagai dependency.

Pemakaian umum: dipanggil di `Hooks.OnLogin`, lalu id user lokal disimpan ke `Session.Extra`.
Implementasi `Repository` siap pakai untuk ORM tertentu menunggu OPEN-3.

## 9. Mock server SSO (`ssotest` dan `cmd/sso-mock-server`)

Port dari mock server Node. Melayani `GET /authBroker/{jwt}` (pilih user lalu redirect dengan
`authData`) dan `POST /api/v1/auth/jwt/verify`. User default sama dengan Node: id 1 Admin Demo
(`admin`, `operator`), id 2 Operator Demo (`operator`), id 3 Tanpa Akses (tanpa role).
`LogoutAll(userID)` mensimulasikan logout terpusat dengan memanggil `logoutLink` setiap broker.

Selama package Go belum selesai, developer juga bisa memakai `npx sso-mock-server` dari package Node
karena protokolnya sama.

## 10. Halaman bawaan (design system)

Package ini tidak punya UI selain dua halaman darurat: 403 "Akses Ditolak" dan halaman error login
(tombol "Coba login lagi" dan "Keluar"). PROPOSAL: tampilannya disamakan dengan halaman bawaan Node
(HTML statis, tanpa asset eksternal) supaya pengalaman user konsisten antar aplikasi Pemprov.
Aplikasi yang punya design system sendiri mengganti halaman ini lewat `NotAuthorizedURL` dan
`Hooks.OnError`. Selain itu, design system tidak relevan untuk package backend ini.

## 11. Risiko dan celah yang ditemukan

- **R1. Secret default publik.** `SSO-JWT-SECRET-KEY` tertulis di kedua SDK. Go mencatat warning saat
  `APP_ENV`/`GO_ENV` bernilai `production` dan secret masih default. PROPOSAL tambahan: opsi
  `StrictSecret` yang membuat `New` gagal.
- **R2. Token tanpa masa berlaku.** JWT ke server tidak memuat `exp`/`iat` (FACT, kedua SDK). Go menambahkan
  pemeriksaan `exp` hanya bila server mengirim klaim itu di payload balasan, supaya tetap kompatibel.
- **R3. Remote logout tanpa autentikasi.** Siapa pun yang tahu `sessionRequest` bisa mengakhiri session
  user tersebut. Nilainya 256 bit acak dan hanya berpindah lewat JWT, jadi dampaknya sebatas logout paksa.
  OPEN-5: apakah server SSO bisa mengirim tanda tangan atau memanggil dari IP tetap, supaya Go bisa memvalidasinya.
- **R4. Bentuk payload asli belum terlihat.** Semua SDK dan mock server menebak bentuk `user` dan `roles`.
  Perlu satu contoh payload asli (data pribadi disamarkan) sebelum rilis.
- **R5. Callback URL di server SSO.** Belum diketahui apakah server memvalidasi `redirect` per broker.
  Bila ya, aplikasi yang pindah dari Laravel harus memakai `SSO_CALLBACK_ROUTE=/auth-data` atau mendaftarkan URL baru.

### 11.1 Hasil review keamanan S1 (3 Des 2026)

Diperbaiki di kode, masing-masing punya test di `security_test.go`:

| Temuan | Perbaikan |
|---|---|
| URL callback diambil dari header `Host` saat `BaseURL` kosong. Penyerang bisa mengirim `Host` palsu, mendapat JWT dengan `redirect` ke domainnya, lalu menerima token login korban. | Di luar `localhost`, `BaseURL` wajib. `New` gagal bila `Production` tanpa `BaseURL`. `X-Forwarded-*` divalidasi saat `TrustProxy` aktif. |
| Nilai cookie session disimpan apa adanya sebagai key store. Store atau log yang bocor langsung bisa dipakai membajak session. | Store hanya menyimpan SHA-256 dari nilai cookie. `Session.ID` adalah hash itu, jadi aman dicatat di log. Konsekuensinya, key store tidak lagi sama dengan Node. |
| Token untuk aplikasi lain bisa dipakai login bila `sessionRequest` cocok. | Payload dengan `kode_broker` yang berbeda dari `BrokerCode` ditolak. Asumsi: server mengirim `kode_broker` di payload (lihat OPEN-5); bila tidak ada, pemeriksaan dilewati. |
| `sessionId` pada remote logout diteruskan ke store tanpa validasi. | Hanya id berformat valid yang diproses. |
| Panggilan verify mengikuti redirect HTTP sambil membawa token. | Client bawaan tidak mengikuti redirect. |
| `RequireRole()` tanpa argumen meloloskan semua user yang login. | Panic saat aplikasi start. |
| Halaman error menampilkan detail konfigurasi. | Pengunjung melihat pesan umum; detail hanya di log. |
| URL callback berisi token bisa bocor lewat header `Referer`. | Semua respons SDK memakai `Referrer-Policy: no-referrer`. |

Tidak bisa diperbaiki dari SDK, perlu tindak lanjut pengelola server SSO:

- **K1 (kritis).** Secret JWT default `SSO-JWT-SECRET-KEY` tertulis di SDK Laravel dan Node yang publik, dan
  `.env.example` milik `survei-baliprov` tidak memuat `SSO_JWT_SECRET`. Bila server SSO memang memakai secret ini
  untuk semua broker, siapa pun bisa membuat JWT `/authBroker/` dengan `redirect` ke domainnya sendiri dan
  `sessionRequest` pilihannya, menerima token login korban, lalu memakainya di aplikasi asli. Pencegahannya ada
  di server: `redirect` dicocokkan dengan URL terdaftar per broker, atau secret dibuat berbeda per broker.
  Audit 7 Des 2026 menambah bukti: `.env` dan `config/sso-broker.php` survei tidak mengisi `SSO_JWT_SECRET`, dan
  server SSO menerima JWT yang ditandatangani dengan secret default itu. Jadi secret ini tidak melindungi apa pun, dan
  yang perlu dipastikan ke pengelola SSO adalah pengecekan `redirect` per broker. Di sisi broker, `data` diambil
  langsung dari server SSO lewat HTTPS, sehingga secret publik tidak membuka celah. Karena itu peringatan "default
  JWT secret in production" dihapus dari SDK: peringatan itu selalu muncul tanpa ada yang bisa dilakukan pemakai.
- **K2.** Remote logout tidak membawa tanda tangan (R3). Dampaknya sebatas logout paksa.
- **K3.** Token tidak punya `exp` (R2), jadi masa berlaku `authData` sepenuhnya bergantung pada server.

Diterima sebagai risiko rendah: `GET /sso/logout` bisa dipicu lewat tautan dari situs lain (hanya menyebabkan logout),
sama seperti di SDK Laravel dan Node.

### 11.2 Hasil audit keamanan (7 Des 2026)

Diperbaiki di kode, dengan test di `hostprefix_test.go`:

| Temuan | Perbaikan |
|---|---|
| Aplikasi lain di subdomain `*.baliprov.go.id` bisa menulis cookie `sso_state` atau `sso_session` untuk domain induk. Karena `/sso/login` memakai ulang nilai `sso_state` yang sudah ada, penyerang bisa membuat korban masuk dengan akun penyerang (login CSRF), lalu data yang diisi korban tersimpan atas nama penyerang. | Saat `APP_URL` https, `SSO_COOKIE_DOMAIN` kosong, dan path cookie `/`, nama cookie diberi prefix `__Host-` (`__Host-sso_session`, `__Host-sso_state`). Browser menolak cookie berprefix ini bila ditulis dari subdomain lain. Bisa dimatikan dengan `Cookie.NoHostPrefix`. Bila `SSO_COOKIE_DOMAIN` diisi, semua subdomain memang dipercaya dan prefix tidak dipakai. |
| Request yang sedang memperbarui waktu aktivitas session bisa menulis ulang record session tepat setelah logout (oleh user atau server SSO) menghapusnya, sehingga session hidup lagi. | Logout menulis penanda `revoked:{id}` (5 menit) sebelum menghapus session. Setelah menulis ulang session, SDK mengecek penanda itu dan menghapus lagi record yang terlanjur ditulis. |

Dampak ke aplikasi yang sudah berjalan: setelah naik ke versi ini, aplikasi https mengganti nama cookie, jadi user
yang sedang login perlu login ulang satu kali.

Tidak diubah: K1 sampai K3 di atas, dan `GET /sso/logout` yang bisa dipicu dari situs lain.

### 11.3 Aturan untuk aplikasi pemakai

Wajib: `SSO_BROKER_CODE`, dan `APP_URL` di luar `localhost`. Disarankan di production: store bersama.
Selain itu tidak ada aturan lain; pemakaian minimal adalah `New(ConfigFromEnv())`, `Mount(mux)`, dan `RequireAuth(handler)`.

## 12. Rencana build (irisan end-to-end)

| Irisan | Isi | Selesai bila |
|---|---|---|
| S1 Core | `Config`/env, `jwt`, `Store` + memory, login, callback, logout, remote-logout, check, user, middleware `net/http`, `ssotest` | test login sampai logout terpusat lulus terhadap mock server; JWT dari PHP `JWT::encode` dan Node `JWT.encode` bisa diverifikasi Go, dan sebaliknya (fixture dibuat dengan `php` dan `node` lokal) |
| S2 Store production | `redisstore`, `sqlstore` (PostgreSQL, MySQL) | test kontrak `Store` yang sama lulus untuk ketiga store |
| S2b Mode token | `/sso/exchange`, `Authorization: Bearer`, `AllowedReturnTo`, PKCE | test SPA beda origin dan test mobile (PKCE) lulus; `returnTo` di luar daftar ditolak; `code` kedua kali ditolak |
| S3 Adapter | lapis netral (`Dispatch`, `Authenticate`) + adapter opsional Gin, Echo, Fiber | contoh `net/http`, chi, Gin, Echo, dan Fiber bisa login lewat mock server |
| S4 Pelengkap | `switch-role`, halaman 403/error, `usersync` + repository sesuai OPEN-3, `cmd/sso-mock-server` | test `usersync` create dan update lulus |
| S5 Rilis | README bahasa Indonesia, contoh, tag `v0.1.0` | `go vet`, `go test -race ./...` bersih di semua module |

Test wajib di S1: happy path, `sessionRequest` tidak cocok, user tanpa role, server SSO mati
atau membalas HTTP 500, `returnTo` ke domain lain ditolak, session idle dan absolut kedaluwarsa,
login di dua tab, remote logout, request JSON mendapat 401/403 bukan redirect.

## 13. Keputusan terbuka

- ~~OPEN-1. Framework HTTP.~~ Terjawab oleh D1.
- ~~OPEN-2. Jenis aplikasi Go.~~ Terjawab oleh D2.
- ~~OPEN-6.~~ Terjawab oleh D4. Catatan lama: Rancangan ini mengartikannya sebagai aplikasi web penuh (bukan hanya API).
  Bila yang dimaksud adalah aplikasi Go tanpa server HTTP (CLI atau desktop), perlu alur tambahan
  berupa server loopback `127.0.0.1` sementara untuk menerima callback, dan alur ini belum dirancang.
- ~~OPEN-3. Store dan ORM production.~~ Terjawab oleh D5.
- ~~OPEN-4. Module path.~~ Terjawab oleh D3. Catatan lama: usulan `github.com/uptd-pelita/sso-broker-sdk-go` (satu organisasi dengan
  repo Laravel dan Node), lisensi mengikuti dua SDK lain.
- **OPEN-5. Informasi server SSO** (bisa menyusul, tidak menahan S1): contoh payload asli, apakah `redirect`
  divalidasi per broker, dan apakah remote logout bisa diverifikasi.
