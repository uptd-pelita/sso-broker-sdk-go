// Package frameworks checks that the glue in docs/panduan.md section 5 works:
// every framework passes the same SSO contract suite with only the SDK's
// broker functions and the framework's own tools.
package frameworks

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/labstack/echo/v4"

	ssobroker "github.com/uptd-pelita/sso-broker-sdk-go"
	"github.com/uptd-pelita/sso-broker-sdk-go/adaptertest"
)

func reply(s *ssobroker.Session, admin bool) string {
	if admin {
		return "admin:" + s.User.Name
	}
	return fmt.Sprintf("user:%s|role:%s", s.User.Name, s.DefaultRole)
}

func TestChi(t *testing.T) {
	adaptertest.Run(t, func(broker *ssobroker.Broker) http.Handler {
		r := chi.NewRouter()
		r.Handle("/sso/*", broker.Handler())
		r.Handle("/auth-data", broker.Handler())
		r.Handle("/auth-data/*", broker.Handler())
		r.With(broker.RequireAuth).Get("/private", func(w http.ResponseWriter, r *http.Request) {
			s, _ := ssobroker.FromContext(r.Context())
			fmt.Fprint(w, reply(s, false))
		})
		r.With(broker.RequireRole("admin")).Get("/admin", func(w http.ResponseWriter, r *http.Request) {
			s, _ := ssobroker.FromContext(r.Context())
			fmt.Fprint(w, reply(s, true))
		})
		return r
	})
}

func TestGin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	adaptertest.Run(t, func(broker *ssobroker.Broker) http.Handler {
		// Written once in a Gin app (docs/panduan.md section 5).
		ssoGuard := func(roles ...string) gin.HandlerFunc {
			return func(c *gin.Context) {
				req, ok := broker.Check(c.Writer, c.Request, ssobroker.GuardOptions{Roles: roles})
				if !ok {
					c.Abort()
					return
				}
				c.Request = req
				c.Next()
			}
		}
		r := gin.New()
		sso := gin.WrapH(broker.Handler())
		r.Any("/sso/*path", sso)
		r.Any("/auth-data", sso)
		r.Any("/auth-data/*token", sso)
		r.GET("/private", ssoGuard(), func(c *gin.Context) {
			s, _ := ssobroker.FromContext(c.Request.Context())
			c.String(200, reply(s, false))
		})
		r.GET("/admin", ssoGuard("admin"), func(c *gin.Context) {
			s, _ := ssobroker.FromContext(c.Request.Context())
			c.String(200, reply(s, true))
		})
		return r
	})
}

func TestEcho(t *testing.T) {
	adaptertest.Run(t, func(broker *ssobroker.Broker) http.Handler {
		e := echo.New()
		sso := echo.WrapHandler(broker.Handler())
		e.Any("/sso/*", sso)
		e.Any("/auth-data", sso)
		e.Any("/auth-data/*", sso)
		e.GET("/private", func(c echo.Context) error {
			s, _ := ssobroker.FromContext(c.Request().Context())
			return c.String(200, reply(s, false))
		}, echo.WrapMiddleware(broker.RequireAuth))
		e.GET("/admin", func(c echo.Context) error {
			s, _ := ssobroker.FromContext(c.Request().Context())
			return c.String(200, reply(s, true))
		}, echo.WrapMiddleware(broker.RequireRole("admin")))
		return e
	})
}

func TestFiber(t *testing.T) {
	adaptertest.Run(t, func(broker *ssobroker.Broker) http.Handler {
		app := fiber.New(fiber.Config{DisableStartupMessage: true})
		sso := adaptor.HTTPHandler(broker.Handler())
		app.All("/sso/*", sso)
		app.All("/auth-data", sso)
		app.All("/auth-data/*", sso)
		app.Get("/private", adaptor.HTTPMiddleware(broker.RequireAuth), func(c *fiber.Ctx) error {
			s, _ := ssobroker.FromContext(c.Context())
			return c.SendString(reply(s, false))
		})
		app.Get("/admin", adaptor.HTTPMiddleware(broker.RequireRole("admin")), func(c *fiber.Ctx) error {
			s, _ := ssobroker.FromContext(c.Context())
			return c.SendString(reply(s, true))
		})
		// Fiber runs on fasthttp: serve it on a real listener behind a proxy.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = app.Listener(ln) }()
		t.Cleanup(func() { _ = app.Shutdown() })
		target, _ := url.Parse("http://" + ln.Addr().String())
		return httputil.NewSingleHostReverseProxy(target)
	})
}
