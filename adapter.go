package ssobroker

// Adapter connects the broker to a web framework whose handlers receive a
// context of type C (*gin.Context, echo.Context, *fiber.Ctx, ...). It needs
// three small functions; everything else (session lookup, redirects, 401/403
// answers, role checks) is done once, here, for every framework.
//
//	var ginAdapter = ssobroker.Adapter[*gin.Context]{
//		Request: func(c *gin.Context) ssobroker.Request { return ssobroker.FromHTTPRequest(c.Request) },
//		Write: func(c *gin.Context, res *ssobroker.Result) error {
//			ssobroker.WriteHTTP(c.Writer, res)
//			c.Abort()
//			return nil
//		},
//		SetSession: func(c *gin.Context, s *ssobroker.Session) {
//			c.Set("sso", s)
//			c.Request = c.Request.WithContext(ssobroker.WithSession(c.Request.Context(), s))
//		},
//	}
type Adapter[C any] struct {
	// Request wraps the native request.
	Request func(c C) Request
	// Write sends a Result with the native response API and stops the chain.
	Write func(c C, res *Result) error
	// SetSession stores the session where the app's handlers can read it.
	// Optional.
	SetSession func(c C, s *Session)
}

// Guard returns a check for the framework context C. When ok is false the
// response (redirect to SSO, 401 or 403) has been written and the next
// handler must not run.
func Guard[C any](b *Broker, a Adapter[C], opt GuardOptions) func(c C) (ok bool, err error) {
	return func(c C) (bool, error) {
		sess, res := b.Authenticate(a.Request(c), opt)
		if res != nil {
			return false, a.Write(c, res)
		}
		if a.SetSession != nil {
			a.SetSession(c, sess)
		}
		return true, nil
	}
}

// RouteHandler returns a handler for the broker routes. handled is false when the
// path is not a broker route, so the caller can continue with its own routing.
func RouteHandler[C any](b *Broker, a Adapter[C]) func(c C) (handled bool, err error) {
	return func(c C) (bool, error) {
		res, handled := b.Dispatch(a.Request(c))
		if !handled {
			return false, nil
		}
		return true, a.Write(c, res)
	}
}
