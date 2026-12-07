package ssobroker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// Request is the framework-neutral view of an incoming request. The broker
// never touches framework types: an adapter wraps the native request in a
// Request and writes the returned Result with the native response API.
// FromHTTPRequest covers net/http, chi, gorilla/mux, Gin and Echo.
type Request interface {
	Context() context.Context
	Method() string
	// URL is the absolute URL as seen by this server (scheme, host, path, query).
	URL() *url.URL
	// Header returns the first value of a header, case-insensitively.
	Header(name string) string
	Cookie(name string) (string, bool)
	// FormValue returns a query parameter, or else a field of a form or JSON body.
	FormValue(name string) string
	// DecodeJSON reads a JSON body into v.
	DecodeJSON(v any) error
}

// Result is the response the broker wants to send. Adapters write it with
// their framework's response API (see WriteHTTP).
type Result struct {
	Status  int
	Header  http.Header
	Cookies []*http.Cookie
	Body    []byte
}

func newResult(status int) *Result {
	h := http.Header{}
	// The callback URL carries the login token: keep it out of Referer headers.
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	return &Result{Status: status, Header: h}
}

func redirectResult(location string) *Result {
	r := newResult(http.StatusFound)
	r.Header.Set("Location", location)
	r.Header.Set("Cache-Control", "no-store")
	return r
}

func jsonResult(v any, status int) *Result {
	r := newResult(status)
	body, err := json.Marshal(v)
	if err != nil {
		r.Status = http.StatusInternalServerError
		body = []byte(`{"error":"Internal Server Error"}`)
	}
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	r.Header.Set("Cache-Control", "no-store")
	r.Body = body
	return r
}

func htmlResult(html string, status int) *Result {
	r := newResult(status)
	r.Header.Set("Content-Type", "text/html; charset=utf-8")
	r.Header.Set("Cache-Control", "no-store")
	r.Body = []byte(html)
	return r
}

// ExpectsJSON mirrors Laravel's $request->expectsJson(): XHR requests, or a
// first Accept type that is JSON.
func ExpectsJSON(req Request) bool {
	if strings.EqualFold(req.Header("X-Requested-With"), "XMLHttpRequest") {
		return true
	}
	accept := strings.ToLower(strings.TrimSpace(strings.SplitN(req.Header("Accept"), ",", 2)[0]))
	return strings.Contains(accept, "/json") || strings.Contains(accept, "+json")
}

func acceptsHTML(req Request) bool {
	return strings.Contains(strings.ToLower(req.Header("Accept")), "text/html")
}
