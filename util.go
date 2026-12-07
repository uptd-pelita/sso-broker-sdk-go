package ssobroker

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

// randomID returns 32 random bytes encoded as base64url (43 characters).
func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("sso-broker: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func isValidID(s string) bool { return idPattern.MatchString(s) }

// hashID returns the base64url SHA-256 of a cookie value (43 characters).
func hashID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// safeRedirect accepts same-origin paths ("/dashboard") and absolute URLs on
// origin. Anything else returns "" (open-redirect protection).
func safeRedirect(target, origin string) string {
	v := strings.TrimSpace(target)
	if v == "" || len(v) > 2048 {
		return ""
	}
	for _, c := range v {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return ""
		}
	}
	if strings.HasPrefix(v, "/") {
		if strings.HasPrefix(v, "//") {
			return ""
		}
		return v
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	o, err := url.Parse(origin)
	if err != nil || !strings.EqualFold(u.Scheme, o.Scheme) || !strings.EqualFold(u.Host, o.Host) {
		return ""
	}
	return u.String()
}

func appendQuery(u, key, value string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

// isPHPEmpty mirrors PHP's empty(), which the Laravel SDK uses on the verify response.
func isPHPEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == "" || x == "0"
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 0
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	}
	return false
}

type link struct{ href, label string }

func errorPage(status int, title, message string, links ...link) string {
	var actions strings.Builder
	for _, l := range links {
		actions.WriteString(`<a href="` + html.EscapeString(l.href) + `">` + html.EscapeString(l.label) + `</a>`)
	}
	code := strconv.Itoa(status)
	return `<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>` + code + ` · ` + html.EscapeString(title) + `</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:#f6f7f9;color:#1f2933}
main{max-width:28rem;padding:2rem;text-align:center}h1{margin:0 0 .25rem;font-size:3rem;color:#9aa5b1}h2{margin:0 0 .5rem;font-size:1.25rem}
p{margin:0 0 1.5rem;color:#52606d}a{display:inline-block;margin:0 .375rem;padding:.5rem 1rem;border-radius:.375rem;background:#1f2933;color:#fff;text-decoration:none}
a+a{background:transparent;color:#1f2933;border:1px solid #cbd2d9}</style></head>
<body><main><h1>` + code + `</h1><h2>` + html.EscapeString(title) + `</h2><p>` + html.EscapeString(message) + `</p>` + actions.String() + `</main></body></html>`
}
