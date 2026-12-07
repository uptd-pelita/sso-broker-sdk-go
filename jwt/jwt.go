// Package jwt implements the HS256 JSON Web Tokens used by the Bali Province
// SSO server. Tokens are interchangeable with the Laravel SDK
// (Baliprov\SSOBroker\JWT\JWT::encode/decode) and the Node.js SDK
// (JWT.encode/decode from @pemprov-bali/sso-broker-sdk).
package jwt

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	// ErrInvalid is returned for malformed tokens and bad signatures.
	ErrInvalid = errors.New("jwt: invalid token")
	// ErrExpired is returned when the payload carries an "exp" claim in the past.
	ErrExpired = errors.New("jwt: token expired")
)

// header is the fixed header produced by the Laravel and Node.js SDKs.
var header = []byte(`{"alg":"HS256","typ":"JWT"}`)

var b64 = base64.RawURLEncoding

// DecodeOptions changes how Decode validates a token.
type DecodeOptions struct {
	// ClockTolerance is the leeway for the "exp" claim. Zero means 60 seconds,
	// the same default as the Node.js SDK. Use a negative value for no leeway.
	ClockTolerance time.Duration
	// IgnoreExpiration skips the "exp" check.
	IgnoreExpiration bool
	// Now overrides the current time (tests).
	Now func() time.Time
}

// Encode signs payload (any value that marshals to a JSON object) with secret.
func Encode(payload any, secret string) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if len(body) == 0 || body[0] != '{' {
		return "", errors.New("jwt: payload must encode to a JSON object")
	}
	data := b64.EncodeToString(header) + "." + b64.EncodeToString(body)
	return data + "." + b64.EncodeToString(sign(data, secret)), nil
}

// Decode verifies token and returns its payload. Numbers are kept as
// json.Number so large ids keep their precision.
func Decode(token, secret string, opts ...DecodeOptions) (map[string]any, error) {
	raw, err := Verify(token, secret, opts...)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := unmarshal(raw, &payload); err != nil {
		return nil, ErrInvalid
	}
	return payload, nil
}

// DecodeInto verifies token and unmarshals its payload into v.
func DecodeInto(token, secret string, v any, opts ...DecodeOptions) error {
	raw, err := Verify(token, secret, opts...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return ErrInvalid
	}
	return nil
}

// Verify checks the signature and the optional "exp" claim and returns the
// raw JSON payload.
func Verify(token, secret string, opts ...DecodeOptions) ([]byte, error) {
	var opt DecodeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalid
	}
	signature, err := decodeSegment(parts[2])
	if err != nil {
		return nil, ErrInvalid
	}
	if !hmac.Equal(signature, sign(parts[0]+"."+parts[1], secret)) {
		return nil, ErrInvalid
	}

	headerJSON, err := decodeSegment(parts[0])
	if err != nil {
		return nil, ErrInvalid
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &h); err != nil || (h.Alg != "" && h.Alg != "HS256") {
		return nil, ErrInvalid
	}

	raw, err := decodeSegment(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	var claims struct {
		Exp any `json:"exp"`
	}
	if err := unmarshal(raw, &claims); err != nil {
		return nil, ErrInvalid
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, ErrInvalid
	}
	if !opt.IgnoreExpiration {
		if n, ok := claims.Exp.(json.Number); ok {
			exp, err := n.Float64()
			if err == nil {
				tolerance := opt.ClockTolerance
				if tolerance == 0 {
					tolerance = 60 * time.Second
				} else if tolerance < 0 {
					tolerance = 0
				}
				now := time.Now
				if opt.Now != nil {
					now = opt.Now
				}
				if float64(now().Unix()) > exp+tolerance.Seconds() {
					return nil, ErrExpired
				}
			}
		}
	}
	return raw, nil
}

func sign(data, secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// decodeSegment accepts base64url with or without "=" padding, like the
// Laravel and Node.js implementations.
func decodeSegment(s string) ([]byte, error) {
	return b64.DecodeString(strings.TrimRight(s, "="))
}

func unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}
