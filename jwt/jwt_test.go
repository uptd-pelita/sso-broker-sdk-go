package jwt_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uptd-pelita/sso-broker-sdk-go/jwt"
)

func TestRoundTrip(t *testing.T) {
	token, err := jwt.Encode(map[string]any{"kode_broker": "SURVEI", "sessionRequest": "abc"}, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.") {
		t.Fatalf("unexpected header in %s", token)
	}
	got, err := jwt.Decode(token, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if got["kode_broker"] != "SURVEI" {
		t.Fatalf("payload = %v", got)
	}
}

func TestRejectsWrongSecretAndTampering(t *testing.T) {
	token, _ := jwt.Encode(map[string]any{"roles": []string{"operator"}}, "s3cret")
	if _, err := jwt.Decode(token, "other"); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("wrong secret: err = %v", err)
	}
	parts := strings.Split(token, ".")
	forged, _ := jwt.Encode(map[string]any{"roles": []string{"admin"}}, "attacker")
	tampered := parts[0] + "." + strings.Split(forged, ".")[1] + "." + parts[2]
	if _, err := jwt.Decode(tampered, "s3cret"); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("tampered payload: err = %v", err)
	}
	for _, bad := range []string{"", "a.b", "a.b.c.d", "!!.??.**"} {
		if _, err := jwt.Decode(bad, "s3cret"); !errors.Is(err, jwt.ErrInvalid) {
			t.Fatalf("Decode(%q) err = %v", bad, err)
		}
	}
}

func TestExpiration(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	token, _ := jwt.Encode(map[string]any{"exp": now.Unix() - 61}, "s")
	if _, err := jwt.Decode(token, "s", jwt.DecodeOptions{Now: func() time.Time { return now }}); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("expired token: err = %v", err)
	}
	token, _ = jwt.Encode(map[string]any{"exp": now.Unix() - 30}, "s")
	if _, err := jwt.Decode(token, "s", jwt.DecodeOptions{Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("token within the 60s tolerance: err = %v", err)
	}
	if _, err := jwt.Decode(token, "s", jwt.DecodeOptions{IgnoreExpiration: true}); err != nil {
		t.Fatalf("IgnoreExpiration: err = %v", err)
	}
}

func TestLargeIDsKeepPrecision(t *testing.T) {
	token, _ := jwt.Encode(map[string]any{"user": map[string]any{"id": json.Number("198001012010011001")}}, "s")
	got, err := jwt.Decode(token, "s")
	if err != nil {
		t.Fatal(err)
	}
	if id := got["user"].(map[string]any)["id"].(json.Number).String(); id != "198001012010011001" {
		t.Fatalf("id = %s", id)
	}
}

// The fixtures reproduce the token format of the Laravel SDK (json_encode with
// escaped slashes) and the Node.js SDK (JSON.stringify).
func TestInteropFixtures(t *testing.T) {
	raw, err := os.ReadFile("../internal/testdata/jwt_interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct{ Secret, PHP, Node string }
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"laravel": fx.PHP, "node": fx.Node} {
		got, err := jwt.Decode(token, fx.Secret)
		if err != nil {
			t.Fatalf("%s token: %v", name, err)
		}
		if got["urlToRedirect"] != "https://survei.baliprov.go.id/dashboard?x=1&y=2" {
			t.Fatalf("%s urlToRedirect = %v", name, got["urlToRedirect"])
		}
		user := got["user"].(map[string]any)
		if user["name"] != "Ni Luh Ayu" || user["id"].(json.Number).String() != "7" {
			t.Fatalf("%s user = %v", name, user)
		}
	}
}
