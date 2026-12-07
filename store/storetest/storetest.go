// Package storetest is a contract test suite for session store
// implementations. Run it from the test of any store, built-in or your own:
//
//	func TestMyStore(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) storetest.Store { return mystore.New(...) })
//	}
package storetest

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Store is the same contract as ssobroker.Store.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Delete(ctx context.Context, key string) error
}

// Options adjusts the suite to the store under test.
type Options struct {
	// Sleep waits for d. Stores with a fake clock (miniredis) advance it here.
	// Default: time.Sleep.
	Sleep func(d time.Duration)
}

// Run checks the behavior the broker relies on. newStore must return an
// empty store (or one where the keys used here do not exist).
func Run(t *testing.T, newStore func(t *testing.T) Store) {
	t.Helper()
	RunWith(t, newStore, Options{})
}

// RunWith is Run with options.
func RunWith(t *testing.T, newStore func(t *testing.T) Store, opt Options) {
	t.Helper()
	if opt.Sleep == nil {
		opt.Sleep = time.Sleep
	}
	ctx := context.Background()
	prefix := fmt.Sprintf("storetest:%d:", time.Now().UnixNano())

	t.Run("missing key returns nil without error", func(t *testing.T) {
		s := newStore(t)
		v, err := s.Get(ctx, prefix+"missing")
		if err != nil || v != nil {
			t.Fatalf("Get(missing) = %q, %v; want nil, nil", v, err)
		}
	})

	t.Run("set then get", func(t *testing.T) {
		s := newStore(t)
		want := `{"v":1,"name":"Ni Luh Ayu"}`
		if err := s.Set(ctx, prefix+"a", []byte(want), time.Minute); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, prefix+"a")
		if err != nil || string(got) != want {
			t.Fatalf("Get = %q, %v; want %q", got, err, want)
		}
	})

	t.Run("set replaces value", func(t *testing.T) {
		s := newStore(t)
		_ = s.Set(ctx, prefix+"b", []byte("1"), time.Minute)
		if err := s.Set(ctx, prefix+"b", []byte("2"), time.Minute); err != nil {
			t.Fatal(err)
		}
		got, _ := s.Get(ctx, prefix+"b")
		if string(got) != "2" {
			t.Fatalf("Get = %q; want 2", got)
		}
	})

	t.Run("delete", func(t *testing.T) {
		s := newStore(t)
		_ = s.Set(ctx, prefix+"c", []byte("x"), time.Minute)
		if err := s.Delete(ctx, prefix+"c"); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.Get(ctx, prefix+"c"); got != nil {
			t.Fatalf("Get after Delete = %q; want nil", got)
		}
		if err := s.Delete(ctx, prefix+"never-set"); err != nil {
			t.Fatalf("Delete(missing) = %v; want nil", err)
		}
	})

	t.Run("value expires after ttl", func(t *testing.T) {
		s := newStore(t)
		if err := s.Set(ctx, prefix+"d", []byte("x"), time.Second); err != nil {
			t.Fatal(err)
		}
		opt.Sleep(1500 * time.Millisecond)
		if got, _ := s.Get(ctx, prefix+"d"); got != nil {
			t.Fatalf("Get after ttl = %q; want nil", got)
		}
	})

	t.Run("set with zero ttl removes the key", func(t *testing.T) {
		s := newStore(t)
		_ = s.Set(ctx, prefix+"e", []byte("x"), time.Minute)
		if err := s.Set(ctx, prefix+"e", []byte("y"), 0); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.Get(ctx, prefix+"e"); got != nil {
			t.Fatalf("Get after Set(ttl=0) = %q; want nil", got)
		}
	})

	t.Run("keys are case sensitive", func(t *testing.T) {
		s := newStore(t)
		_ = s.Set(ctx, prefix+"Case", []byte("upper"), time.Minute)
		if got, _ := s.Get(ctx, prefix+"case"); got != nil {
			t.Fatalf("Get with another case = %q; want nil", got)
		}
	})

	// Optional: stores that implement Take (ssobroker.TakeStore).
	t.Run("take returns the value once", func(t *testing.T) {
		s, ok := newStore(t).(interface {
			Take(ctx context.Context, key string) ([]byte, error)
		})
		if !ok {
			t.Skip("store does not implement Take")
		}
		_ = s.(Store).Set(ctx, prefix+"f", []byte("sekali"), time.Minute)
		got, err := s.Take(ctx, prefix+"f")
		if err != nil || string(got) != "sekali" {
			t.Fatalf("Take = %q, %v", got, err)
		}
		if again, err := s.Take(ctx, prefix+"f"); err != nil || again != nil {
			t.Fatalf("second Take = %q, %v; want nil, nil", again, err)
		}
		if got, _ := s.(Store).Get(ctx, prefix+"f"); got != nil {
			t.Fatalf("Get after Take = %q; want nil", got)
		}
	})
}
