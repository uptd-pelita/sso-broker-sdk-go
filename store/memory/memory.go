// Package memory provides an in-process session store for development and
// tests. It is not shared between processes: use a shared store (Redis, SQL)
// in production so that centralized logout reaches every instance.
package memory

import (
	"context"
	"sync"
	"time"
)

type item struct {
	value     []byte
	expiresAt time.Time
}

// Store is a concurrency-safe in-memory key/value store with TTLs.
type Store struct {
	mu        sync.Mutex
	items     map[string]item
	lastSweep time.Time
	now       func() time.Time
}

// New returns an empty store.
func New() *Store {
	return &Store{items: map[string]item{}, now: time.Now}
}

// NewWithClock returns a store that reads the time from now (tests).
func NewWithClock(now func() time.Time) *Store {
	s := New()
	s.now = now
	return s
}

// Get returns the stored value, or nil when it is missing or expired.
func (s *Store) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[key]
	if !ok {
		return nil, nil
	}
	if !s.now().Before(it.expiresAt) {
		delete(s.items, key)
		return nil, nil
	}
	return append([]byte(nil), it.value...), nil
}

// Set stores value for ttl. A ttl of zero or less deletes the key.
func (s *Store) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if ttl <= 0 {
		delete(s.items, key)
		return nil
	}
	s.items[key] = item{value: append([]byte(nil), value...), expiresAt: now.Add(ttl)}
	if now.Sub(s.lastSweep) > time.Minute {
		s.lastSweep = now
		for k, it := range s.items {
			if !now.Before(it.expiresAt) {
				delete(s.items, k)
			}
		}
	}
	return nil
}

// Delete removes key. Missing keys are not an error.
func (s *Store) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
	return nil
}

// Len returns the number of stored keys, expired ones included.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

// Take returns the value and deletes it in one step (ssobroker.TakeStore).
func (s *Store) Take(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[key]
	delete(s.items, key)
	if !ok || !s.now().Before(it.expiresAt) {
		return nil, nil
	}
	return it.value, nil
}
