// Package redisstore keeps SSO sessions in Redis (go-redis v9). Use it in
// production so that every instance of the app sees the same sessions and
// centralized logout reaches all of them.
//
//	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
//	cfg.Store = redisstore.New(rdb)
package redisstore

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Store implements ssobroker.Store and ssobroker.TakeStore.
type Store struct {
	client redis.Cmdable
	prefix string
}

// Option configures a Store.
type Option func(*Store)

// WithPrefix sets the key prefix. Default "sso:".
func WithPrefix(prefix string) Option { return func(s *Store) { s.prefix = prefix } }

// New returns a store on any go-redis client (*redis.Client,
// *redis.ClusterClient, redis.UniversalClient).
func New(client redis.Cmdable, opts ...Option) *Store {
	s := &Store{client: client, prefix: "sso:"}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Get returns the value, or nil when the key is missing or expired.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	return bytesOrNil(s.client.Get(ctx, s.prefix+key).Bytes())
}

// Set stores value for ttl. A ttl of zero or less deletes the key.
func (s *Store) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return s.Delete(ctx, key)
	}
	return s.client.Set(ctx, s.prefix+key, value, ttl).Err()
}

// Delete removes key.
func (s *Store) Delete(ctx context.Context, key string) error {
	return s.client.Del(ctx, s.prefix+key).Err()
}

// Take returns the value and deletes it atomically (GETDEL, Redis 6.2+).
func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	return bytesOrNil(s.client.GetDel(ctx, s.prefix+key).Bytes())
}

func bytesOrNil(b []byte, err error) ([]byte, error) {
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
