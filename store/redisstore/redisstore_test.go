package redisstore_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/uptd-pelita/sso-broker-sdk-go/store/redisstore"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/storetest"
)

// Always runs, against an in-process fake Redis.
func TestContractMiniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { client.Close() })
	storetest.RunWith(t,
		func(t *testing.T) storetest.Store { return redisstore.New(client) },
		storetest.Options{Sleep: mr.FastForward},
	)
}

// Runs against a real Redis when SSO_TEST_REDIS_ADDR is set, e.g. 127.0.0.1:6379.
func TestContractRedis(t *testing.T) {
	addr := os.Getenv("SSO_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("SSO_TEST_REDIS_ADDR is not set")
	}
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, func(t *testing.T) storetest.Store { return redisstore.New(client, redisstore.WithPrefix("sso-test:")) })
}
