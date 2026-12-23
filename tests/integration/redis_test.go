//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/cache"
	"github.com/pri-3x/txshield/internal/verify"
)

// openRedis uses TXSHIELD_TEST_REDIS_URL, or starts a private redis-server.
func openRedis(t *testing.T) *cache.Redis {
	t.Helper()
	url := os.Getenv("TXSHIELD_TEST_REDIS_URL")
	if url == "" {
		if _, err := exec.LookPath("redis-server"); err != nil {
			t.Skip("set TXSHIELD_TEST_REDIS_URL or install redis-server")
		}
		port := strconv.Itoa(freePort())
		cmd := exec.CommandContext(context.Background(), "redis-server", "--port", port, "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--dir", t.TempDir())
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		url = "redis://127.0.0.1:" + port
	}
	r, err := cache.OpenRedis(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	for i := 0; ; i++ {
		if err := (cache.RedisHealth{R: r}).Check(context.Background()); err == nil {
			break
		} else if i > 100 {
			t.Fatalf("redis did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.Prefix = fmt.Sprintf("txshield-test-%d:", time.Now().UnixNano())
	return r
}

func TestSharedRateLimit(t *testing.T) {
	r := openRedis(t)
	ctx := context.Background()
	// Many "servers" at once may together let through exactly one burst.
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wait, err := r.Take(ctx, "ip:203.0.113.7", 0.5, 20)
			if err != nil {
				t.Error(err)
			}
			if wait == 0 {
				allowed.Add(1)
			} else if wait > 2*time.Second {
				t.Errorf("wait = %s for a bucket that gains a token every 2 s", wait)
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n != 20 {
		t.Fatalf("%d requests allowed, want 20", n)
	}
	if wait, err := r.Take(ctx, "ip:203.0.113.8", 0.5, 20); err != nil || wait != 0 {
		t.Fatalf("another client must not be affected: %s %v", wait, err)
	}

	// Refill, using a fast bucket.
	for range 2 {
		if wait, _ := r.Take(ctx, "fast", 20, 2); wait != 0 {
			t.Fatal("burst refused")
		}
	}
	wait, _ := r.Take(ctx, "fast", 20, 2)
	if wait <= 0 || wait > 50*time.Millisecond {
		t.Fatalf("wait = %s", wait)
	}
	time.Sleep(wait + 20*time.Millisecond)
	if wait, _ := r.Take(ctx, "fast", 20, 2); wait != 0 {
		t.Fatalf("no token after waiting (%s more)", wait)
	}

	keys, err := r.Client.Keys(ctx, r.Prefix+"*").Result()
	if err != nil || len(keys) != 3 {
		t.Fatalf("keys = %v %v", keys, err)
	}
	for _, k := range keys {
		if strings.Contains(k, "203.0.113") {
			t.Errorf("Redis key contains an address: %s", k)
		}
		if ttl := r.Client.PTTL(ctx, k).Val(); ttl <= 0 || ttl > 45*time.Second {
			t.Errorf("%s expires in %s", k, ttl)
		}
	}
}

func TestSourceLookupsAreShared(t *testing.T) {
	r := openRedis(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"match":"exact_match","compilation":{"name":"Token"}}`))
	}))
	defer srv.Close()
	for i := range 3 { // three server processes
		v := verify.New(verify.Options{Sourcify: true, SourcifyURL: srv.URL, Cache: r})
		s, err := v.Lookup(context.Background(), 1, common.HexToAddress("0x01"))
		if err != nil || s == nil || !s.Verified || s.Name != "Token" || s.Source != "sourcify" {
			t.Fatalf("process %d: %+v %v", i, s, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("asked the registry %d times", hits.Load())
	}
}
