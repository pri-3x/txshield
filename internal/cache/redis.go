// Package cache shares short-lived data between server processes through
// Redis: rate limit counters and source code lookups. Redis is optional; when
// it is not configured or unavailable, callers use process memory instead.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis implements interfaces.Cache on top of a Redis client.
type Redis struct {
	Client *redis.Client
	Prefix string
}

// OpenRedis parses url and creates a client. Connection is lazy.
func OpenRedis(url string) (*Redis, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("invalid redis URL")
	}
	return &Redis{Client: redis.NewClient(opts), Prefix: "txshield:"}, nil
}

// Get returns (value, true, nil) on hit and (nil, false, nil) on miss.
func (r *Redis) Get(ctx context.Context, key string) ([]byte, bool, error) {
	b, err := r.Client.Get(ctx, r.Prefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

// Set stores val with ttl (0 = no expiry).
func (r *Redis) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	return r.Client.Set(ctx, r.Prefix+key, val, ttl).Err()
}

// takeToken is a token bucket in one atomic step. It uses the clock of the
// Redis server, so servers with different clocks agree.
var takeToken = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local rate, burst = tonumber(ARGV[1]), tonumber(ARGV[2])
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = tonumber(b[1]) or burst
local at = tonumber(b[2]) or now
tokens = math.min(burst, tokens + math.max(0, now - at) * rate)
local wait = 0
if tokens >= 1 then tokens = tokens - 1 else wait = (1 - tokens) / rate end
redis.call('HSET', KEYS[1], 'tokens', string.format('%.6f', tokens), 'at', string.format('%.6f', now))
redis.call('PEXPIRE', KEYS[1], math.ceil(burst / rate * 1000) + 1000)
return string.format('%.6f', wait)
`)

// Take removes a token from the bucket key, which holds up to burst tokens
// and gains rate of them per second. When the bucket is empty it returns how
// long until the next token. Keys are hashed, so Redis holds no addresses.
func (r *Redis) Take(ctx context.Context, key string, rate float64, burst int) (time.Duration, error) {
	sum := sha256.Sum256([]byte(key))
	s, err := takeToken.Run(ctx, r.Client, []string{r.Prefix + "rate:" + hex.EncodeToString(sum[:16])}, rate, burst).Text()
	if err != nil {
		return 0, err
	}
	wait, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, errors.New("unexpected rate limit reply")
	}
	return time.Duration(wait * float64(time.Second)), nil
}

// Close releases the client.
func (r *Redis) Close() error { return r.Client.Close() }

// RedisHealth checks Redis reachability. Non-critical: the cache is an
// optimization, so its failure degrades but does not break the service.
type RedisHealth struct{ R *Redis }

func (RedisHealth) Name() string                      { return "redis" }
func (RedisHealth) Critical() bool                    { return false }
func (h RedisHealth) Check(ctx context.Context) error { return h.R.Client.Ping(ctx).Err() }
