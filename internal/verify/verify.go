// Package verify asks public registries whether a contract's source code has
// been published and matches its on-chain code. It is optional: with no
// registry configured nothing leaves this server. When enabled, registries
// see contract addresses and chain IDs, and never the sender.
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Default endpoints.
const (
	DefaultSourcifyURL  = "https://sourcify.dev/server"
	DefaultEtherscanURL = "https://api.etherscan.io/v2/api"
)

const (
	userAgent       = "transaction-security-checker"
	maxResponse     = 8 << 20 // Etherscan returns whole source files
	verifiedTTL     = 24 * time.Hour
	unverifiedTTL   = 10 * time.Minute // a project may verify at any time
	defaultTimeout  = 2 * time.Second
	defaultParallel = 4
	minPause        = 2 * time.Second
	maxPause        = 5 * time.Minute
	maxNameLen      = 100
	localEntries    = 8192
)

var (
	errUnsupported = errors.New("chain not supported")
	errPaused      = errors.New("paused after errors")
)

// registry is one place that publishes verified source code.
type registry interface {
	name() string
	// lookup returns errUnsupported when the registry does not cover the chain.
	lookup(ctx context.Context, chainID uint64, addr common.Address) (models.SourceStatus, error)
}

// Options configures New.
type Options struct {
	Sourcify     bool
	SourcifyURL  string
	EtherscanKey string // enables Etherscan. Secret: never logged.
	EtherscanURL string
	// Cache is shared by all server processes (optional).
	Cache   interfaces.Cache
	Timeout time.Duration
	Client  *http.Client
}

// Verifier combines the configured registries. A contract counts as verified
// when any registry has it, and as unverified only when every registry that
// covers its chain answered no.
type Verifier struct {
	regs    []*guarded
	timeout time.Duration
	cache   interfaces.Cache
	local   *memory
	sem     chan struct{}
}

var _ interfaces.SourceVerifier = (*Verifier)(nil)

// New returns nil when no registry is enabled.
func New(o Options) *Verifier {
	if o.Client == nil {
		o.Client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	v := &Verifier{timeout: o.Timeout, cache: o.Cache, local: newMemory(localEntries), sem: make(chan struct{}, defaultParallel)}
	if o.Sourcify {
		v.regs = append(v.regs, &guarded{registry: &sourcify{base: strings.TrimRight(or(o.SourcifyURL, DefaultSourcifyURL), "/"), c: o.Client}, now: time.Now})
	}
	if o.EtherscanKey != "" {
		v.regs = append(v.regs, &guarded{registry: &etherscan{base: or(o.EtherscanURL, DefaultEtherscanURL), key: o.EtherscanKey, c: o.Client}, now: time.Now})
	}
	if len(v.regs) == 0 {
		return nil
	}
	return v
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// Sources implements interfaces.SourceVerifier.
func (v *Verifier) Sources() []string {
	out := make([]string, len(v.regs))
	for i, r := range v.regs {
		out[i] = r.name()
	}
	return out
}

// isLocal reports development chains, which no registry can know.
func isLocal(chainID uint64) bool { return chainID == 31337 || chainID == 1337 }

// Lookup implements interfaces.SourceVerifier.
func (v *Verifier) Lookup(ctx context.Context, chainID uint64, addr common.Address) (*models.SourceStatus, error) {
	if isLocal(chainID) {
		return nil, nil
	}
	key := fmt.Sprintf("source:%d:%s", chainID, strings.ToLower(addr.Hex()))
	if s, ok := v.local.get(key); ok {
		return &s, nil
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	if v.cache != nil {
		if b, ok, err := v.cache.Get(ctx, key); err == nil && ok {
			var s models.SourceStatus
			if json.Unmarshal(b, &s) == nil {
				v.local.put(key, s, unverifiedTTL)
				return &s, nil
			}
		}
	}
	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s, err := v.ask(ctx, chainID, addr)
	if err != nil || s == nil {
		return nil, err
	}
	ttl := unverifiedTTL
	if s.Verified {
		ttl = verifiedTTL
	}
	v.local.put(key, *s, ttl)
	if v.cache != nil {
		if b, err := json.Marshal(s); err == nil {
			_ = v.cache.Set(ctx, key, b, ttl) // an optimization only
		}
	}
	return s, nil
}

func (v *Verifier) ask(ctx context.Context, chainID uint64, addr common.Address) (*models.SourceStatus, error) {
	type answer struct {
		s   models.SourceStatus
		err error
	}
	answers := make(chan answer, len(v.regs))
	for _, r := range v.regs {
		go func() {
			s, err := r.lookup(ctx, chainID, addr)
			answers <- answer{s, err}
		}()
	}
	var failed error
	no := false
	for range v.regs {
		a := <-answers
		switch {
		case errors.Is(a.err, errUnsupported):
		case a.err != nil:
			failed = a.err
		case a.s.Verified:
			return &a.s, nil
		default:
			no = true
		}
	}
	if failed != nil {
		return nil, failed
	}
	if !no {
		return nil, nil // nobody covers this chain
	}
	return &models.SourceStatus{}, nil
}

// guarded stops asking a registry for a while after it fails, longer each
// time, so an outage costs neither the registry nor our users anything.
type guarded struct {
	registry
	now func() time.Time

	mu    sync.Mutex
	until time.Time
	pause time.Duration
}

func (g *guarded) lookup(ctx context.Context, chainID uint64, addr common.Address) (models.SourceStatus, error) {
	g.mu.Lock()
	paused := g.now().Before(g.until)
	g.mu.Unlock()
	if paused {
		return models.SourceStatus{}, fmt.Errorf("%s: %w", g.name(), errPaused)
	}
	s, err := g.registry.lookup(ctx, chainID, addr)
	if err != nil && errors.Is(context.Cause(ctx), context.Canceled) {
		return s, err // the caller gave up; says nothing about the registry
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil || errors.Is(err, errUnsupported) {
		g.pause = 0
		return s, err
	}
	if g.now().Before(g.until) {
		return s, err // a parallel request already recorded this outage
	}
	g.pause = min(max(2*g.pause, minPause), maxPause)
	var h *httpError
	if errors.As(err, &h) && h.retryAfter > g.pause {
		g.pause = min(h.retryAfter, maxPause)
	}
	g.until = g.now().Add(g.pause)
	return s, fmt.Errorf("%s: %w", g.name(), err)
}

type httpError struct {
	status     int
	retryAfter time.Duration
}

func (e *httpError) Error() string { return "HTTP " + strconv.Itoa(e.status) }

// get fetches u. Errors never contain the URL, which can hold an API key.
func get(ctx context.Context, c *http.Client, u string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, errors.New("invalid registry URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		h := &httpError{status: resp.StatusCode}
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			h.retryAfter = time.Duration(min(n, 3600)) * time.Second
		}
		return resp.StatusCode, nil, h
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, nil, err
	}
	if len(b) > maxResponse {
		return 0, nil, errors.New("response too large")
	}
	return resp.StatusCode, b, nil
}

// clean makes a registry-supplied contract name fit for display.
func clean(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e { // contract names are ASCII identifiers
			return -1
		}
		return r
	}, s))
	return s[:min(len(s), maxNameLen)]
}

// --- Sourcify (API v2) ------------------------------------------------------

type sourcify struct {
	base string
	c    *http.Client
}

func (*sourcify) name() string { return "sourcify" }

func (s *sourcify) lookup(ctx context.Context, chainID uint64, addr common.Address) (models.SourceStatus, error) {
	status, body, err := get(ctx, s.c, fmt.Sprintf("%s/v2/contract/%d/%s?fields=compilation.name", s.base, chainID, addr.Hex()))
	if err != nil {
		return models.SourceStatus{}, err
	}
	var r struct {
		Match       *string `json:"match"`
		CustomCode  string  `json:"customCode"`
		Compilation struct {
			Name string `json:"name"`
		} `json:"compilation"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return models.SourceStatus{}, errors.New("unexpected response")
	}
	switch {
	case status == http.StatusOK && r.Match != nil && (*r.Match == "match" || *r.Match == "exact_match"):
		return models.SourceStatus{Verified: true, Name: clean(r.Compilation.Name), Source: s.name()}, nil
	case (status == http.StatusNotFound || status == http.StatusOK) && r.Match == nil && r.CustomCode == "" && strings.Contains(string(body), `"match"`):
		return models.SourceStatus{}, nil
	case status == http.StatusBadRequest && r.CustomCode == "unsupported_chain":
		return models.SourceStatus{}, errUnsupported
	}
	return models.SourceStatus{}, &httpError{status: status}
}

// --- Etherscan (API v2) -----------------------------------------------------

type etherscan struct {
	base, key string
	c         *http.Client
}

func (*etherscan) name() string { return "etherscan" }

func (e *etherscan) lookup(ctx context.Context, chainID uint64, addr common.Address) (models.SourceStatus, error) {
	q := url.Values{"chainid": {strconv.FormatUint(chainID, 10)}, "module": {"contract"}, "action": {"getsourcecode"}, "address": {addr.Hex()}, "apikey": {e.key}}
	status, body, err := get(ctx, e.c, e.base+"?"+q.Encode())
	if err != nil {
		return models.SourceStatus{}, err
	}
	var r struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &r) != nil {
		return models.SourceStatus{}, &httpError{status: status}
	}
	var rows []struct {
		SourceCode   string `json:"SourceCode"`
		ContractName string `json:"ContractName"`
	}
	if r.Status == "1" && json.Unmarshal(r.Result, &rows) == nil && len(rows) > 0 {
		if rows[0].SourceCode == "" {
			return models.SourceStatus{}, nil
		}
		return models.SourceStatus{Verified: true, Name: clean(rows[0].ContractName), Source: e.name()}, nil
	}
	var msg string
	_ = json.Unmarshal(r.Result, &msg)
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "unsupported chainid"):
		return models.SourceStatus{}, errUnsupported
	case strings.Contains(low, "rate limit"):
		return models.SourceStatus{}, errors.New("rate limited")
	case strings.Contains(low, "api key"):
		return models.SourceStatus{}, errors.New("the API key was rejected")
	}
	return models.SourceStatus{}, errors.New("unexpected response")
}

// --- in-process cache -------------------------------------------------------

type memory struct {
	mu  sync.Mutex
	max int
	m   map[string]memoryEntry
}

type memoryEntry struct {
	s  models.SourceStatus
	at time.Time // expiry
}

func newMemory(n int) *memory { return &memory{max: n, m: map[string]memoryEntry{}} }

func (c *memory) get(k string) (models.SourceStatus, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Now().After(e.at) {
		return models.SourceStatus{}, false
	}
	return e.s, true
}

func (c *memory) put(k string, s models.SourceStatus, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for old := range c.m { // drop arbitrary entries; they can be asked for again
			delete(c.m, old)
			if len(c.m) < c.max*3/4 {
				break
			}
		}
	}
	c.m[k] = memoryEntry{s, time.Now().Add(ttl)}
}
