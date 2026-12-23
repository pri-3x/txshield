package verify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

var addr = common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")

type stub struct {
	*httptest.Server
	hits  atomic.Int64
	reply func(w http.ResponseWriter, r *http.Request)
}

func serve(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) *stub {
	t.Helper()
	s := &stub{reply: reply}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.reply(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func body(status int, b string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(b)) }
}

// Response bodies follow the registries' published API documentation.
const (
	sourcifyYes  = `{"match":"exact_match","creationMatch":"exact_match","runtimeMatch":"match","chainId":"1","address":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","compilation":{"name":"FiatToken"}}`
	sourcifyNo   = `{"match":null,"creationMatch":null,"runtimeMatch":null,"chainId":"1","address":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"}`
	sourcifyOff  = `{"customCode":"unsupported_chain","message":"The chain with chainId 9 is not supported","errorId":"x"}`
	etherscanYes = `{"status":"1","message":"OK","result":[{"SourceCode":"contract A{}","ABI":"[]","ContractName":"FiatToken"}]}`
	etherscanNo  = `{"status":"1","message":"OK","result":[{"SourceCode":"","ABI":"Contract source code not verified","ContractName":""}]}`
	etherscanBad = `{"status":"0","message":"NOTOK","result":"Invalid API Key"}`
	etherscanOff = `{"status":"0","message":"NOTOK","result":"Missing or unsupported chainid parameter (required for v2 api)"}`
)

func TestLookup(t *testing.T) {
	const yes, no, unknown, fails = "verified", "unverified", "unknown", "error"
	for name, c := range map[string]struct {
		sCode, eCode int
		s, e         string
		want         string
	}{
		"both yes":               {200, 200, sourcifyYes, etherscanYes, yes},
		"only the second":        {404, 200, sourcifyNo, etherscanYes, yes},
		"both no":                {404, 200, sourcifyNo, etherscanNo, no},
		"no and failure":         {404, 200, sourcifyNo, etherscanBad, fails},
		"no and outage":          {404, 502, sourcifyNo, "", fails},
		"yes and outage":         {500, 200, "", etherscanYes, yes},
		"no and unsupported":     {404, 200, sourcifyNo, etherscanOff, no},
		"nobody covers it":       {400, 200, sourcifyOff, etherscanOff, unknown},
		"404 of a wrong server":  {404, 200, `{"error":"not found"}`, etherscanOff, fails},
		"404 without JSON":       {404, 200, `<html>`, etherscanOff, fails},
		"200 without a verdict":  {200, 200, `{}`, etherscanOff, fails},
		"redirect to a web page": {302, 200, ``, etherscanOff, fails},
	} {
		t.Run(name, func(t *testing.T) {
			s, e := serve(t, body(c.sCode, c.s)), serve(t, body(c.eCode, c.e))
			v := New(Options{Sourcify: true, SourcifyURL: s.URL + "/", EtherscanKey: "k3y", EtherscanURL: e.URL})
			r, err := v.Lookup(context.Background(), 1, addr)
			got := fails
			switch {
			case err == nil && r == nil:
				got = unknown
			case err == nil && r.Verified:
				got = yes
				if r.Name != "FiatToken" || r.Source == "" {
					t.Errorf("result = %+v", r)
				}
			case err == nil:
				got = no
			}
			if got != c.want {
				t.Fatalf("got %s (%v), want %s", got, err, c.want)
			}
		})
	}
}

func TestRequestsCarryOnlyTheContract(t *testing.T) {
	var path, query, agent string
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		path, query, agent = r.URL.Path, r.URL.RawQuery, r.UserAgent()
		_, _ = w.Write([]byte(sourcifyYes))
	})
	if _, err := New(Options{Sourcify: true, SourcifyURL: s.URL}).Lookup(context.Background(), 8453, addr); err != nil {
		t.Fatal(err)
	}
	if path != "/v2/contract/8453/"+addr.Hex() || query != "fields=compilation.name" || agent != userAgent {
		t.Fatalf("%s ? %s (%s)", path, query, agent)
	}
}

func TestCacheAndLocalChains(t *testing.T) {
	s := serve(t, body(404, sourcifyNo))
	v := New(Options{Sourcify: true, SourcifyURL: s.URL})
	for range 5 {
		if r, err := v.Lookup(context.Background(), 1, addr); err != nil || r == nil || r.Verified {
			t.Fatalf("%+v %v", r, err)
		}
	}
	if n := s.hits.Load(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
	if r, err := v.Lookup(context.Background(), 31337, addr); r != nil || err != nil || s.hits.Load() != 1 {
		t.Fatal("development chains must not be looked up")
	}
	if New(Options{}) != nil {
		t.Fatal("off unless a registry is chosen")
	}
}

func TestOutageBacksOff(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Retry-After", "30"); w.WriteHeader(429) })
	v := New(Options{Sourcify: true, SourcifyURL: s.URL})
	now := time.Now()
	v.regs[0].now = func() time.Time { return now }
	look := func() error { _, err := v.Lookup(context.Background(), 1, addr); return err }
	if look() == nil || !errors.Is(look(), errPaused) || s.hits.Load() != 1 {
		t.Fatalf("a rate-limited registry must be left alone (%d requests)", s.hits.Load())
	}
	now = now.Add(29 * time.Second)
	if !errors.Is(look(), errPaused) {
		t.Fatal("Retry-After ignored")
	}
	now = now.Add(2 * time.Second)
	s.reply = body(200, sourcifyYes)
	if err := look(); err != nil || s.hits.Load() != 2 {
		t.Fatalf("must recover: %v", err)
	}
}

func TestSlowRegistryAndSecrets(t *testing.T) {
	release := make(chan struct{})
	s := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	v := New(Options{EtherscanKey: "s3cret-key", EtherscanURL: s.URL, Timeout: 50 * time.Millisecond})
	start := time.Now()
	_, err := v.Lookup(context.Background(), 1, addr)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
	down := New(Options{EtherscanKey: "s3cret-key", EtherscanURL: "http://127.0.0.1:1"})
	_, err2 := down.Lookup(context.Background(), 1, addr)
	for _, e := range []error{err, err2} {
		if e == nil || strings.Contains(e.Error(), "s3cret") {
			t.Fatalf("error leaks the API key: %v", e)
		}
	}
	if got := clean("Fi\u202eat\nToken"); got != "FiatToken" {
		t.Fatalf("clean = %q", got)
	}
}
