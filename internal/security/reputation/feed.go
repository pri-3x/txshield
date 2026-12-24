package reputation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

const (
	feedInterval   = 6 * time.Hour
	feedRetry      = 5 * time.Minute
	feedTimeout    = time.Minute
	feedStaleAfter = 48 * time.Hour
	// maxBadShare is the share of unreadable entries at which a download is
	// taken for a different or broken document and refused.
	maxBadShare = 100 // 1 in 100
)

var errNotLoaded = errors.New("feed has not been loaded yet")

// Feed is a third-party blocklist downloaded from a URL and kept in memory.
// A feed can warn about an address but never vouch for one: "allowed"
// entries are ignored. When a refresh fails, the last good copy stays in use.
type Feed struct {
	name string
	url  string
	c    *http.Client
	log  *slog.Logger

	cur   atomic.Pointer[feedCopy]
	etag  string        // only used by the refresh goroutine
	tried chan struct{} // closed once Run has tried the first download
}

type feedCopy struct {
	*StaticProvider
	at      time.Time
	entries int
}

// NewFeed creates a feed. Nothing is downloaded until Refresh or Run.
func NewFeed(name, rawURL string, log *slog.Logger) (*Feed, error) {
	if err := CheckFeedURL(rawURL); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Feed{name: "feed:" + name, url: rawURL, log: log, tried: make(chan struct{}), c: &http.Client{
		Timeout: feedTimeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return CheckFeedURL(r.URL.String())
		},
	}}, nil
}

// CheckFeedURL accepts https URLs, and http only on this machine: anyone who
// can change a blocklist on the wire can hide an attacker from it.
func CheckFeedURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("must be a full URL")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("must use https")
	}
	return nil
}

func (f *Feed) Name() string                      { return f.name }
func (f *Feed) Kind() models.ReputationSourceKind { return models.ReputationSourceExternal }

// InMemory marks the feed as answering without I/O.
func (f *Feed) InMemory() bool { return true }

// Lookup fails until the first download succeeded, so reports say that the
// feed is missing instead of implying that an address is not on it.
func (f *Feed) Lookup(ctx context.Context, chainID uint64, addr common.Address) ([]models.ReputationRecord, error) {
	c := f.cur.Load()
	if c == nil {
		return nil, errNotLoaded
	}
	return c.Lookup(ctx, chainID, addr)
}

// Critical implements interfaces.HealthChecker.
func (f *Feed) Critical() bool { return false }

// Check reports a feed that never loaded or has not been refreshed for days.
func (f *Feed) Check(context.Context) error {
	c := f.cur.Load()
	if c == nil {
		return errNotLoaded
	}
	if age := time.Since(c.at); age > feedStaleAfter {
		return fmt.Errorf("last refreshed %s ago", age.Round(time.Hour))
	}
	return nil
}

// Tried is closed once Run has finished its first download, or failed to.
func (f *Feed) Tried() <-chan struct{} { return f.tried }

// Run keeps the feed fresh until ctx ends. It must be called only once.
func (f *Feed) Run(ctx context.Context) {
	for first := true; ; first = false {
		wait := feedInterval
		err := f.Refresh(ctx)
		if first {
			close(f.tried)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = feedRetry
			f.log.Warn("reputation feed not refreshed", "feed", f.name, "err", err, "using_previous_copy", f.cur.Load() != nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Refresh downloads the feed once. It is not safe for concurrent use.
func (f *Feed) Refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return errors.New("invalid URL")
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("User-Agent", "transaction-security-checker")
	cur := f.cur.Load()
	if f.etag != "" && cur != nil {
		req.Header.Set("If-None-Match", f.etag)
	}
	resp, err := f.c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL can contain an access token
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && cur != nil {
		f.cur.Store(&feedCopy{cur.StaticProvider, time.Now(), cur.entries})
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxListBytes {
		return fmt.Errorf("larger than %d bytes", maxListBytes)
	}
	records, skipped, err := parseFeed(data)
	if err != nil {
		return err
	}
	f.cur.Store(&feedCopy{NewStaticProvider(f.name, models.ReputationSourceExternal, records), time.Now(), len(records)})
	f.etag = resp.Header.Get("ETag")
	f.log.Info("reputation feed loaded", "feed", f.name, "entries", len(records), "skipped", skipped)
	return nil
}

// parseFeed reads one of: a TxShield list ({"entries": [...]}), a JSON array
// of addresses, or text with one address per line ("#" starts a comment).
func parseFeed(data []byte) (records []models.ReputationRecord, skipped int, err error) {
	var entries []ListEntry
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\ufeff")))
	switch {
	case bytes.HasPrefix(data, []byte("{")):
		var doc struct {
			Entries []ListEntry `json:"entries"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, 0, errors.New("not a valid list document")
		}
		entries = doc.Entries
	case bytes.HasPrefix(data, []byte("[")):
		var addrs []string
		if err := json.Unmarshal(data, &addrs); err != nil {
			return nil, 0, errors.New("not a JSON array of addresses")
		}
		for _, a := range addrs {
			entries = append(entries, ListEntry{Address: a, Status: string(models.ReputationBlocked)})
		}
	default:
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			if line = strings.TrimSpace(line); line != "" {
				entries = append(entries, ListEntry{Address: line, Status: string(models.ReputationBlocked)})
			}
		}
		if sc.Err() != nil {
			return nil, 0, errors.New("not a list of addresses")
		}
	}

	bad := 0
	records = make([]models.ReputationRecord, 0, len(entries))
	for _, e := range entries {
		addr, err := models.ParseAddress(strings.TrimSpace(e.Address))
		if err != nil {
			bad++
			continue
		}
		status := models.ReputationStatus(e.Status)
		if status == models.ReputationAllowed {
			skipped++
			continue
		}
		if status != models.ReputationBlocked && status != models.ReputationSuspicious {
			bad++
			continue
		}
		r := models.ReputationRecord{ChainID: e.ChainID, Address: addr.Hex(), Status: status, Confidence: models.ConfidenceHigh, Reason: e.Reason}
		if e.Confidence != "" {
			if r.Confidence, err = models.ParseConfidence(e.Confidence); err != nil {
				r.Confidence = models.ConfidenceLow
			}
		}
		if r.Reason == "" || len(r.Reason) > maxReasonLen {
			r.Reason = "listed by this feed"
		}
		for _, l := range e.Labels {
			if len(l) <= maxLabelLen && len(r.Labels) < maxLabels {
				r.Labels = append(r.Labels, l)
			}
		}
		records = append(records, r)
	}
	if len(records) == 0 {
		return nil, 0, errors.New("contains no usable entries")
	}
	if bad*maxBadShare > len(entries) {
		return nil, 0, fmt.Errorf("%d of %d entries are unreadable", bad, len(entries))
	}
	return records, skipped + bad, nil
}
