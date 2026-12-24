package reputation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

const badGuy = "0x2222222222222222222222222222222222222222"

func TestFeedFormats(t *testing.T) {
	many := strings.Repeat(badGuy+"\n", 200)
	for name, c := range map[string]struct {
		doc     string
		entries int // 0: refused
	}{
		"text":               {"# list\n" + badGuy + " # drainer\n\n0x3333333333333333333333333333333333333333\r\n", 2},
		"text with BOM":      {"\ufeff" + badGuy, 1},
		"array":              {`["` + badGuy + `"]`, 1},
		"document":           {`{"name":"x","version":3,"entries":[{"chainId":1,"address":"` + badGuy + `","status":"suspicious","confidence":"low","reason":"r"}]}`, 1},
		"vouching is erased": {`{"entries":[{"address":"` + badGuy + `","status":"allowed"},{"address":"` + badGuy + `","status":"blocked"}]}`, 1},
		"one bad line":       {many + "oops\n", 200},
		"many bad lines":     {many + "oops\noops\noops\n", 0},
		"empty":              {"", 0},
		"only comments":      {"# nothing", 0},
		"web page":           {"<!doctype html><html>", 0},
		"array of objects":   {`[{"address":"` + badGuy + `"}]`, 0},
		"cut-off JSON":       {`["` + badGuy + `",`, 0},
		"unknown status":     {`{"entries":[{"address":"` + badGuy + `","status":"evil"}]}`, 0},
	} {
		records, _, err := parseFeed([]byte(c.doc))
		if len(records) != c.entries || (err != nil) != (c.entries == 0) {
			t.Errorf("%s: %d entries, err %v", name, len(records), err)
		}
	}
}

func TestFeedLifecycle(t *testing.T) {
	status, doc, notModified := 503, "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == 200 && r.Header.Get("If-None-Match") == `"v1"` && doc == badGuy {
			notModified++
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, doc)
	}))
	defer srv.Close()
	f, err := NewFeed("test", srv.URL+"/?token=s3cret", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, addr := context.Background(), common.HexToAddress(badGuy)
	warn := func() []string {
		_, w := NewAggregator(0, f).LookupAll(ctx, 1, []common.Address{addr})
		return w
	}
	if f.Refresh(ctx) == nil || len(warn()) != 1 || f.Check(ctx) == nil {
		t.Fatal("reports must say that the feed is missing before the first download")
	}

	status, doc = 200, badGuy
	if err := f.Refresh(ctx); err != nil || len(warn()) != 0 || f.Check(ctx) != nil {
		t.Fatalf("refresh: %v", err)
	}
	recs, _ := f.Lookup(ctx, 8453, addr)
	if len(recs) != 1 || recs[0].Status != models.ReputationBlocked || recs[0].Source != "feed:test" || recs[0].SourceKind != models.ReputationSourceExternal {
		t.Fatalf("records = %+v", recs)
	}
	if err := f.Refresh(ctx); err != nil || notModified != 1 {
		t.Fatalf("an unchanged feed should not be downloaded again: %v", err)
	}

	for _, broken := range []struct {
		status int
		doc    string
	}{{500, ""}, {200, "<html>maintenance</html>"}, {200, ""}} {
		status, doc = broken.status, broken.doc
		if err := f.Refresh(ctx); err == nil {
			t.Fatalf("%+v was accepted", broken)
		}
		if recs, err := f.Lookup(ctx, 1, addr); err != nil || len(recs) != 1 {
			t.Fatal("the last good copy must stay in use")
		}
	}
	old := f.cur.Load()
	f.cur.Store(&feedCopy{old.StaticProvider, time.Now().Add(-72 * time.Hour), 1})
	if f.Check(ctx) == nil {
		t.Fatal("a stale feed must show in health")
	}
	srv.Close()
	if err := f.Refresh(ctx); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error leaks the URL: %v", err)
	}
}

// The server waits for the first try, so it must end in both cases.
func TestFeedTried(t *testing.T) {
	for _, status := range []int{200, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, badGuy)
		}))
		f, err := NewFeed("test", srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-f.Tried():
			t.Fatal("nothing was tried yet")
		default:
		}
		ctx, cancel := context.WithCancel(context.Background())
		go f.Run(ctx)
		select {
		case <-f.Tried():
		case <-time.After(5 * time.Second):
			t.Fatalf("HTTP %d: the first try never ended", status)
		}
		if loaded := f.Check(ctx) == nil; loaded != (status == 200) {
			t.Fatalf("HTTP %d: loaded = %v", status, loaded)
		}
		cancel()
		srv.Close()
	}
}

func TestFeedURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://example.org/list.txt": true, "http://localhost:9/l": true, "http://127.0.0.1/l": true,
		"http://example.org/list.txt": false, "ftp://example.org/x": false, "file:///etc/passwd": false, "list.txt": false, "": false,
	} {
		if (CheckFeedURL(u) == nil) != ok {
			t.Errorf("%q: %v", u, CheckFeedURL(u))
		}
	}
}
