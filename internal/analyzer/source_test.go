package analyzer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

type fakeVerifier struct {
	mu    sync.Mutex
	known map[string]*models.SourceStatus // nil value: chain not covered
	err   error
	asked []string
}

func (*fakeVerifier) Sources() []string { return []string{"test"} }
func (f *fakeVerifier) Lookup(_ context.Context, _ uint64, a common.Address) (*models.SourceStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, a.Hex())
	return f.known[a.Hex()], f.err
}

func TestSourceVerification(t *testing.T) {
	const impl = "0x5555555555555555555555555555555555555555"
	approve := "0x095ea7b3" + strings.Repeat("0", 24) + sigSpender[2:] + strings.Repeat("f", 64)
	analyze := func(v *fakeVerifier) *models.RiskReport {
		t.Helper()
		a, err := Build(BuildOptions{EngineVersion: "test", Verifier: v, Inspector: fakeInspector{m: map[common.Address]models.ContractInfo{
			common.HexToAddress(sigToken):   {Address: sigToken, IsContract: true, IsProxy: true, Implementation: impl},
			common.HexToAddress(sigSpender): {Address: sigSpender, IsContract: true},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := models.ParseTransaction(models.TransactionRequest{ChainID: 1, From: sigUser, To: sigToken, Data: approve}, models.ParseLimits{MaxCalldataBytes: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		r, err := a.Analyze(context.Background(), Request{Tx: tx})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(v.asked)
		if !slices.Equal(v.asked, []string{sigSpender, impl}) {
			t.Fatalf("asked about %v; want the spender and the token's implementation only, never the sender", v.asked)
		}
		return r
	}
	unverified := func(r *models.RiskReport) (out []string) {
		for _, f := range r.Findings {
			if f.RuleID == "TXS-INTERACT-004" {
				out = append(out, f.Subjects...)
			}
		}
		return out
	}
	yes, no := &models.SourceStatus{Verified: true, Name: "Token"}, &models.SourceStatus{}

	r := analyze(&fakeVerifier{known: map[string]*models.SourceStatus{impl: yes, sigSpender: no}})
	if got := unverified(r); !slices.Equal(got, []string{sigSpender}) || !slices.Contains(r.EnabledChecks, "source-code:test") {
		t.Fatalf("unverified = %v", got)
	}
	r = analyze(&fakeVerifier{known: map[string]*models.SourceStatus{impl: no, sigSpender: yes}})
	if got := unverified(r); !slices.Equal(got, []string{sigToken}) {
		t.Fatalf("a proxy is judged by its implementation: %v", got)
	}
	r = analyze(&fakeVerifier{})
	if len(unverified(r)) != 0 || slices.Contains(r.EnabledChecks, "source-code:test") {
		t.Fatal("a chain no registry covers must not count as checked")
	}
	r = analyze(&fakeVerifier{err: errors.New("down")})
	if len(unverified(r)) != 0 || !strings.Contains(strings.Join(r.Warnings, " "), "source code of 2 contract(s) could not be looked up") {
		t.Fatalf("an outage must be visible and must not accuse anyone: %v", r.Warnings)
	}
}
