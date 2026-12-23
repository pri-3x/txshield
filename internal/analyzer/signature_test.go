package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/reputation"
	"github.com/pri-3x/txshield/internal/security/signature"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

const (
	sigUser    = "0x1111111111111111111111111111111111111111"
	sigSpender = "0x2222222222222222222222222222222222222222"
	sigSafe    = "0x3333333333333333333333333333333333333333"
	sigToken   = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" //nolint:gosec // public token address, not a credential
)

type recordingSimulator struct {
	fakeSimulator
	got []*models.Transaction
}

func (r *recordingSimulator) Simulate(_ context.Context, req interfaces.SimulationRequest) (*models.SimulationResult, error) {
	r.got = append(r.got, req.Tx)
	return r.res, nil
}

func signatureAnalyzer(t *testing.T, sim interfaces.Simulator, blocked ...string) *Analyzer {
	t.Helper()
	return signatureAnalyzerOn(t, sim, []string{sigToken, sigSpender, sigSafe}, blocked...)
}

// signatureAnalyzerOn analyzes against a chain where only the listed
// contracts exist.
func signatureAnalyzerOn(t *testing.T, sim interfaces.Simulator, deployed []string, blocked ...string) *Analyzer {
	t.Helper()
	contracts := map[common.Address]models.ContractInfo{}
	for _, a := range []string{sigToken, sigSpender, sigSafe} {
		contracts[common.HexToAddress(a)] = models.ContractInfo{Address: a, IsContract: slices.Contains(deployed, a)}
	}
	var recs []models.ReputationRecord
	for _, b := range blocked {
		recs = append(recs, models.ReputationRecord{ChainID: 1, Address: b, Status: models.ReputationBlocked, Confidence: models.ConfidenceHigh, Reason: "drainer"})
	}
	opts := BuildOptions{EngineVersion: "test", Simulator: sim, Inspector: fakeInspector{m: contracts}}
	if len(recs) > 0 {
		opts.ExtraReputation = []interfaces.ReputationProvider{reputation.NewStaticProvider("list:test", models.ReputationSourceList, recs)}
	}
	a, err := Build(opts)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func analyzeSig(t *testing.T, a *Analyzer, in models.SignatureInput) *models.SignatureReport {
	t.Helper()
	in.ChainID, in.From = 1, common.HexToAddress(sigUser)
	if in.Method == "" {
		in.Method = models.SignTypedDataV4
	}
	m, err := signature.Interpret(&in)
	if err != nil {
		t.Fatal(err)
	}
	r, err := a.AnalyzeSignature(context.Background(), SignatureRequest{Message: m, RequestID: "req-1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID == "" || r.RequestID != "req-1" || r.Verdict == "" || r.Disclaimer == "" || r.Risk.Category != models.CategoryForScore(r.Risk.Score) {
		t.Fatalf("incomplete report: %+v", r)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), `"findings":null`) || strings.Contains(strings.ToLower(r.Verdict), " safe") {
		t.Fatalf("report = %s", b)
	}
	return r
}

func sigRules(r *models.SignatureReport) map[string]bool {
	out := map[string]bool{}
	for _, f := range r.Findings {
		out[f.RuleID] = true
	}
	return out
}

func permitJSON(value string, deadline string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
		"Permit":[{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},
		"primaryType":"Permit","domain":{"name":"USD Coin","chainId":1,"verifyingContract":"%s"},
		"message":{"owner":"%s","spender":"%s","value":"%s","nonce":0,"deadline":"%s"}}`, sigToken, sigUser, sigSpender, value, deadline))
}

func TestSignedPermitScores(t *testing.T) {
	const unlimited = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	drain := analyzeSig(t, signatureAnalyzer(t, nil, sigSpender), models.SignatureInput{TypedData: permitJSON(unlimited, "99999999999")})
	if drain.Risk.Score < 80 {
		t.Fatalf("an unlimited permit for a blocklisted spender must be critical: %d %v", drain.Risk.Score, sigRules(drain))
	}
	plain := analyzeSig(t, signatureAnalyzer(t, nil), models.SignatureInput{TypedData: permitJSON(unlimited, "99999999999")})
	if plain.Risk.Score < 20 || plain.Risk.Score >= drain.Risk.Score {
		t.Fatalf("an unlimited permit alone: %d %v", plain.Risk.Score, sigRules(plain))
	}
	small := analyzeSig(t, signatureAnalyzer(t, nil), models.SignatureInput{TypedData: permitJSON("1000000", "0")})
	if small.Risk.Score >= 40 || small.Risk.Score == 0 {
		t.Fatalf("a small limited permit: %d %v", small.Risk.Score, sigRules(small))
	}
	revoke := analyzeSig(t, signatureAnalyzer(t, nil), models.SignatureInput{TypedData: permitJSON("0", "99999999999")})
	if revoke.Risk.Score != 0 || len(revoke.Approvals) != 1 || !revoke.Approvals[0].Revocation {
		t.Fatalf("a revocation: %d %v", revoke.Risk.Score, sigRules(revoke))
	}
}

// A signature outlives the moment it is made: whoever holds it can use it
// after the token appears, so a missing token must not hide what it allows.
func TestSignedPermitForMissingToken(t *testing.T) {
	const unlimited = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	missing := func(r *models.SignatureReport) bool {
		return slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "does not exist on this network") })
	}
	in := models.SignatureInput{TypedData: permitJSON(unlimited, "99999999999")}
	there := analyzeSig(t, signatureAnalyzer(t, nil, sigSpender), in)
	gone := analyzeSig(t, signatureAnalyzerOn(t, nil, []string{sigSpender}, sigSpender), in)
	got := sigRules(gone)
	if !got["TXS-APPROVAL-001"] || !got["TXS-APPROVAL-005"] || gone.Risk.Score != there.Risk.Score {
		t.Fatalf("a missing token must not lower the score: %d instead of %d, %v", gone.Risk.Score, there.Risk.Score, got)
	}
	if !missing(gone) || missing(there) {
		t.Fatalf("the report must say when the token is missing, and only then: %v / %v", gone.Warnings, there.Warnings)
	}
	revoke := analyzeSig(t, signatureAnalyzerOn(t, nil, nil, sigSpender), models.SignatureInput{TypedData: permitJSON("0", "99999999999")})
	if revoke.Risk.Score != 0 {
		t.Fatalf("a revocation grants nothing either way: %d %v", revoke.Risk.Score, sigRules(revoke))
	}
}

// The transaction a Safe owner approves by signing is also sent later.
func TestSafeSignatureForMissingToken(t *testing.T) {
	approve := "0x095ea7b3" + strings.Repeat("0", 24) + sigSpender[2:] + strings.Repeat("f", 64)
	a := signatureAnalyzerOn(t, nil, []string{sigSafe, sigSpender}, sigSpender)
	r := analyzeSig(t, a, models.SignatureInput{TypedData: safeJSON(sigToken, approve, 0)})
	if got := sigRules(r); !got["TXS-APPROVAL-005"] || !got["TXS-INTERACT-005"] || r.Risk.Score < 80 {
		t.Fatalf("a flagged spender must count, and the missing token be named: %d %v", r.Risk.Score, got)
	}
	// Sent now instead of signed for later, the same call grants nothing.
	tx, err := models.ParseTransaction(models.TransactionRequest{ChainID: 1, From: sigSafe, To: sigToken, Data: approve}, models.ParseLimits{MaxCalldataBytes: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	now, err := a.Analyze(context.Background(), Request{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range now.Findings {
		if strings.HasPrefix(f.RuleID, "TXS-APPROVAL-") {
			t.Fatalf("an approval sent to an address without code has no effect: %+v", f)
		}
	}
}

func TestPlainTextNeedsNoChain(t *testing.T) {
	a, err := Build(BuildOptions{EngineVersion: "test", Inspector: fakeInspector{err: context.DeadlineExceeded}})
	if err != nil {
		t.Fatal(err)
	}
	r := analyzeSig(t, a, models.SignatureInput{Method: models.SignPersonal, Message: "Hello"})
	if r.Risk.Score != 0 || len(r.Warnings) != 0 || r.Risk.Confidence != models.ConfidenceHigh {
		t.Fatalf("report = %+v", r)
	}
	hash := analyzeSig(t, a, models.SignatureInput{Method: models.SignPersonal, Message: "0x" + strings.Repeat("ab", 32)})
	if hash.Risk.Confidence != models.ConfidenceLow || hash.Risk.Score < 20 {
		t.Fatalf("a hash is unreadable: %+v", hash.Risk)
	}
}

func safeJSON(to, data string, operation int) json.RawMessage {
	fields := `[{"name":"to","type":"address"},{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},{"name":"operation","type":"uint8"},{"name":"safeTxGas","type":"uint256"},{"name":"baseGas","type":"uint256"},{"name":"gasPrice","type":"uint256"},{"name":"gasToken","type":"address"},{"name":"refundReceiver","type":"address"},{"name":"nonce","type":"uint256"}]`
	zero := common.Address{}.Hex()
	return json.RawMessage(fmt.Sprintf(`{"types":{"EIP712Domain":[{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"SafeTx":%s},"primaryType":"SafeTx",
		"domain":{"chainId":1,"verifyingContract":"%s"},"message":{"to":"%s","value":"0","data":"%s","operation":%d,"safeTxGas":"0","baseGas":"0","gasPrice":"0","gasToken":"%s","refundReceiver":"%s","nonce":"1"}}`,
		fields, sigSafe, to, data, operation, zero, zero))
}

func TestSafeSignature(t *testing.T) {
	approve := "0x095ea7b3" + strings.Repeat("0", 24) + sigSpender[2:] + strings.Repeat("f", 64)
	sim := &recordingSimulator{fakeSimulator: fakeSimulator{res: &models.SimulationResult{Backend: "fixture", Status: models.SimSuccess, Completeness: models.CompletenessFull, ChainID: 1}}}
	a := signatureAnalyzer(t, sim, sigSpender)

	call := analyzeSig(t, a, models.SignatureInput{TypedData: safeJSON(sigToken, approve, 0)})
	if len(sim.got) != 1 || sim.got[0].From.Hex() != sigSafe || sim.got[0].To.Hex() != sigToken {
		t.Fatalf("the transaction must be simulated as sent by the Safe: %+v", sim.got)
	}
	if call.Transaction == nil || call.Risk.Score < 80 || !sigRules(call)["TXS-APPROVAL-005"] {
		t.Fatalf("what the Safe would do must count: %+v %v", call.Risk, sigRules(call))
	}

	delegate := analyzeSig(t, a, models.SignatureInput{TypedData: safeJSON(sigToken, "0xa9059cbb", 1)})
	if len(sim.got) != 1 || !sigRules(delegate)["TXS-PATTERN-001"] || len(delegate.Warnings) == 0 {
		t.Fatalf("a delegatecall is not simulated and must be flagged: %v %v", sigRules(delegate), delegate.Warnings)
	}
}

func TestSafeSignatureThatHandsOverControl(t *testing.T) {
	enable := "0x610b5925" + strings.Repeat("0", 24) + sigSpender[2:]
	r := analyzeSig(t, signatureAnalyzer(t, nil), models.SignatureInput{TypedData: safeJSON(sigSafe, enable, 0)})
	if r.Risk.Score < 60 || !sigRules(r)["TXS-PATTERN-004"] {
		t.Fatalf("enabling a module gives it control of the Safe: %d %v", r.Risk.Score, sigRules(r))
	}
}

func TestSafeMultiSend(t *testing.T) {
	entry := func(op byte, to, data string) string {
		return fmt.Sprintf("%02x%s%064x%064x%s", op, to[2:], 0, len(data)/2, data)
	}
	approve := "095ea7b3" + strings.Repeat("0", 24) + sigSpender[2:] + strings.Repeat("f", 64)
	list := entry(0, sigToken, approve) + entry(0, sigSafe, "610b5925"+strings.Repeat("0", 24)+sigSpender[2:])
	n := len(list) / 2
	data := "0x8d80ff0a" + fmt.Sprintf("%064x%064x", 32, n) + list + strings.Repeat("00", (32-n%32)%32)
	r := analyzeSig(t, signatureAnalyzer(t, nil, sigSpender), models.SignatureInput{TypedData: safeJSON("0x40A2aCCbd92BCA938b02010E17A5b8929b49130D", data, 1)})
	got := sigRules(r)
	if !got["TXS-PATTERN-004"] || !got["TXS-APPROVAL-005"] || r.Risk.Score < 80 {
		t.Fatalf("calls inside a MultiSend batch must be checked: %d %v", r.Risk.Score, got)
	}
	if len(r.Transaction.Approvals) != 1 || r.Transaction.Approvals[0].Owner != sigSafe {
		t.Fatalf("the Safe is the owner: %+v", r.Transaction.Approvals)
	}
}

func TestBatchAnalysis(t *testing.T) {
	approve := "0x095ea7b3" + strings.Repeat("0", 24) + sigSpender[2:] + strings.Repeat("f", 64)
	req := models.TransactionRequest{ChainID: 1, From: sigUser, Calls: []models.CallRequest{
		{To: sigToken, Data: approve},
		{To: sigSpender, Data: "0xdeadbeef", Value: "5"},
		{To: "0x4444444444444444444444444444444444444444", Data: "0xdeadbeef"},
	}}
	tx, err := models.ParseTransaction(req, models.ParseLimits{MaxCalldataBytes: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	r, err := signatureAnalyzer(t, nil, sigSpender).Analyze(context.Background(), Request{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	if r.Transaction.BatchSize != 3 || r.Transaction.Value != "5" || r.Transaction.Description != "Send 3 calls as one batch, sending 5 wei in total" || len(r.Decoded.Children) != 3 {
		t.Fatalf("summary = %+v", r.Transaction)
	}
	if len(r.Approvals) != 1 || !r.Approvals[0].OwnerIsSender || !r.Approvals[0].Unlimited {
		t.Fatalf("an approval inside a batch comes from the sender: %+v", r.Approvals)
	}
	fired := map[string][]string{}
	for _, f := range r.Findings {
		fired[f.RuleID] = append(fired[f.RuleID], f.Subjects...)
	}
	for id, subject := range map[string]string{
		"TXS-INTERACT-001": sigSpender, "TXS-INTERACT-003": sigToken, "TXS-VALUE-004": sigSpender,
		"TXS-INTERACT-005": "0x4444444444444444444444444444444444444444",
	} {
		if !strings.Contains(strings.Join(fired[id], ","), subject) {
			t.Errorf("%s should name %s: %v", id, subject, fired)
		}
	}
	for id, subjects := range fired {
		if strings.HasPrefix(id, "TXS-INTERACT") && strings.Contains(strings.Join(subjects, ","), sigUser) {
			t.Errorf("%s fired for the sender's own address", id)
		}
	}
}
