package approvals

import (
	"context"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/decoder"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

var (
	user      = common.HexToAddress("0x1111111111111111111111111111111111111111")
	spender   = common.HexToAddress("0x2222222222222222222222222222222222222222")
	token     = common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
	nft       = common.HexToAddress("0x57f1887a8BF19b14fC0dF6Fd9B2acc9Af147eA85")
	permit2   = common.HexToAddress("0x000000000022D473030F116dDEE9F6B43aC78BA3")
	multicall = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")
	safe      = common.HexToAddress("0x5555555555555555555555555555555555555555")
	router    = common.HexToAddress("0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD")
)

func cd(t *testing.T, sig string, args ...any) []byte {
	t.Helper()
	m, err := decoder.ParseSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := m.Inputs.Pack(args...)
	if err != nil {
		t.Fatalf("pack %s: %v", sig, err)
	}
	return append(append([]byte{}, m.ID...), enc...)
}

func args(t *testing.T, sig string, a ...any) []byte {
	t.Helper()
	m, err := decoder.ParseSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := m.Inputs.Pack(a...)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// analysis decodes data sent by user to `to` and returns a ready context.
func analysis(t *testing.T, to common.Address, data []byte, mutate ...func(*interfaces.AnalysisContext)) *interfaces.AnalysisContext {
	t.Helper()
	tx := &models.Transaction{ChainID: 1, From: user, To: &to, Value: new(big.Int), Data: data}
	dec, err := decoder.New(decoder.Builtin(), decoder.DefaultLimits).Decode(context.Background(), tx, interfaces.DecodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ac := &interfaces.AnalysisContext{Tx: tx, Decoded: dec, Now: time.Unix(1_700_000_000, 0), Contracts: map[common.Address]*models.ContractInfo{}, Reputation: map[common.Address][]models.ReputationRecord{}}
	for _, m := range mutate {
		m(ac)
	}
	ac.Approvals = Extract(tx, dec, ac.Contracts)
	return ac
}

func run(t *testing.T, ac *interfaces.AnalysisContext) map[string][]models.Finding {
	t.Helper()
	out := map[string][]models.Finding{}
	for _, r := range Rules(Config{}) {
		fs, err := r.Evaluate(context.Background(), ac)
		if err != nil {
			t.Fatalf("%s: %v", r.Metadata().ID, err)
		}
		for _, f := range fs {
			if f.RuleID != r.Metadata().ID || f.Fingerprint == "" || f.Mitigation == "" {
				t.Fatalf("malformed finding %+v", f)
			}
			out[f.RuleID] = append(out[f.RuleID], f)
		}
	}
	return out
}

func only(t *testing.T, got map[string][]models.Finding, ids ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
		if len(got[id]) == 0 {
			t.Errorf("expected %s, got %v", id, keys(got))
		}
	}
	for id := range got {
		if !want[id] {
			t.Errorf("unexpected %s: %+v", id, got[id])
		}
	}
}

func keys(m map[string][]models.Finding) []string {
	var k []string
	for id := range m {
		k = append(k, id)
	}
	return k
}

func withStandard(addr common.Address, std string) func(*interfaces.AnalysisContext) {
	return func(ac *interfaces.AnalysisContext) {
		ac.Contracts[addr] = &models.ContractInfo{Address: addr.Hex(), IsContract: true, Standards: []string{std}}
		ac.ContractsKnown = true
	}
}

func TestUnlimitedERC20Approval(t *testing.T) {
	data := cd(t, "approve(address,uint256)", spender, core.MaxUint256)

	// Standard unresolved (offline): reported with medium confidence.
	ac := analysis(t, token, data)
	if len(ac.Approvals) != 1 || ac.Approvals[0].Kind != models.ApprovalAmbiguous || !ac.Approvals[0].OwnerIsSender || !ac.Approvals[0].Unlimited {
		t.Fatalf("grants = %+v", ac.Approvals)
	}
	got := run(t, ac)
	only(t, got, "TXS-APPROVAL-001")
	if got["TXS-APPROVAL-001"][0].Confidence != models.ConfidenceMedium {
		t.Fatal("unresolved standard must lower confidence")
	}

	// Resolved ERC-20: high confidence.
	got = run(t, analysis(t, token, data, withStandard(token, "erc20")))
	if got["TXS-APPROVAL-001"][0].Confidence != models.ConfidenceHigh {
		t.Fatal("resolved ERC-20 should be high confidence")
	}
}

func TestFalsePositive_NFTApproveWithHugeTokenID(t *testing.T) {
	// ENS token IDs are keccak hashes: approve(spender, 2^255+x) on an ERC-721
	// is a single-token approval, not an "unlimited allowance".
	id, _ := new(big.Int).SetString("90000000000000000000000000000000000000000000000000000000000000000000000000000", 10)
	ac := analysis(t, nft, cd(t, "approve(address,uint256)", spender, id), withStandard(nft, "erc721"))
	if ac.Approvals[0].Kind != models.ApprovalNFTToken || ac.Approvals[0].TokenID == "" {
		t.Fatalf("grant = %+v", ac.Approvals[0])
	}
	got := run(t, ac)
	only(t, got, "TXS-APPROVAL-008")
	if f := got["TXS-APPROVAL-008"][0]; f.Title != "Permission to take an NFT" || f.Severity != models.SeverityMedium {
		t.Fatalf("%+v", f)
	}
	// OpenSea's contract is how an NFT is sold.
	conduit := common.HexToAddress("0x1E0049783F008A0085193E00003D00cd54003c71")
	only(t, run(t, analysis(t, nft, cd(t, "approve(address,uint256)", conduit, id), withStandard(nft, "erc721"))))
}

func TestFalsePositive_Revocations(t *testing.T) {
	for name, data := range map[string][]byte{
		"erc20 approve 0":         cd(t, "approve(address,uint256)", spender, big.NewInt(0)),
		"setApprovalForAll false": cd(t, "setApprovalForAll(address,bool)", spender, false),
	} {
		ac := analysis(t, token, data)
		if len(ac.Approvals) != 1 || !ac.Approvals[0].Revocation {
			t.Fatalf("%s: grants = %+v", name, ac.Approvals)
		}
		only(t, run(t, ac))
	}
}

func TestFalsePositive_ExactAmountApproval(t *testing.T) {
	only(t, run(t, analysis(t, token, cd(t, "approve(address,uint256)", spender, big.NewInt(1_000_000)), withStandard(token, "erc20"))))
}

// 2^64-1 USDC base units is 18 trillion USDC, far more than exist. It is not
// the unlimited sentinel, but it has the same effect.
func TestAllowanceOfMoreThanExists(t *testing.T) {
	supply := big.NewInt(46_000_000_000_000_000)
	withSupply := func(s *big.Int) func(*interfaces.AnalysisContext) {
		return func(ac *interfaces.AnalysisContext) { ac.TokenSupply = map[common.Address]*big.Int{token: s} }
	}
	approve := func(amount *big.Int, mutate ...func(*interfaces.AnalysisContext)) map[string][]models.Finding {
		return run(t, analysis(t, token, cd(t, "approve(address,uint256)", spender, amount), mutate...))
	}
	erc20 := withStandard(token, "erc20")
	maxUint64 := new(big.Int).SetUint64(math.MaxUint64)

	for name, amount := range map[string]*big.Int{"more than exist": maxUint64, "exactly all": supply, "above 2^128 too": new(big.Int).Lsh(big.NewInt(1), 200)} {
		got := approve(amount, erc20, withSupply(supply))
		only(t, got, "TXS-APPROVAL-002")
		f := got["TXS-APPROVAL-002"][0]
		if f.Confidence != models.ConfidenceHigh || f.Source != models.SourceFact || !strings.Contains(f.Description, "Only "+supply.String()+" exist") {
			t.Errorf("%s: %+v", name, f)
		}
	}

	only(t, approve(new(big.Int).Sub(supply, big.NewInt(1)), erc20, withSupply(supply))) // large, but limited
	only(t, approve(maxUint64, erc20))                                                   // supply not known
	only(t, approve(maxUint64, erc20, withSupply(new(big.Int))))                         // a supply of 0 says nothing
	only(t, approve(maxUint64, withSupply(big.NewInt(10_000))))                          // could be an NFT's ID
	only(t, approve(core.MaxUint256, erc20, withSupply(supply)), "TXS-APPROVAL-001")     // reported once, as unlimited
}

func TestVeryLargeAllowance(t *testing.T) {
	amt := new(big.Int).Lsh(big.NewInt(1), 200)
	got := run(t, analysis(t, token, cd(t, "approve(address,uint256)", spender, amt), withStandard(token, "erc20")))
	only(t, got, "TXS-APPROVAL-002")
	if got["TXS-APPROVAL-002"][0].Source != models.SourceHeuristic {
		t.Fatal("threshold-based finding must be labeled heuristic")
	}
}

func TestOperatorApproval(t *testing.T) {
	got := run(t, analysis(t, nft, cd(t, "setApprovalForAll(address,bool)", spender, true)))
	only(t, got, "TXS-APPROVAL-003")
	if got["TXS-APPROVAL-003"][0].Severity != models.SeverityHigh {
		t.Fatal("severity")
	}
}

func TestIntermediaryApprovalNotScored(t *testing.T) {
	type call struct {
		Target   common.Address
		CallData []byte
	}
	data := cd(t, "aggregate((address target, bytes callData)[] calls)", []call{{token, cd(t, "approve(address,uint256)", spender, core.MaxUint256)}})
	ac := analysis(t, multicall, data)
	if len(ac.Approvals) != 1 || ac.Approvals[0].Owner != multicall.Hex() || ac.Approvals[0].OwnerIsSender {
		t.Fatalf("owner must be the Multicall3 contract: %+v", ac.Approvals)
	}
	only(t, run(t, ac))
}

func TestSelfMulticallApprovalIsSenders(t *testing.T) {
	data := cd(t, "multicall(bytes[])", [][]byte{cd(t, "approve(address,uint256)", spender, core.MaxUint256)})
	ac := analysis(t, token, data)
	if len(ac.Approvals) != 1 || !ac.Approvals[0].OwnerIsSender || ac.Approvals[0].Token != token.Hex() {
		t.Fatalf("%+v", ac.Approvals)
	}
	only(t, run(t, ac), "TXS-APPROVAL-001")
}

func TestSafeApprovalCountsAsSenders(t *testing.T) {
	inner := cd(t, "approve(address,uint256)", spender, core.MaxUint256)
	data := cd(t, "execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)",
		token, big.NewInt(0), inner, uint8(0), big.NewInt(0), big.NewInt(0), big.NewInt(0), common.Address{}, common.Address{}, make([]byte, 65))
	ac := analysis(t, safe, data)
	if len(ac.Approvals) != 1 || ac.Approvals[0].Owner != safe.Hex() {
		t.Fatalf("%+v", ac.Approvals)
	}
	only(t, run(t, ac), "TXS-APPROVAL-001")
}

func TestPermit2ApproveUnlimitedLongExpiry(t *testing.T) {
	far := big.NewInt(1_700_000_000 + 365*24*3600)
	got := run(t, analysis(t, permit2, cd(t, "approve(address,address,uint160,uint48)", token, spender, core.MaxUint160, far)))
	only(t, got, "TXS-APPROVAL-001", "TXS-APPROVAL-007")

	// Short expiry and bounded amount: nothing to report.
	soon := big.NewInt(1_700_000_000 + 3600)
	only(t, run(t, analysis(t, permit2, cd(t, "approve(address,address,uint160,uint48)", token, spender, big.NewInt(5), soon))))
}

type details struct {
	Token      common.Address
	Amount     *big.Int
	Expiration *big.Int
	Nonce      *big.Int
}

func TestPermit2SignedBatch(t *testing.T) {
	type batch struct {
		Details     []details
		Spender     common.Address
		SigDeadline *big.Int
	}
	other := common.HexToAddress("0x6B175474E89094C44Da98b954EedeAC495271d0F")
	data := cd(t, "permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce)[] details, address spender, uint256 sigDeadline) permitBatch, bytes signature)",
		user, batch{[]details{{token, core.MaxUint160, big.NewInt(1), big.NewInt(0)}, {other, big.NewInt(10), big.NewInt(1), big.NewInt(0)}}, spender, big.NewInt(1)}, make([]byte, 65))
	ac := analysis(t, permit2, data)
	if len(ac.Approvals) != 2 || !ac.Approvals[0].Signed || ac.Approvals[1].Token != other.Hex() || !ac.Approvals[0].Unlimited {
		t.Fatalf("%+v", ac.Approvals)
	}
	only(t, run(t, ac), "TXS-APPROVAL-001")
}

func TestUniversalRouterPermit2Permit(t *testing.T) {
	type single struct {
		Details     details
		Spender     common.Address
		SigDeadline *big.Int
	}
	permit := args(t, "f(((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline) permitSingle, bytes signature)",
		single{details{token, core.MaxUint160, big.NewInt(1_800_000_000), big.NewInt(0)}, router, big.NewInt(1)}, make([]byte, 65))
	data := cd(t, "execute(bytes commands, bytes[] inputs)", []byte{0x0a}, [][]byte{permit})
	ac := analysis(t, router, data)
	if len(ac.Approvals) != 1 || ac.Approvals[0].Owner != user.Hex() || ac.Approvals[0].Kind != models.ApprovalPermit2Signed || ac.Approvals[0].Spender != router.Hex() {
		t.Fatalf("%+v", ac.Approvals)
	}
	only(t, run(t, ac), "TXS-APPROVAL-001", "TXS-APPROVAL-007")
}

func TestEIP2612PermitForSomeoneElse(t *testing.T) {
	other := common.HexToAddress("0x7777777777777777777777777777777777777777")
	data := cd(t, "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", other, spender, core.MaxUint256, big.NewInt(1), uint8(27), [32]byte{}, [32]byte{})
	ac := analysis(t, token, data)
	if ac.Approvals[0].OwnerIsSender || !ac.Approvals[0].Signed {
		t.Fatalf("%+v", ac.Approvals)
	}
	// Relaying another account's permit does not expose the sender's assets.
	only(t, run(t, ac))
}

func TestDAIPermitAllowed(t *testing.T) {
	data := cd(t, "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)", user, spender, big.NewInt(0), big.NewInt(0), true, uint8(27), [32]byte{}, [32]byte{})
	ac := analysis(t, token, data)
	if !ac.Approvals[0].Unlimited || ac.Approvals[0].Expiration != nil {
		t.Fatalf("%+v", ac.Approvals[0])
	}
	only(t, run(t, ac), "TXS-APPROVAL-001")
}

func TestEOASpender(t *testing.T) {
	data := cd(t, "approve(address,uint256)", spender, big.NewInt(5))
	eoa := func(ac *interfaces.AnalysisContext) {
		ac.Contracts[spender] = &models.ContractInfo{Address: spender.Hex(), IsContract: false, AtBlock: 100}
		ac.ContractsKnown = true
	}
	only(t, run(t, analysis(t, token, data, eoa)), "TXS-APPROVAL-004")
	// Without chain facts, stay silent.
	only(t, run(t, analysis(t, token, data)))
}

func TestFlaggedAndUnknownSpender(t *testing.T) {
	data := cd(t, "approve(address,uint256)", spender, big.NewInt(5))
	blocked := func(ac *interfaces.AnalysisContext) {
		ac.ReputationSources = []string{"list:team"}
		ac.Reputation[spender] = []models.ReputationRecord{{Address: spender.Hex(), Status: models.ReputationBlocked, Source: "list:team", SourceKind: models.ReputationSourceList, Confidence: models.ConfidenceHigh}}
	}
	got := run(t, analysis(t, token, data, blocked))
	only(t, got, "TXS-APPROVAL-005")
	f := got["TXS-APPROVAL-005"][0]
	if f.Severity != models.SeverityCritical || f.Source != models.SourceFact || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("%+v", f)
	}

	suspicious := func(ac *interfaces.AnalysisContext) {
		ac.ReputationSources = []string{"provider:x"}
		ac.Reputation[spender] = []models.ReputationRecord{{Status: models.ReputationSuspicious, Source: "provider:x", SourceKind: models.ReputationSourceExternal, Confidence: models.ConfidenceMedium}}
	}
	f = run(t, analysis(t, token, data, suspicious))["TXS-APPROVAL-005"][0]
	if f.Severity != models.SeverityHigh || f.Source != models.SourceExternal || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("%+v", f)
	}

	// Operator allowlist overrides external opinion.
	allowed := func(ac *interfaces.AnalysisContext) {
		suspicious(ac)
		ac.Reputation[spender] = append(ac.Reputation[spender], models.ReputationRecord{Status: models.ReputationAllowed, Source: "list:team", SourceKind: models.ReputationSourceList})
	}
	only(t, run(t, analysis(t, token, data, allowed)))

	unknown := func(ac *interfaces.AnalysisContext) { ac.ReputationSources = []string{"list:team"} }
	only(t, run(t, analysis(t, token, data, unknown)), "TXS-APPROVAL-006")
}

func holding(amount int64) func(*interfaces.AnalysisContext) {
	return func(ac *interfaces.AnalysisContext) {
		ac.TokenBalance = map[interfaces.Holding]*big.Int{{Owner: user, Token: token}: big.NewInt(amount)}
	}
}

func TestWholeBalancePermission(t *testing.T) {
	erc20 := withStandard(token, "erc20")
	approve := func(to common.Address, amount int64) []byte {
		return cd(t, "approve(address,uint256)", to, big.NewInt(amount))
	}
	for name, c := range map[string]struct {
		amount, balance int64
		want            bool
	}{
		"exactly everything":    {1000, 1000, true},
		"more than everything":  {5000, 1000, true},
		"a little less":         {900, 1000, true},
		"most, but not all":     {899, 1000, false},
		"an empty wallet":       {1000, 0, false},
		"a small part of a lot": {1000, 1_000_000, false},
		"nothing, a revocation": {0, 1000, false},
	} {
		got := run(t, analysis(t, token, approve(spender, c.amount), erc20, holding(c.balance)))
		if fired := len(got["TXS-APPROVAL-008"]) > 0; fired != c.want {
			t.Errorf("%s: fired = %v", name, fired)
		}
	}
	// The balance could not be read, or the number may be an NFT's ID.
	only(t, run(t, analysis(t, token, approve(spender, 1000), erc20)))
	only(t, run(t, analysis(t, token, approve(spender, 1000), holding(1000))))
	// Well-known applications ask for it when you sell everything.
	only(t, run(t, analysis(t, token, approve(router, 1000), erc20, holding(1000))))
}

func TestWellKnownSpenders(t *testing.T) {
	severity := func(to common.Address, m ...func(*interfaces.AnalysisContext)) models.Severity {
		t.Helper()
		got := run(t, analysis(t, token, cd(t, "approve(address,uint256)", to, core.MaxUint256), append(m, withStandard(token, "erc20"))...))
		if len(got["TXS-APPROVAL-001"]) != 1 {
			t.Fatalf("got %v", keys(got))
		}
		return got["TXS-APPROVAL-001"][0].Severity
	}
	listed := func(ac *interfaces.AnalysisContext) {
		ac.Reputation[permit2] = []models.ReputationRecord{{Address: permit2.Hex(), Status: models.ReputationBlocked, Source: "test"}}
	}
	elsewhere := func(ac *interfaces.AnalysisContext) { ac.Tx.ChainID = 56 }
	oneInch := common.HexToAddress("0x111111125421cA6dc452d289314280a0f8842A65")
	if s := severity(permit2); s != models.SeverityLow {
		t.Errorf("Permit2: %s", s)
	}
	if s := severity(spender); s != models.SeverityMedium {
		t.Errorf("a stranger: %s", s)
	}
	if s := severity(permit2, listed); s != models.SeverityMedium {
		t.Errorf("a blocklist entry must win: %s", s)
	}
	if s := severity(permit2, elsewhere); s != models.SeverityMedium {
		t.Errorf("another network: %s", s)
	}
	if s := severity(oneInch); s != models.SeverityMedium {
		t.Errorf("1inch also takes tokens by signed order: %s", s)
	}
}
