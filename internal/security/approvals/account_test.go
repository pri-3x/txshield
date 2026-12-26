package approvals

import (
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Multicall3 carries out any call for anyone, so whoever comes first can spend
// what it may spend. People lost about $36,000 like this in August 2025.
func TestPermissionThatAnyoneCanUse(t *testing.T) {
	multicall3 := common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")
	for name, c := range map[string]struct {
		data []byte
		want bool
	}{
		"Multicall3":       {cd(t, "approve(address,uint256)", multicall3, big.NewInt(1000)), true},
		"all NFTs":         {cd(t, "setApprovalForAll(address,bool)", multicall3, true), true},
		"taking it back":   {cd(t, "approve(address,uint256)", multicall3, new(big.Int)), false},
		"another contract": {cd(t, "approve(address,uint256)", spender, big.NewInt(1000)), false},
	} {
		f := run(t, analysis(t, token, c.data, is(true, multicall3, spender)))["TXS-APPROVAL-010"]
		if c.want != (len(f) == 1) || c.want && f[0].Severity != models.SeverityHigh {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// EIP-7702 lets one signature put a contract's code into a personal account.
func TestAccountHandedToAContract(t *testing.T) {
	metamask := common.HexToAddress("0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B")
	thief := common.HexToAddress("0x072c2673AdE3632594337A98A473D32a17505fDB")
	for name, c := range map[string]struct {
		chain    int64
		delegate common.Address
		want     models.Severity
		says     string
	}{
		"an unknown contract":   {1, spender, models.SeverityHigh, spender.Hex()},
		"on every network":      {0, spender, models.SeverityHigh, "every network"},
		"a known thief":         {1, thief, models.SeverityCritical, thief.Hex()},
		"the wallet's own code": {1, metamask, models.SeverityLow, "MetaMask"},
		"taking it back":        {1, common.Address{}, 0, ""},
		"for another network":   {10, spender, models.SeverityHigh, "network 10"},
	} {
		ac := analysis(t, token, nil, func(ac *interfaces.AnalysisContext) {
			ac.Tx.Authorizations = []models.Authorization{{ChainID: big.NewInt(c.chain), Delegate: c.delegate}}
		})
		f := run(t, ac)["TXS-APPROVAL-011"]
		if c.want == 0 {
			if len(f) != 0 {
				t.Errorf("%s: %+v", name, f)
			}
			continue
		}
		if len(f) != 1 || f[0].Severity != c.want || !strings.Contains(f[0].Description, c.says) {
			t.Errorf("%s: %+v, want %s with %q", name, f, c.want, c.says)
		}
	}
}

// An authorization is not undone when the transaction that carries it fails.
func TestAccountHandedOverByAFailingTransaction(t *testing.T) {
	f := run(t, analysis(t, token, nil, func(ac *interfaces.AnalysisContext) {
		ac.Tx.Authorizations = []models.Authorization{{ChainID: big.NewInt(1), Delegate: spender}}
		ac.Simulation = &models.SimulationResult{Status: models.SimReverted}
	}))["TXS-APPROVAL-011"]
	if len(f) != 1 || f[0].Severity != models.SeverityHigh || !strings.Contains(f[0].Description, "even though the transaction itself would fail") {
		t.Errorf("%+v", f)
	}
}

// The same permission has another name in every application.
func TestPermissionsToActInOtherApplications(t *testing.T) {
	one, yes := big.NewInt(1), true
	var prefix [19]byte
	copy(prefix[:], user[:19])
	for sig, args := range map[string][]any{
		"setRelayerApproval(address,address,bool)": {user, spender, yes},
		"setAccountOperator(address,address,bool)": {user, spender, yes},
		"setOperator(bytes19,address,uint256)":     {prefix, spender, one},
		"setUserPositionManager(address,bool)":     {spender, yes},
		"approve(address,bool)":                    {spender, yes},
		"hope(address)":                            {spender},
		"cdpAllow(uint256,address,uint256)":        {one, spender, one},
		"urnAllow(address,uint256)":                {spender, one},
		"give(uint256,address)":                    {one, spender},
		"authorizeOperator(address)":               {spender},
	} {
		got := run(t, analysis(t, safe, cd(t, sig, args...), is(false, spender)))
		if f := got["TXS-APPROVAL-009"]; len(f) != 1 || f[0].Severity != models.SeverityHigh || !strings.Contains(f[0].Description, spender.Hex()) {
			t.Errorf("%s: %+v", sig, f)
		}
	}
	for sig, args := range map[string][]any{
		"setRelayerApproval(address,address,bool)": {user, spender, false},
		"setAccountOperator(address,address,bool)": {user, spender, false},
		"setOperator(bytes19,address,uint256)":     {prefix, spender, new(big.Int)},
		"approve(address,bool)":                    {spender, false},
		"cdpAllow(uint256,address,uint256)":        {one, spender, new(big.Int)},
	} {
		only(t, run(t, analysis(t, safe, cd(t, sig, args...), is(false, spender))))
	}
}

// approveAndCall grants the permission and uses it in one step.
func TestApproveAndCall(t *testing.T) {
	huge := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	for _, data := range [][]byte{
		cd(t, "approveAndCall(address,uint256,bytes)", spender, huge, []byte{1}),
		cd(t, "approveAndCall(address,uint256)", spender, huge),
	} {
		ac := analysis(t, token, data, is(true, spender))
		if len(ac.Approvals) != 1 || ac.Approvals[0].Spender != spender.Hex() {
			t.Fatalf("%+v", ac.Approvals)
		}
		if got := run(t, ac); len(got["TXS-APPROVAL-001"]) != 1 {
			t.Errorf("%v", keys(got))
		}
	}
}
