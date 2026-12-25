package approvals

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// is says whether an address is a contract or a personal account.
func is(contract bool, addrs ...common.Address) func(*interfaces.AnalysisContext) {
	return func(ac *interfaces.AnalysisContext) {
		ac.ContractsKnown = true
		for _, a := range addrs {
			ac.Contracts[a] = &models.ContractInfo{Address: a.Hex(), IsContract: contract}
		}
	}
}

func TestPermissionToActForTheAccount(t *testing.T) {
	app := safe
	morpho := common.HexToAddress("0x38B0c12Ab81976E9417d4EbFe2A34DB6Df22E6AD")
	one, none := big.NewInt(1), new(big.Int)
	for name, c := range map[string]struct {
		data []byte
		m    func(*interfaces.AnalysisContext)
		want models.Severity // 0: no finding
	}{
		"an unknown contract":    {cd(t, "setAuthorization(address,bool)", spender, true), is(true, spender), models.SeverityMedium},
		"nothing known about it": {cd(t, "setAuthorization(address,bool)", spender, true), func(*interfaces.AnalysisContext) {}, models.SeverityMedium},
		"a personal account":     {cd(t, "setOperator(address,bool)", spender, true), is(false, spender), models.SeverityHigh},
		"Compound":               {cd(t, "allow(address,bool)", spender, true), is(false, spender), models.SeverityHigh},
		"borrowing":              {cd(t, "approveDelegation(address,uint256)", spender, one), is(false, spender), models.SeverityHigh},
		"Morpho's own helper":    {cd(t, "setAuthorization(address,bool)", morpho, true), is(true, morpho), models.SeverityLow},
		"taking it back":         {cd(t, "setAuthorization(address,bool)", spender, false), is(false, spender), 0},
		"no more borrowing":      {cd(t, "approveDelegation(address,uint256)", spender, none), is(false, spender), 0},
		"yourself":               {cd(t, "setOperator(address,bool)", user, true), is(false, user), 0},
	} {
		got := run(t, analysis(t, app, c.data, c.m))
		if c.want == 0 {
			only(t, got)
			continue
		}
		only(t, got, "TXS-APPROVAL-009")
		if f := got["TXS-APPROVAL-009"]; len(f) != 1 || f[0].Severity != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestSignedPermissionToAct(t *testing.T) {
	signed := func(c interfaces.Control, m ...func(*interfaces.AnalysisContext)) map[string][]models.Finding {
		ac := analysis(t, safe, nil, m...)
		ac.Signature = &interfaces.SignatureFacts{Control: &c}
		return run(t, ac)
	}
	c := interfaces.Control{Contract: safe, Owner: user, Delegate: spender, Power: PowerAct}
	if f := signed(c, is(false, spender))["TXS-APPROVAL-009"]; len(f) != 1 || f[0].Severity != models.SeverityHigh {
		t.Errorf("a personal account: %+v", f)
	}
	c.Limited = true
	if f := signed(c, is(false, spender))["TXS-APPROVAL-009"]; len(f) != 1 || f[0].Severity != models.SeverityMedium {
		t.Errorf("with limits: %+v", f)
	}
	c.Owner = token
	only(t, signed(c))
}

func TestCheapPunkOffers(t *testing.T) {
	punks := common.HexToAddress("0xb47e3cd837dDF8e4c57F05d70Ab865de6e193BBB")
	id, one, ten := big.NewInt(7), big.NewInt(1), new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18))
	to := "offerPunkForSaleToAddress(uint256,uint256,address)"
	for name, c := range map[string]struct {
		data []byte
		m    func(*interfaces.AnalysisContext)
		want models.Severity
	}{
		"to anyone for a wei":   {cd(t, "offerPunkForSale(uint256,uint256)", id, one), is(true, punks), models.SeverityHigh},
		"to an account for one": {cd(t, to, id, one, spender), is(false, spender), models.SeverityHigh},
		"to a contract for one": {cd(t, to, id, one, spender), is(true, spender), models.SeverityMedium},
		"for a real price":      {cd(t, "offerPunkForSale(uint256,uint256)", id, ten), is(true, punks), 0},
	} {
		got := run(t, analysis(t, punks, c.data, c.m))["TXS-APPROVAL-009"]
		if c.want == 0 {
			if len(got) != 0 {
				t.Errorf("%s: %+v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
}

// Some tokens have a second approve without an amount.
func TestApproveWithoutAmount(t *testing.T) {
	ac := analysis(t, token, cd(t, "approve(address)", spender))
	if len(ac.Approvals) != 1 || !ac.Approvals[0].Unlimited || ac.Approvals[0].Spender != spender.Hex() {
		t.Fatalf("grants = %+v", ac.Approvals)
	}
	only(t, run(t, ac), "TXS-APPROVAL-001")
}
