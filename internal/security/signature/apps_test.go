package signature

import (
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

const thief = "0x9999999999999999999999999999999999999999"

func hyperliquid(t *testing.T, kind, fields, origin string, msg map[string]any) *Interpretation {
	t.Helper()
	in := input(payload(t, "HyperliquidTransaction:"+kind, types("HyperliquidTransaction:"+kind+"("+fields+")"),
		map[string]any{"name": "HyperliquidSignTransaction", "version": "1", "chainId": 1, "verifyingContract": zero}, msg))
	in.Origin = origin
	return interpret(t, in)
}

// A fake Hyperliquid advertisement cost one person $550,000 in August 2026.
func TestHyperliquidMessages(t *testing.T) {
	const send = "string hyperliquidChain,string destination,string amount,uint64 time"
	const spot = "string hyperliquidChain,string destination,string token,string amount,uint64 time"
	const agent = "string hyperliquidChain,address agentAddress,string agentName,uint64 nonce"
	to := func(who string) map[string]any {
		return map[string]any{"hyperliquidChain": "Mainnet", "destination": who, "amount": "50000", "time": 1}
	}
	coin := to(thief)
	coin["token"] = "HYPE:0x0d01dc56dcaaca66ad901c959b4011ec"
	helper := map[string]any{"hyperliquidChain": "Mainnet", "agentAddress": thief, "agentName": "x", "nonce": 1}
	multi := map[string]any{"hyperliquidChain": "Mainnet", "signers": `{"authorizedUsers":["` + thief + `"],"threshold":1}`, "nonce": 1}
	for name, c := range map[string]struct {
		kind, fields, origin string
		msg                  map[string]any
		want                 models.Severity
		says                 string
	}{
		"money to a stranger":         {"UsdSend", send, "", to(thief), models.SeverityMedium, "50000 USDC"},
		"coins to a stranger":         {"SpotSend", spot, "", coin, models.SeverityMedium, "50000 HYPE"},
		"withdrawal to a stranger":    {"Withdraw", send, "", to(thief), models.SeverityMedium, thief},
		"asked for by another site":   {"UsdSend", send, "https://hyperliquid.xyz.evil.example", to(thief), models.SeverityMedium, "not a site of Hyperliquid"},
		"asked for by the exchange":   {"UsdSend", send, "https://app.hyperliquid.xyz", to(thief), models.SeverityLow, thief},
		"withdrawal to myself":        {"Withdraw", send, "", to(signer), 0, ""},
		"a trading key for a thief":   {"ApproveAgent", agent, "https://evil.example", helper, models.SeverityMedium, "trade with everything"},
		"the exchange's own key":      {"ApproveAgent", agent, "https://app.hyperliquid.xyz", helper, models.SeverityLow, ""},
		"the whole account":           {"ConvertToMultiSigUser", "string hyperliquidChain,string signers,uint64 nonce", "", multi, models.SeverityCritical, thief},
		"the account, on their site":  {"ConvertToMultiSigUser", "string hyperliquidChain,string signers,uint64 nonce", "https://app.hyperliquid.xyz", multi, models.SeverityCritical, thief},
		"a fee for a trading service": {"ApproveBuilderFee", "string hyperliquidChain,string maxFeeRate,address builder,uint64 nonce", "", map[string]any{"hyperliquidChain": "Mainnet", "maxFeeRate": "0.1%", "builder": thief, "nonce": 1}, models.SeverityLow, "0.1%"},
	} {
		m := hyperliquid(t, c.kind, c.fields, c.origin, c.msg)
		if m.Facts.Summary.Standard != "hyperliquid" {
			t.Errorf("%s: not recognized: %+v", name, m.Facts.Summary)
		}
		f := judge(t, m)["TXS-SIGN-011"]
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
	// A message type that TxShield has never seen is not passed over in silence.
	odd := hyperliquid(t, "ApproveEverything", "string hyperliquidChain,uint64 nonce", "", map[string]any{"hyperliquidChain": "Mainnet", "nonce": 1})
	if odd.Facts.Summary.Kind != models.SignatureUnknownTyped || len(judge(t, odd)["TXS-SIGN-009"]) != 1 {
		t.Errorf("unknown kind: %+v", odd.Facts.Summary)
	}
}

func TestPolymarketLogin(t *testing.T) {
	for origin, stopped := range map[string]bool{"https://polymarket.com": false, "https://polymarket.com.evil.example": true, "https://claim-poly.example": true, "": false} {
		in := input(payload(t, "ClobAuth", types(typeClobAuth), map[string]any{"name": "ClobAuthDomain", "version": "1", "chainId": 1, "verifyingContract": zero},
			map[string]any{"address": signer, "timestamp": "1", "nonce": 0, "message": "This message attests that I control the given wallet"}))
		in.Origin = origin
		m := interpret(t, in)
		if m.Facts.Summary.Kind != models.SignatureSignIn {
			t.Fatalf("%+v", m.Facts.Summary)
		}
		if f := judge(t, m)["TXS-SIGN-006"]; (len(f) == 1) != stopped || stopped && f[0].Severity < models.SeverityHigh {
			t.Errorf("%s: %+v", origin, f)
		}
	}
}

// Sites that sign people in with their own text, without the standard form.
func TestOldStyleLogins(t *testing.T) {
	const opensea = "Welcome to OpenSea!\n\nClick to sign in and accept the OpenSea Terms of Service: https://opensea.io/tos\n\nThis request will not trigger a blockchain transaction."
	for name, c := range map[string]struct {
		msg, origin string
		fires       bool
	}{
		"on another site":      {opensea, "https://free-mint.example", true},
		"on OpenSea":           {opensea, "https://opensea.io", false},
		"on a part of OpenSea": {opensea, "https://pro.opensea.io", false},
		"only the name":        {"Sign in to Blur with this wallet", "https://evil.example", true},
		"site not known":       {opensea, "", false},
		"the site's own words": {"Log in to my.example.com", "https://my.example.com", false},
		"a site I do not know": {"Please sign in", "https://evil.example", false},
		"a link, but no login": {"I read the article on example.com", "https://other.example", false},
	} {
		f := judge(t, interpret(t, personal(c.msg, c.origin)))["TXS-SIGN-006"]
		if (len(f) == 1) != c.fires || c.fires && f[0].Severity != models.SeverityMedium {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// uniswapX builds an order for UniswapX: a Permit2 transfer whose extra terms
// say what is paid for the tokens.
func uniswapX(t *testing.T, outputs ...any) *Interpretation {
	t.Helper()
	return interpret(t, input(payload(t, "PermitWitnessTransferFrom", types(
		"PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,ExclusiveDutchOrder witness)",
		"ExclusiveDutchOrder(address reactor,DutchOutput[] outputs)", "DutchOutput(address token,uint256 startAmount,uint256 endAmount,address recipient)", pTokens),
		domain(permit2), map[string]any{
			"permitted": map[string]any{"token": token, "amount": "900000000"}, "spender": spender, "nonce": 1, "deadline": 1800000000,
			"witness": map[string]any{"reactor": spender, "outputs": outputs},
		})))
}

func TestUniswapXOrders(t *testing.T) {
	out := func(tok, start, end, to string) map[string]any {
		return map[string]any{"token": tok, "startAmount": start, "endAmount": end, "recipient": to}
	}
	const fair, tenth = "450000000000000000", "45000000000000000"
	for name, c := range map[string]struct {
		outputs []any
		want    string // rule that must fire, "" for none of the two
	}{
		"fair":                    {[]any{out(weth, fair, fair, signer)}, ""},
		"paid in ETH":             {[]any{out(zero, fair, fair, signer)}, ""},
		"with a small fee":        {[]any{out(weth, fair, fair, signer), out(weth, "1000000000000000", "1000000000000000", thief)}, ""},
		"everything to the thief": {[]any{out(weth, fair, fair, thief)}, "TXS-SIGN-003"},
		"one unit":                {[]any{out(weth, "1", "1", signer)}, "TXS-SIGN-003"},
		"falls to a tenth":        {[]any{out(weth, fair, tenth, signer)}, "TXS-SIGN-010"},
	} {
		m := uniswapX(t, c.outputs...)
		if m.Facts.Summary.Standard != "uniswapx" {
			t.Errorf("%s: %+v", name, m.Facts.Summary)
		}
		got := judgeWith(t, m, market)
		for _, id := range []string{"TXS-SIGN-003", "TXS-SIGN-010"} {
			if (len(got[id]) > 0) != (id == c.want) {
				t.Errorf("%s: %s = %+v", name, id, got[id])
			}
		}
	}
}

// Extra terms protect the signer only if the contract that gets the tokens
// checks them.
func TestExtraTermsNeedAContractThatEnforcesThem(t *testing.T) {
	msg := input(payload(t, "PermitWitnessTransferFrom", types("PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Terms witness)",
		"Terms(uint256 minOut)", pTokens), domain(permit2),
		map[string]any{"permitted": map[string]any{"token": token, "amount": "5000000"}, "spender": spender, "nonce": 1, "deadline": 1800000000, "witness": map[string]any{"minOut": "1"}}))
	yes, no := true, false
	for name, c := range map[string]struct {
		info *models.ContractInfo
		want models.Severity
	}{
		"nothing known":         {nil, models.SeverityMedium},
		"no published source":   {&models.ContractInfo{IsContract: true, Verified: &no}, models.SeverityMedium},
		"published source code": {&models.ContractInfo{IsContract: true, Verified: &yes}, models.SeverityLow},
		"a personal account":    {&models.ContractInfo{Verified: &yes}, models.SeverityMedium},
	} {
		got := judgeWith(t, interpret(t, msg), func(ac *interfaces.AnalysisContext) {
			ac.Contracts = map[common.Address]*models.ContractInfo{common.HexToAddress(spender): c.info}
		})
		if f := got["TXS-SIGN-002"]; len(f) == 0 || f[0].Severity != c.want {
			t.Errorf("%s: %+v", name, f)
		}
	}
}
