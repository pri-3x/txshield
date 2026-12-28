package signature

import (
	"context"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/decoder"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

const (
	weth     = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
	nftToken = "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D" //nolint:gosec // public token address, not a credential
	zero     = "0x0000000000000000000000000000000000000000"
	eth      = "000000000000000000"
)

// market prices USDC at 1/2000 ETH, and gives the signer 1000 USDC and 1 WETH.
func market(ac *interfaces.AnalysisContext) {
	one := big.NewInt(1)
	ac.Prices = map[common.Address]interfaces.TokenPrice{
		common.HexToAddress(weth):  {Wei: one, Units: one},
		common.HexToAddress(token): {Wei: big.NewInt(500_000_000), Units: one, Depth: new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18))},
	}
	ac.TokenBalance = map[interfaces.Holding]*big.Int{
		{Owner: common.HexToAddress(signer), Token: common.HexToAddress(token)}: big.NewInt(1_000_000_000),
		{Owner: common.HexToAddress(signer), Token: common.HexToAddress(weth)}:  big.NewInt(1e18),
	}
}

// judgeWith runs the signature rules with facts from the chain.
func judgeWith(t *testing.T, m *Interpretation, facts func(*interfaces.AnalysisContext)) map[string][]models.Finding {
	t.Helper()
	ac := &interfaces.AnalysisContext{Tx: &models.Transaction{ChainID: m.ChainID, From: m.From, To: m.VerifyingContract}, Decoded: m.Decoded, Approvals: m.Approvals, Signature: &m.Facts,
		ContractsKnown: true, Contracts: map[common.Address]*models.ContractInfo{common.HexToAddress(spender): {IsContract: true}}}
	facts(ac)
	out := map[string][]models.Finding{}
	for _, r := range Rules() {
		fs, err := r.Evaluate(context.Background(), ac)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			out[f.RuleID] = append(out[f.RuleID], f)
		}
	}
	return out
}

func seaport(t *testing.T, offer, consideration []any) *Interpretation {
	t.Helper()
	o := order(0, signer)
	o["offer"], o["consideration"] = offer, consideration
	return interpret(t, input(payload(t, "OrderComponents", orderTypes(), domain(spender), o)))
}

func give(itemType int, tok string, amount any) map[string]any {
	return map[string]any{"itemType": itemType, "token": tok, "identifierOrCriteria": "7", "startAmount": amount, "endAmount": amount}
}

func pay(itemType int, tok string, amount any, to string) map[string]any {
	i := give(itemType, tok, amount)
	i["recipient"] = to
	return i
}

func TestOrderPrices(t *testing.T) {
	ape := []any{give(2, nftToken, "1")}
	for name, c := range map[string]struct {
		m    *Interpretation
		want models.Severity // 0: no finding
	}{
		"a fair listing with a fee":        {seaport(t, ape, []any{pay(0, zero, "9"+eth, signer), pay(0, zero, "1"+eth, spender)}), 0},
		"most of the price to someone":     {seaport(t, ape, []any{pay(0, zero, "10000000000000000", signer), pay(0, zero, "10"+eth, spender)}), models.SeverityHigh},
		"the same in two currencies":       {seaport(t, ape, []any{pay(0, zero, "10000000000000000", signer), pay(1, weth, "10"+eth, spender)}), models.SeverityHigh},
		"an NFT for 0.000002 ETH":          {seaport(t, ape, []any{pay(0, zero, "2000000000000", signer)}), models.SeverityMedium},
		"a cheap NFT for 0.0001 ETH":       {seaport(t, ape, []any{pay(0, zero, "100000000000000", signer)}), 0},
		"1000 USDC for 0.5 WETH":           {seaport(t, []any{give(1, token, "1000000000")}, []any{pay(1, weth, "500000000000000000", signer)}), 0},
		"1000 USDC for 0.01 WETH":          {seaport(t, []any{give(1, token, "1000000000")}, []any{pay(1, weth, "10000000000000000", signer)}), models.SeverityHigh},
		"1000 USDC for an unpriced token":  {seaport(t, []any{give(1, token, "1000000000")}, []any{pay(1, nftToken, "1"+eth, signer)}), 0},
		"a bid with a fee to the market":   {seaport(t, []any{give(1, weth, "500000000000000000")}, []any{pay(2, nftToken, "1", signer), pay(1, weth, "10000000000000000", spender)}), 0},
		"a bid of the whole WETH balance":  {seaport(t, []any{give(1, weth, "950000000000000000")}, []any{pay(2, nftToken, "1", signer)}), models.SeverityMedium},
		"a bid for any NFT of the project": {seaport(t, []any{give(1, weth, "950000000000000000")}, []any{pay(4, nftToken, "1", signer)}), models.SeverityMedium},
	} {
		got := judgeWith(t, c.m, market)
		if c.want == 0 {
			wantRules(t, got)
			continue
		}
		wantRules(t, got, "010")
		if f := got["TXS-SIGN-010"][0]; f.Severity != c.want {
			t.Errorf("%s: severity %s, want %s (%s)", name, f.Severity, c.want, f.Description)
		}
	}
	// Without prices the comparison is left out instead of guessed.
	wantRules(t, judge(t, seaport(t, []any{give(1, token, "1000000000")}, []any{pay(1, weth, "10000000000000000", signer)})))
}

func inch(t *testing.T, receiver, taking, traits string) *Interpretation {
	return interpret(t, input(payload(t, "Order", types(type1inchV6), domain("0x111111125421cA6dc452d289314280a0f8842A65"), map[string]any{
		"salt": "1", "maker": signer, "receiver": receiver, "makerAsset": token, "takerAsset": weth, "makingAmount": "1000000000", "takingAmount": taking, "makerTraits": traits})))
}

func TestLimitOrders(t *testing.T) {
	const (
		fair      = "490000000000000000"
		extension = "904625697166532776746648320380374280103671755200316906558262375061821325312" // 1 << 249
	)
	m := inch(t, zero, fair, "0")
	if s := m.Facts.Summary; s.Kind != models.SignatureMarketplaceOrder || s.Standard != "1inch" || len(m.Facts.Incoming) != 1 || m.Facts.Incoming[0].To != signer {
		t.Fatalf("order = %+v %+v", s, m.Facts.Incoming)
	}
	wantRules(t, judgeWith(t, m, market))
	wantRules(t, judgeWith(t, inch(t, zero, "1", "0"), market), "003")
	wantRules(t, judgeWith(t, inch(t, zero, "10000000000000000", "0"), market), "010")

	stolen := judgeWith(t, inch(t, spender, fair, "0"), market)
	wantRules(t, stolen, "003")
	if f := stolen["TXS-SIGN-003"][0]; f.Severity != models.SeverityCritical || !strings.Contains(f.Description, spender) {
		t.Errorf("proceeds to someone else: %+v", f)
	}
	// 1inch's own fee contract passes the money on; an unknown one may.
	official := inch(t, "0x399740157391a9f1bf4e9921a8834f9bc8f2678e", fair, extension)
	wantRules(t, judgeWith(t, official, market))
	if len(official.Warnings) == 0 {
		t.Error("the report must say that the final recipient is not visible")
	}
	unclear := judgeWith(t, inch(t, spender, fair, extension), market)
	wantRules(t, unclear, "003")
	if f := unclear["TXS-SIGN-003"][0]; f.Severity != models.SeverityMedium {
		t.Errorf("an unknown contract in between: %+v", f)
	}

	zeroEx := map[string]any{"makerToken": token, "takerToken": weth, "makerAmount": "1000000000", "takerAmount": "1", "takerTokenFeeAmount": "0", "maker": signer, "taker": spender,
		"sender": zero, "feeRecipient": zero, "pool": common.Hash{}.Hex(), "expiry": "1900000000", "salt": "1"}
	m = interpret(t, input(payload(t, "LimitOrder", types(type0xLimit), domain(spender), zeroEx)))
	if m.Facts.Summary.ValidUntil == nil {
		t.Error("the expiry is missing")
	}
	wantRules(t, judgeWith(t, m, market), "003")
}

func TestBlurOrders(t *testing.T) {
	order := func(side int, price string, fees ...any) *Interpretation {
		order, fee, _ := strings.Cut(typeBlur, ")")
		return interpret(t, input(payload(t, "Order", types(order+")", fee), domain(spender), map[string]any{
			"trader": signer, "side": side, "matchingPolicy": spender, "collection": nftToken, "tokenId": "1", "amount": "1", "paymentToken": zero, "price": price,
			"listingTime": "1", "expirationTime": "1900000000", "fees": append([]any{}, fees...), "salt": "1", "extraParams": "0x", "nonce": "0"})))
	}
	half := map[string]any{"rate": 500, "recipient": spender}
	m := order(1, "10"+eth, half)
	if len(m.Facts.Incoming) != 1 || m.Facts.Incoming[0].Amount != "9500000000000000000" || m.Facts.Outgoing[0].Asset.Kind != models.AssetERC721 {
		t.Fatalf("listing = %+v %+v", m.Facts.Outgoing, m.Facts.Incoming)
	}
	wantRules(t, judgeWith(t, m, market))
	wantRules(t, judgeWith(t, order(1, "1"), market), "003")
	wantRules(t, judgeWith(t, order(1, "10"+eth, map[string]any{"rate": 9000, "recipient": spender}), market), "010")
	if bid := order(0, "1"+eth); bid.Facts.Outgoing[0].Asset.Kind != models.AssetNative || bid.Facts.Incoming[0].Asset.Kind != models.AssetERC721 {
		t.Fatalf("bid = %+v", bid.Facts)
	}
}

func TestAccountPermissions(t *testing.T) {
	name, caveat, _ := strings.Cut(typeDelegation, ")")
	delegation := func(caveats ...any) *Interpretation {
		return interpret(t, input(payload(t, "Delegation", types(name+")", caveat), domain(spender), map[string]any{
			"delegate": spender, "delegator": signer, "authority": common.Hash{}.Hex(), "caveats": caveats, "salt": "1"})))
	}
	morpho := func(on bool, who string) *Interpretation {
		return interpret(t, input(payload(t, "Authorization", types(typeMorphoAuth), domain(spender), map[string]any{
			"authorizer": who, "authorized": spender, "isAuthorized": on, "nonce": "0", "deadline": "1900000000"})))
	}
	for label, c := range map[string]struct {
		m       *Interpretation
		limited bool
	}{
		"morpho": {morpho(true, signer), false},
		"compound": {interpret(t, input(payload(t, "Authorization", types(typeCompoundAuth), domain(spender), map[string]any{
			"owner": signer, "manager": spender, "isAllowed": true, "nonce": "0", "expiry": "1900000000"}))), false},
		"aave": {interpret(t, input(payload(t, "DelegationWithSig", types(typeAaveCredit), domain(spender), map[string]any{
			"delegatee": spender, "value": maxU256, "nonce": "0", "deadline": "1900000000"}))), false},
		"erc7710":        {delegation(), false},
		"erc7710 limits": {delegation(map[string]any{"enforcer": spender, "terms": "0x01"}), true},
	} {
		k := c.m.Facts.Control
		if c.m.Facts.Summary.Kind != models.SignatureAccountPermission || k == nil || k.Delegate.Hex() != spender || k.Owner.Hex() != signer || k.Limited != c.limited {
			t.Errorf("%s: %+v %+v", label, c.m.Facts.Summary, k)
		}
	}
	if m := morpho(false, signer); m.Facts.Control != nil || !strings.HasPrefix(m.Facts.Summary.Description, "Take back") {
		t.Errorf("a revocation: %+v", m.Facts)
	}
	if m := morpho(true, token); len(m.Warnings) == 0 {
		t.Error("a permission over someone else's account needs a warning")
	}
}

func calldata(t *testing.T, sig string, args ...any) string {
	t.Helper()
	m, err := decoder.ParseSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := m.Inputs.Pack(args...)
	if err != nil {
		t.Fatal(err)
	}
	return hexutil.Encode(append(m.ID, enc...))
}

func TestRelayedCalls(t *testing.T) {
	approve := calldata(t, "approve(address,uint256)", common.HexToAddress(spender), big.NewInt(5))
	m := interpret(t, input(payload(t, "MetaTransaction", types(typeMetaTx), domain(token), map[string]any{"nonce": "0", "from": signer, "functionSignature": approve})))
	if tx := m.Relayed; tx == nil || tx.From.Hex() != signer || tx.To.Hex() != token || hexutil.Encode(tx.Data) != approve || m.Facts.Summary.Kind != models.SignatureRelayedTransaction || m.Facts.Summary.ValidUntil != nil {
		t.Fatalf("meta transaction = %+v %+v", m.Relayed, m.Facts.Summary)
	}

	forward := func(from string) *Interpretation {
		return interpret(t, input(payload(t, "ForwardRequest", types("ForwardRequest(address from,address to,uint256 value,uint256 gas,uint256 nonce,uint48 deadline,bytes data)"), domain(spender), map[string]any{
			"from": from, "to": token, "value": "7", "gas": "1", "nonce": "0", "deadline": "1900000000", "data": approve})))
	}
	if tx := forward(signer).Relayed; tx == nil || tx.To.Hex() != token || tx.Value.Sign() != 0 {
		t.Fatalf("forward request = %+v", tx)
	}
	if m := forward(spender); m.Relayed == nil || m.Relayed.From.Hex() != spender || len(m.Warnings) == 0 {
		t.Fatalf("a request in someone else's name = %+v", m)
	}

	op := func(data string) *Interpretation {
		z := common.Hash{}.Hex()
		return interpret(t, input(payload(t, "PackedUserOperation", types(typeUserOp), domain(spender), map[string]any{
			"sender": signer, "nonce": "0", "initCode": "0x", "callData": data, "accountGasLimits": z, "preVerificationGas": "0", "gasFees": z, "paymasterAndData": "0x"})))
	}
	type call struct {
		To    common.Address
		Value *big.Int
		Data  []byte
	}
	one := op(calldata(t, "execute(address,uint256,bytes)", common.HexToAddress(spender), big.NewInt(9), []byte{}))
	if one.Relayed == nil || one.Relayed.To.Hex() != spender || one.Relayed.Value.Int64() != 9 {
		t.Fatalf("execute = %+v", one.Relayed)
	}
	two := op(calldata(t, "executeBatch((address to, uint256 value, bytes data)[] calls)", []call{{common.HexToAddress(spender), big.NewInt(1), nil}, {common.HexToAddress(token), new(big.Int), common.FromHex(approve)}}))
	if two.Relayed == nil || !two.Relayed.IsBatch() || len(two.Relayed.Calls) != 2 {
		t.Fatalf("executeBatch = %+v", two.Relayed)
	}
	// Anything else a smart account runs cannot be read, and must not pass quietly.
	for _, data := range []string{"0x", "0x12345678", calldata(t, "execute(bytes32,bytes)", [32]byte{}, []byte{1}), calldata(t, "execute(address,uint256,bytes)", common.Address{}, big.NewInt(1), []byte{})[:60]} {
		wantRules(t, judge(t, op(data)), "005")
	}
}

// The orders of 0x name the only account that can accept them; MetaMask's test
// page has a stolen one that sells a Doodle for 0.000042 WETH.
func TestNFTOrders(t *testing.T) {
	order := func(direction int, maker, taker, price string, fees ...any) *Interpretation {
		head, rest, _ := strings.Cut(type0xERC721, ")")
		fee, prop, _ := strings.Cut(rest, ")")
		return interpret(t, input(payload(t, "ERC721Order", types(head+")", fee+")", prop), domain(spender), map[string]any{
			"direction": direction, "maker": maker, "taker": taker, "expiry": "1900000000", "nonce": "1", "erc20Token": weth, "erc20TokenAmount": price,
			"fees": append([]any{}, fees...), "erc721Token": nftToken, "erc721TokenId": "7", "erc721TokenProperties": []any{}})))
	}
	fee := map[string]any{"recipient": spender, "amount": "50000000000000000", "feeData": "0x"}

	sale := order(0, signer, zero, "1"+eth, fee)
	if s := sale.Facts; s.Summary.Standard != "0x" || s.Summary.ValidUntil == nil || s.Outgoing[0].Asset.TokenID != "7" || s.Incoming[0].Amount != "1"+eth {
		t.Fatalf("sale = %+v", s)
	}
	wantRules(t, judgeWith(t, sale, market))
	bid := order(1, signer, zero, "500000000000000000", fee)
	if s := bid.Facts; s.Outgoing[0].Amount != "550000000000000000" || s.Incoming[0].Asset.Kind != models.AssetERC721 {
		t.Fatalf("the buyer pays the fees on top: %+v", s)
	}
	wantRules(t, judgeWith(t, bid, market))

	wantRules(t, judgeWith(t, order(0, signer, zero, "0"), market), "003")
	wantRules(t, judgeWith(t, order(0, signer, zero, "1000000000000000"), market)) // cheap, but anyone can buy it
	private := judgeWith(t, order(0, signer, spender, "42000000000000"), market)
	wantRules(t, private, "010")
	if f := private["TXS-SIGN-010"][0]; f.Severity != models.SeverityMedium || !strings.Contains(f.Description, spender) {
		t.Errorf("a private sale for almost nothing: %+v", f)
	}
	wantRules(t, judgeWith(t, order(0, signer, spender, "1"+eth), market)) // a fair private sale

	head, rest, _ := strings.Cut(type0xERC1155, ")")
	f1155, prop, _ := strings.Cut(rest, ")")
	many := interpret(t, input(payload(t, "ERC1155Order", types(head+")", f1155+")", prop), domain(spender), map[string]any{
		"direction": 0, "maker": signer, "taker": zero, "expiry": "1900000000", "nonce": "1", "erc20Token": weth, "erc20TokenAmount": "1" + eth,
		"fees": []any{}, "erc1155Token": nftToken, "erc1155TokenId": "7", "erc1155TokenProperties": []any{}, "erc1155TokenAmount": "3"})))
	if a := many.Facts.Outgoing[0]; a.Asset.Kind != models.AssetERC1155 || a.Amount != "3" {
		t.Errorf("three tokens = %+v", a)
	}
}

func TestPrivateSeaportSales(t *testing.T) {
	ape, toBuyer := []any{give(2, nftToken, "1")}, pay(2, nftToken, "1", spender)
	wantRules(t, judgeWith(t, seaport(t, ape, []any{pay(0, zero, "1000000000000000", signer), toBuyer}), market), "010")
	wantRules(t, judgeWith(t, seaport(t, ape, []any{pay(0, zero, "1"+eth, signer), toBuyer}), market))
	wantRules(t, judgeWith(t, seaport(t, ape, []any{pay(0, zero, "1000000000000000", signer)}), market)) // open to everyone

	// In the name of another account it is no loss for the signer, unless that
	// account is a smart account of theirs.
	o := order(0, spender)
	o["offerer"] = token
	got := judge(t, interpret(t, input(payload(t, "OrderComponents", orderTypes(), domain(spender), o))))
	wantRules(t, got, "003")
	if f := got["TXS-SIGN-003"][0]; f.Severity != models.SeverityMedium || !strings.Contains(f.Description, "smart account of yours") {
		t.Errorf("an order of another account: %+v", f)
	}
}

// OpenSea sends the number of payments along with every order without
// declaring it. That is no reason to warn about its listings.
func TestValuesOutsideTheSignature(t *testing.T) {
	o := order("1"+eth, signer)
	o["totalOriginalConsiderationItems"] = "1"
	wantRules(t, judge(t, interpret(t, input(payload(t, "OrderComponents", orderTypes(), domain(spender), o)))))
	o["note"] = "You get 100 ETH"
	wantRules(t, judge(t, interpret(t, input(payload(t, "OrderComponents", orderTypes(), domain(spender), o)))), "008")

	for field, rules := range map[string][]string{"version": nil, "salt": {"008"}} {
		d := map[string]any{"name": "Test", "chainId": 1, "verifyingContract": spender, field: "0x" + strings.Repeat("1", 64)}
		got := judge(t, interpret(t, input(payload(t, "OrderComponents", orderTypes(), d, order("1"+eth, signer)))))
		t.Log(field)
		wantRules(t, got, rules...)
	}
}

func TestBlurListings(t *testing.T) {
	order, fee, _ := strings.Cut(typeBlurV2, ")")
	list := func(origin string, kind int) *Interpretation {
		in := input(payload(t, "Order", types(order+")", fee), domain(spender), map[string]any{
			"trader": signer, "collection": nftToken, "listingsRoot": common.Hash{1}.Hex(), "numberOfListings": "3", "expirationTime": "1900000000", "assetType": 0,
			"makerFee": map[string]any{"recipient": zero, "rate": 0}, "salt": "1", "orderType": kind, "nonce": "0"}))
		in.Origin = origin
		return interpret(t, in)
	}
	for origin, want := range map[string]models.Severity{"https://blur.io": models.SeverityLow, "": models.SeverityLow, "https://blur-airdrop.example": models.SeverityMedium} {
		got := judge(t, list(origin, 0))
		wantRules(t, got, "011")
		if f := got["TXS-SIGN-011"][0]; f.Severity != want || !strings.Contains(f.Description, "prices that the message does not show") {
			t.Errorf("%q: %+v", origin, f)
		}
	}
	if d := list("", 1).Facts.Summary.Description; !strings.HasPrefix(d, "Bid for 3") {
		t.Errorf("a bid: %s", d)
	}
}
