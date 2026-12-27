package signature

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

const (
	signer  = "0x1111111111111111111111111111111111111111"
	spender = "0x2222222222222222222222222222222222222222"
	token   = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" //nolint:gosec // public token address, not a credential
	permit2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
	maxU256 = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	maxU160 = "1461501637330902918203684832716283019655932542975"
)

// The type hashes below are constants in the deployed contracts. If a type
// string here is off by one character, that contract's messages would go
// unrecognized.
func TestTypeHashesMatchDeployedContracts(t *testing.T) {
	for name, c := range map[string]struct{ typ, hash string }{
		"EIP-2612 PERMIT_TYPEHASH":               {typeEIP2612, "0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9"},
		"DAI PERMIT_TYPEHASH":                    {typeDAI, "0xea2aa0a1be11a07ed86d755c93467f4f82362b452371d1ba94d1715123511acb"},
		"Uniswap V3 positions PERMIT_TYPEHASH":   {typeNFTPermit, "0x49ecf333e5b8c95c40fdafc95c1ad136e8914a8fb55e9dc8bb01eaa83a2df9ad"},
		"USDC TRANSFER_WITH_AUTHORIZATION":       {typeTransferAuth, "0x7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267"},
		"USDC RECEIVE_WITH_AUTHORIZATION":        {typeReceiveAuth, "0xd099cc98ef71107a616c4f0f941f04c322d8e254fe26b3c6668db87aae413de8"},
		"Permit2 _PERMIT_SINGLE_TYPEHASH":        {typePermit2Single, "0xf3841cd1ff0085026a6327b620b67997ce40f282c88a8e905a7a5626e310f3d0"},
		"Permit2 _PERMIT_BATCH_TYPEHASH":         {typePermit2Batch, "0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863"},
		"Permit2 _PERMIT_TRANSFER_FROM_TYPEHASH": {typeTransferFrom, "0x939c21a48a8dbe3a9a2404a1d46691e4d39f6583d6ec6b35714604c986d80106"},
		"Permit2 _PERMIT_BATCH_TRANSFER_FROM":    {typeBatchTransferFrom, "0xfcf35f5ac6a2c28868dc44c302166470266239195f02b0ee408334829333b766"},
		"Safe SAFE_TX_TYPEHASH":                  {typeSafeTx, "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"},
		"CoW Swap GPv2Order.TYPE_HASH":           {typeCoW, "0xd5a25ba2e97094ad7d83dc28a6572da797d6b3e7fc6663bd93efb789fc17e489"},
		"Seaport _ORDER_TYPEHASH":                {typeSeaport, "0xfa445660b7e21515a59617fcd68910b487aa5808b8abda3d78bc85df364b2c2f"},
		// These were found in the code of the deployed contracts. Polygon's tokens
		// carry the type string instead of the hash, and the contract of 0x on
		// Ethereum no longer fills such orders.
		"1inch v6 order":          {type1inchV6, "0x3af21ec5a20011b88d3b7b4ed7c806cef05a5980cf34974bcd53566a131f7e4c"},
		"1inch v5 order":          {type1inchV5, "0x0a244ca8a150ac294c14fcff9277051ced9a5b23e966a0ff0522e989da23116c"},
		"0x v4 limit order":       {type0xLimit, "0xce918627cb55462ddbb85e73de69a8b322f2bc88f4507c52fcad6d4c33c29d49"},
		"0x v4 RFQ order":         {type0xRFQ, "0xe593d3fdfa8b60e5e17a1b2204662ecbe15c23f2084b9ad5bae40359540a7da9"},
		"Blur order":              {typeBlur, "0x376bfbc394a7ba7fdf10f224572cef371358e3053e362f4554fcd2ad56329b3f"},
		"Morpho authorization":    {typeMorphoAuth, "0x81d0284fb0e2cde18d0553b06189d6f7613c96a01bb5b5e7828eade6a0dcac91"},
		"Compound authorization":  {typeCompoundAuth, "0xab8e80cad03d9def1f2f6f14831e15fd29eb88f59ac40032be3f8047b5ee33ed"},
		"Aave credit delegation":  {typeAaveCredit, "0x323db0410fecc107e39e2af5908671f4c8d106123b35a51501bb805c5fa36aa0"},
		"ERC-7710 delegation":     {typeDelegation, "0x88c1d2ecf185adf710588203a5f263f0ff61be0d33da39792cde19ba9aa4331e"},
		"ERC-4337 user operation": {typeUserOp, "0x29a0bca4af4be3421398da00295e58e6d7de38cb492214754cb6a47507dd6f8e"},
		"Polygon meta tx":         {typeMetaTx, "0x23d10def3caacba2e4042e0c75d44a42d2558aabcf5ce951d0642a8032e1e653"},
	} {
		if got := crypto.Keccak256Hash([]byte(c.typ)).Hex(); got != c.hash {
			t.Errorf("%s: keccak256 of the type string is %s, the contract uses %s", name, got, c.hash)
		}
	}
}

// types builds the EIP-712 "types" object from type strings.
func types(defs ...string) map[string]any {
	out := map[string]any{"EIP712Domain": fieldsOf("string name,uint256 chainId,address verifyingContract")}
	for _, d := range defs {
		name, rest, _ := strings.Cut(d, "(")
		out[name] = fieldsOf(strings.TrimSuffix(rest, ")"))
	}
	return out
}

func fieldsOf(list string) []map[string]string {
	var out []map[string]string
	for _, f := range strings.Split(list, ",") {
		typ, name, _ := strings.Cut(f, " ")
		out = append(out, map[string]string{"type": typ, "name": name})
	}
	return out
}

func domain(contract string) map[string]any {
	return map[string]any{"name": "Test", "chainId": 1, "verifyingContract": contract}
}

func payload(t *testing.T, primary string, typ map[string]any, dom, msg any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{"types": typ, "primaryType": primary, "domain": dom, "message": msg})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func input(typed json.RawMessage) *models.SignatureInput {
	return &models.SignatureInput{ChainID: 1, From: common.HexToAddress(signer), Method: models.SignTypedDataV4, TypedData: typed}
}

func interpret(t *testing.T, in *models.SignatureInput) *Interpretation {
	t.Helper()
	m, err := Interpret(in)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// judge runs the signature rules and returns findings by rule.
func judge(t *testing.T, m *Interpretation) map[string][]models.Finding {
	t.Helper()
	ac := &interfaces.AnalysisContext{Tx: &models.Transaction{ChainID: m.ChainID, From: m.From, To: m.VerifyingContract}, Decoded: m.Decoded, Approvals: m.Approvals, Signature: &m.Facts}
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

func wantRules(t *testing.T, got map[string][]models.Finding, want ...string) {
	t.Helper()
	w := map[string]bool{}
	for _, id := range want {
		w["TXS-SIGN-"+id] = true
		if len(got["TXS-SIGN-"+id]) == 0 {
			t.Errorf("TXS-SIGN-%s did not fire", id)
		}
	}
	for id, fs := range got {
		if !w[id] {
			t.Errorf("%s fired unexpectedly: %s", id, fs[0].Description)
		}
	}
}

func permitPayload(t *testing.T, value any) json.RawMessage {
	return payload(t, "Permit", types(typeEIP2612), domain(token), map[string]any{
		"owner": signer, "spender": spender, "value": value, "nonce": 0, "deadline": "1900000000"})
}

func TestEIP2612Permit(t *testing.T) {
	m := interpret(t, input(permitPayload(t, maxU256)))
	if m.Facts.Summary.Kind != models.SignatureTokenPermission || m.Facts.Summary.Standard != "eip2612" {
		t.Fatalf("summary = %+v", m.Facts.Summary)
	}
	if len(m.Approvals) != 1 {
		t.Fatalf("approvals = %+v", m.Approvals)
	}
	g := m.Approvals[0]
	if g.Kind != models.ApprovalEIP2612 || g.Token != token || g.Spender != spender || !g.Unlimited || !g.OwnerIsSender || !g.Signed || g.Expiration == nil || *g.Expiration != 1900000000 {
		t.Fatalf("grant = %+v", g)
	}
	if v := m.Facts.Summary.ValidUntil; v == nil || *v != 1900000000 {
		t.Fatalf("validUntil = %v", v)
	}
	wantRules(t, judge(t, m), "001")

	// A JSON string is what wallets receive; it must read the same.
	s, _ := json.Marshal(string(permitPayload(t, maxU256)))
	if m2 := interpret(t, input(s)); len(m2.Approvals) != 1 || m2.Approvals[0].Amount != g.Amount {
		t.Fatalf("string payload read differently: %+v", m2.Approvals)
	}

	// Zero revokes.
	if m := interpret(t, input(permitPayload(t, "0"))); !m.Approvals[0].Revocation || len(judge(t, m)) != 0 {
		t.Fatalf("revocation = %+v", m.Approvals[0])
	}
}

func TestLookalikeTypesAreNotTrusted(t *testing.T) {
	// Same names, different type: the real contract would reject it, so it
	// must not be described as a permit.
	lookalike := "Permit(address owner,address spender,uint128 value,uint256 nonce,uint256 deadline)"
	m := interpret(t, input(payload(t, "Permit", types(lookalike), domain(token), map[string]any{
		"owner": signer, "spender": spender, "value": "1", "nonce": 0, "deadline": 1})))
	if m.Facts.Summary.Kind != models.SignatureUnknownTyped || len(m.Approvals) != 0 {
		t.Fatalf("lookalike was recognized: %+v", m.Facts.Summary)
	}
	wantRules(t, judge(t, m), "009")
}

func TestDAIPermitStringBoolSignsTrue(t *testing.T) {
	msg := map[string]any{"holder": signer, "spender": spender, "nonce": 0, "expiry": 0, "allowed": "false"}
	m := interpret(t, input(payload(t, "Permit", types(typeDAI), domain(token), msg)))
	if !m.Approvals[0].Unlimited || m.Approvals[0].Expiration != nil {
		t.Fatalf(`allowed:"false" is truthy in wallets and expiry 0 never expires: %+v`, m.Approvals[0])
	}
	wantRules(t, judge(t, m), "001", "008")
	msg["allowed"] = false
	if m := interpret(t, input(payload(t, "Permit", types(typeDAI), domain(token), msg))); !m.Approvals[0].Revocation || len(m.Facts.Problems) != 0 {
		t.Fatalf("a real false revokes: %+v %+v", m.Approvals[0], m.Facts.Problems)
	}
}

const (
	pDetails = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)"
	pTokens  = "TokenPermissions(address token,uint256 amount)"
)

func TestPermit2(t *testing.T) {
	details := map[string]any{"token": token, "amount": maxU160, "expiration": "1900000000", "nonce": 0}
	single := interpret(t, input(payload(t, "PermitSingle", types("PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)", pDetails),
		domain(permit2), map[string]any{"details": details, "spender": spender, "sigDeadline": 1800000000})))
	g := single.Approvals[0]
	if g.Kind != models.ApprovalPermit2Signed || g.Contract != permit2 || g.Token != token || !g.Unlimited || g.Spender != spender {
		t.Fatalf("single = %+v", g)
	}
	batch := interpret(t, input(payload(t, "PermitBatch", types("PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)", pDetails),
		domain(permit2), map[string]any{"details": []any{details, details, details}, "spender": spender, "sigDeadline": 1800000000})))
	if len(batch.Approvals) != 3 || !strings.Contains(batch.Facts.Summary.Description, "3 different tokens") {
		t.Fatalf("batch = %+v", batch.Facts.Summary)
	}

	permitted := map[string]any{"token": token, "amount": "5000000"}
	transfer := interpret(t, input(payload(t, "PermitTransferFrom", types("PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)", pTokens),
		domain(permit2), map[string]any{"permitted": permitted, "spender": spender, "nonce": 1, "deadline": 1800000000})))
	if transfer.Facts.Summary.Kind != models.SignatureTokenTransfer || transfer.Approvals[0].Kind != models.ApprovalPermit2Transfer {
		t.Fatalf("transfer = %+v", transfer.Facts.Summary)
	}
	fs := judge(t, transfer)
	wantRules(t, fs, "002")
	if fs["TXS-SIGN-002"][0].Severity != models.SeverityMedium {
		t.Fatalf("severity = %s", fs["TXS-SIGN-002"][0].Severity)
	}

	witness := interpret(t, input(payload(t, "PermitWitnessTransferFrom", types("PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,ExclusiveOrder witness)",
		"ExclusiveOrder(address reactor,uint256 minOut)", pTokens), domain(permit2),
		map[string]any{"permitted": permitted, "spender": spender, "nonce": 1, "deadline": 1800000000, "witness": map[string]any{"reactor": spender, "minOut": "1"}})))
	fs = judge(t, witness)
	wantRules(t, fs, "002")
	if fs["TXS-SIGN-002"][0].Severity != models.SeverityMedium { // nobody knows whether spender keeps to them
		t.Fatalf("a witness carries terms, severity = %s", fs["TXS-SIGN-002"][0].Severity)
	}
}

func TestNFTPermits(t *testing.T) {
	one := interpret(t, input(payload(t, "Permit", types(typeNFTPermit), domain(token), map[string]any{"spender": spender, "tokenId": "7", "nonce": 0, "deadline": 1})))
	if g := one.Approvals[0]; g.Kind != models.ApprovalNFTPermit || g.TokenID != "7" || g.Revocation {
		t.Fatalf("grant = %+v", g)
	}
	all := interpret(t, input(payload(t, "PermitForAll", types(typePermitForAll), domain(token), map[string]any{"operator": spender, "approved": true, "nonce": 0, "deadline": 1})))
	if g := all.Approvals[0]; g.Kind != models.ApprovalOperatorPermit || g.Approved == nil || !*g.Approved || !strings.Contains(all.Facts.Summary.Description, "every token") {
		t.Fatalf("grant = %+v (%s)", g, all.Facts.Summary.Description)
	}
}

func TestTransferAuthorization(t *testing.T) {
	msg := map[string]any{"from": signer, "to": spender, "value": "2500000", "validAfter": 0, "validBefore": 1900000000, "nonce": "0x" + strings.Repeat("ab", 32)}
	m := interpret(t, input(payload(t, "TransferWithAuthorization", types(typeTransferAuth), domain(token), msg)))
	if len(m.Facts.Outgoing) != 1 || m.Facts.Outgoing[0].Amount != "2500000" || m.Facts.Outgoing[0].To != spender || len(m.Approvals) != 0 {
		t.Fatalf("outgoing = %+v", m.Facts.Outgoing)
	}
	wantRules(t, judge(t, m), "002")
	msg["from"] = spender
	if m := interpret(t, input(payload(t, "TransferWithAuthorization", types(typeTransferAuth), domain(token), msg))); len(m.Facts.Outgoing) != 0 || len(m.Warnings) == 0 {
		t.Fatalf("tokens of another account are not the signer's: %+v", m.Facts.Outgoing)
	}
}

func orderTypes(extra ...string) map[string]any {
	return types(append([]string{orderComponents, considerationItem, offerItem}, extra...)...)
}

func order(price any, recipient string) map[string]any {
	zero := "0x" + strings.Repeat("0", 64)
	return map[string]any{
		"offerer": signer, "zone": common.Address{}.Hex(), "orderType": 0, "startTime": "1", "endTime": "1900000000", "zoneHash": zero, "salt": "1", "conduitKey": zero, "counter": 0,
		"offer":         []any{map[string]any{"itemType": 2, "token": token, "identifierOrCriteria": "42", "startAmount": "1", "endAmount": "1"}},
		"consideration": []any{map[string]any{"itemType": 0, "token": common.Address{}.Hex(), "identifierOrCriteria": 0, "startAmount": price, "endAmount": price, "recipient": recipient}},
	}
}

func TestSeaportOrders(t *testing.T) {
	seaport := domain("0x0000000000000068F116a894984e2DB1123eB395")
	run := func(o map[string]any) *Interpretation {
		return interpret(t, input(payload(t, "OrderComponents", orderTypes(), seaport, o)))
	}
	fair := run(order("1000000000000000000", signer))
	if fair.Facts.Summary.Kind != models.SignatureMarketplaceOrder || len(fair.Facts.Outgoing) != 1 || len(fair.Facts.Incoming) != 1 {
		t.Fatalf("order = %+v", fair.Facts)
	}
	if a := fair.Facts.Outgoing[0].Asset; a.Kind != models.AssetERC721 || a.TokenID != "42" {
		t.Fatalf("offer = %+v", a)
	}
	wantRules(t, judge(t, fair))
	wantRules(t, judge(t, run(order("1", signer))), "003")                    // one wei
	wantRules(t, judge(t, run(order("1000000000000000000", spender))), "003") // paid to someone else
	auction := order("1000000000000000000", signer)
	auction["consideration"].([]any)[0].(map[string]any)["endAmount"] = "0"
	wantRules(t, judge(t, run(auction)), "003") // price falls to zero

	// Bulk orders sign a tree; every leaf counts, padding does not.
	empty := order("0", common.Address{}.Hex())
	empty["offerer"], empty["offer"], empty["consideration"] = common.Address{}.Hex(), []any{}, []any{}
	bulk := interpret(t, input(payload(t, "BulkOrder", orderTypes("BulkOrder(OrderComponents[2][2] tree)"), seaport,
		map[string]any{"tree": []any{[]any{order("1000000000000000000", signer), order("0", signer)}, []any{order("1000000000000000000", signer), empty}}})))
	if len(bulk.Facts.Orders) != 3 {
		t.Fatalf("orders = %d (%s)", len(bulk.Facts.Orders), bulk.Facts.Summary.TypeString)
	}
	fs := judge(t, bulk)
	wantRules(t, fs, "003")
	if len(fs["TXS-SIGN-003"]) != 1 {
		t.Fatalf("only the worthless order should fire: %+v", fs["TXS-SIGN-003"])
	}
}

func TestCoWOrders(t *testing.T) {
	settlement := "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
	zero := common.Address{}.Hex()
	run := func(contract, receiver, buyToken, buyAmount string) *Interpretation {
		return interpret(t, input(payload(t, "Order", types(typeCoW), domain(contract), map[string]any{
			"sellToken": token, "buyToken": buyToken, "receiver": receiver, "sellAmount": "990000000", "buyAmount": buyAmount, "validTo": 1900000000,
			"appData": "0x" + strings.Repeat("0", 64), "feeAmount": "10000000", "kind": "sell", "partiallyFillable": false, "sellTokenBalance": "erc20", "buyTokenBalance": "erc20",
		})))
	}
	weth := "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
	fair := run(settlement, signer, weth, "300000000000000000")
	if f := fair.Facts; f.Summary.Standard != "cowswap" || len(f.Outgoing) != 1 || f.Outgoing[0].Amount != "1000000000" || len(f.Incoming) != 1 {
		t.Fatalf("order = %+v", f)
	}
	wantRules(t, judge(t, fair))
	wantRules(t, judge(t, run(settlement, zero, weth, "300000000000000000"))) // the zero address means the signer
	if in := run(settlement, signer, "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE", "300000000000000000").Facts.Incoming; in[0].Asset.Kind != models.AssetNative {
		t.Fatalf("incoming = %+v", in)
	}
	wantRules(t, judge(t, run(settlement, spender, weth, "300000000000000000")), "003") // the proceeds go to someone else
	wantRules(t, judge(t, run(settlement, signer, weth, "1")), "003")                   // sold for nothing
	// Another contract may treat the same message in its own way.
	wantRules(t, judge(t, run(spender, signer, weth, "300000000000000000")), "009")
}

// Hyperliquid's type names contain a colon, which wallets accept.
func TestColonInTypeName(t *testing.T) {
	name := "HyperliquidTransaction:UsdSend"
	m := interpret(t, input(payload(t, name, types(name+"(string hyperliquidChain,string destination,string amount,uint64 time)"), domain(common.Address{}.Hex()),
		map[string]any{"hyperliquidChain": "Mainnet", "destination": spender, "amount": "5", "time": 1700000000000})))
	if len(m.Facts.Problems) != 0 || m.Facts.Summary.PrimaryType != name {
		t.Fatalf("facts = %+v", m.Facts)
	}
}

func TestSafeTransaction(t *testing.T) {
	zero := common.Address{}.Hex()
	msg := map[string]any{"to": token, "value": "0", "data": "0xa9059cbb", "operation": 1, "safeTxGas": 0, "baseGas": 0, "gasPrice": 0, "gasToken": zero, "refundReceiver": zero, "nonce": 3}
	m := interpret(t, input(payload(t, "SafeTx", types(typeSafeTx), domain(spender), msg)))
	if m.SafeTx == nil || m.SafeTx.Safe.Hex() != spender || m.SafeTx.Operation != 1 || len(m.SafeTx.Data) != 4 {
		t.Fatalf("safe = %+v", m.SafeTx)
	}
	msg["operation"] = 7
	bad := interpret(t, input(payload(t, "SafeTx", types(typeSafeTx), domain(spender), msg)))
	if bad.SafeTx != nil {
		t.Fatal("operation 7 does not exist")
	}
	wantRules(t, judge(t, bad), "008")
}

func TestMalformedValues(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"owner": signer, "spender": spender, "value": "1", "nonce": 0, "deadline": 1}
	}
	cases := map[string]struct {
		change     func(map[string]any)
		misleading bool
	}{
		"address as number":     {func(m map[string]any) { m["spender"] = 12345 }, true},
		"short address":         {func(m map[string]any) { m["spender"] = "0x1234" }, true},
		"negative amount":       {func(m map[string]any) { m["value"] = "-1" }, true},
		"text amount":           {func(m map[string]any) { m["value"] = "one" }, true},
		"rounded amount":        {func(m map[string]any) { m["value"] = json.Number("9007199254740993") }, true},
		"exponent amount":       {func(m map[string]any) { m["value"] = json.Number("1e999999999") }, true},
		"amount out of range":   {func(m map[string]any) { m["value"] = maxU256 + "0" }, true},
		"object for amount":     {func(m map[string]any) { m["value"] = map[string]any{"a": 1} }, true},
		"undeclared field":      {func(m map[string]any) { m["note"] = "Free mint!" }, false},
		"missing field":         {func(m map[string]any) { delete(m, "nonce") }, false},
		"wrong case for a name": {func(m map[string]any) { m["Spender"] = signer }, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			msg := base()
			c.change(msg)
			m := interpret(t, input(payload(t, "Permit", types(typeEIP2612), domain(token), msg)))
			fs := judge(t, m)["TXS-SIGN-008"]
			if len(fs) != 1 {
				t.Fatalf("no finding; problems = %+v", m.Facts.Problems)
			}
			if got := fs[0].Severity == models.SeverityHigh; got != c.misleading {
				t.Fatalf("severity = %s: %s", fs[0].Severity, fs[0].Description)
			}
			if len(m.Approvals) != 1 || m.Approvals[0].Revocation {
				t.Fatalf("an unreadable amount must not look like a revocation: %+v", m.Approvals)
			}
			if name == "wrong case for a name" && m.Approvals[0].Spender != spender {
				t.Fatal("field names are case-sensitive")
			}
		})
	}
}

func TestUnreadableTypedData(t *testing.T) {
	good := types(typeEIP2612)
	dup := types(typeEIP2612)
	dup["Permit"] = append(dup["Permit"].([]map[string]string), map[string]string{"type": "address", "name": "spender"})
	for name, raw := range map[string]json.RawMessage{
		"not json":        json.RawMessage(`"hello"`),
		"number":          json.RawMessage(`5`),
		"no types":        json.RawMessage(`{"primaryType":"Permit","message":{}}`),
		"unknown primary": payload(t, "Nope", good, domain(token), map[string]any{}),
		"no message":      payload(t, "Permit", good, domain(token), nil),
		"duplicate field": payload(t, "Permit", dup, domain(token), map[string]any{}),
		"unknown type":    payload(t, "A", types("A(address payable to)"), domain(token), map[string]any{}),
		"endless arrays":  payload(t, "A", types("A(uint256"+strings.Repeat("[]", 5000)+" x)"), domain(token), map[string]any{}),
		"only a domain":   payload(t, "EIP712Domain", good, domain(token), map[string]any{}),
		"empty legacy":    json.RawMessage(`[]`),
	} {
		t.Run(name, func(t *testing.T) {
			m := interpret(t, input(raw))
			if m.Facts.Opaque == "" || m.Facts.Summary.Kind != models.SignatureOpaque {
				t.Fatalf("summary = %+v", m.Facts.Summary)
			}
			wantRules(t, judge(t, m), "005", "008")
		})
	}
}

func TestLimits(t *testing.T) {
	many := map[string]any{}
	for i := range maxTypes + 1 {
		many[fmt.Sprintf("T%d", i)] = []any{}
	}
	big := make([]any, maxValues+1)
	for i := range big {
		big[i] = 1
	}
	recursive := map[string]any{"next": nil}
	for range maxDepth + 5 {
		recursive = map[string]any{"next": recursive}
	}
	for name, raw := range map[string]json.RawMessage{
		"types":  payload(t, "T0", many, nil, map[string]any{}),
		"values": payload(t, "A", types("A(uint256[] x)"), nil, map[string]any{"x": big}),
		"depth":  payload(t, "A", types("A(A next)"), nil, recursive),
	} {
		if _, err := Interpret(input(raw)); err == nil {
			t.Errorf("%s: a message over the limit must be refused, not half read", name)
		}
	}
	// Recursive types themselves are legal.
	if m := interpret(t, input(payload(t, "A", types("A(A next)"), nil, map[string]any{"next": nil}))); m.Facts.Summary.TypeString != "A(A next)" {
		t.Fatalf("type string = %q", m.Facts.Summary.TypeString)
	}
}

func TestLegacyTypedData(t *testing.T) {
	in := input(json.RawMessage(`[{"type":"string","name":"Message","value":"Hi"},{"type":"uint32","name":"A number","value":"1337"}]`))
	in.Method = models.SignTypedData
	m := interpret(t, in)
	if m.Facts.Summary.Kind != models.SignatureUnknownTyped || len(m.Facts.Summary.Message) != 2 || m.Facts.Summary.Message[1].Value != "1337" {
		t.Fatalf("legacy = %+v", m.Facts.Summary)
	}
	wantRules(t, judge(t, m))
}

func TestOtherNetwork(t *testing.T) {
	in := input(permitPayload(t, "1"))
	in.ChainID = 8453
	m := interpret(t, in)
	if m.ChainID != 1 || m.Facts.Summary.ChainID != 1 {
		t.Fatalf("the analysis must use the network of the message: %d", m.ChainID)
	}
	wantRules(t, judge(t, m), "001", "007")
}

func personal(msg, origin string) *models.SignatureInput {
	return &models.SignatureInput{ChainID: 1, From: common.HexToAddress(signer), Method: models.SignPersonal, Message: msg, Origin: origin}
}

const siwe = "app.example.org wants you to sign in with your Ethereum account:\n" + signer + "\n\nWelcome back\n\nURI: https://app.example.org/login\nVersion: 1\nChain ID: 1\nNonce: 32891756\nIssued At: 2026-12-22T10:00:00Z"

func TestSignIn(t *testing.T) {
	m := interpret(t, personal(siwe, "https://app.example.org"))
	d := m.Facts.Summary.SignIn
	if d == nil || d.Domain != "app.example.org" || d.Statement != "Welcome back" || d.URI != "https://app.example.org/login" || d.ChainID != "1" || d.Address != signer {
		t.Fatalf("sign-in = %+v", d)
	}
	wantRules(t, judge(t, m))
	hexed := interpret(t, personal("0x"+common.Bytes2Hex([]byte(siwe)), "https://app.example.org"))
	if hexed.Facts.Summary.SignIn == nil {
		t.Fatal("wallets receive the message as hex")
	}

	for name, c := range map[string]struct {
		msg, origin string
		fires       bool
	}{
		"other site":           {siwe, "https://evil.example", true},
		"lookalike subdomain":  {siwe, "https://app.example.org.evil.example", true},
		"port in the browser":  {siwe, "https://app.example.org:8443", false},
		"port in the message":  {strings.Replace(siwe, "app.example.org wants", "app.example.org:444 wants", 1), "https://app.example.org", true},
		"scheme":               {"https://" + siwe, "https://app.example.org", false},
		"user info trick":      {"app.example.org@" + strings.Replace(siwe, "app.example.org", "evil.example", 1), "https://app.example.org", true},
		"leading blank line":   {"\n\n" + siwe, "https://evil.example", true},
		"different case":       {strings.Replace(siwe, "Ethereum", "ethereum", 1), "https://evil.example", true},
		"text before the text": {"İİ Hello! " + siwe, "https://evil.example", true},
		"origin not known":     {siwe, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			m := interpret(t, personal(c.msg, c.origin))
			if got := len(judge(t, m)["TXS-SIGN-006"]) > 0; got != c.fires {
				t.Fatalf("fired = %v; sign-in %+v", got, m.Facts.Summary.SignIn)
			}
		})
	}
}

// A site chooses how it writes a message. Wallets take hex for hex however it
// is written, so a sign-in for another site must be found in every form.
func TestMessagesWrittenOddly(t *testing.T) {
	text := "\t" + siwe // starts with 0x09, so its first digit can be left out
	digits := common.Bytes2Hex([]byte(text))
	for name, msg := range map[string]string{
		"text":              text,
		"hex":               "0x" + digits,
		"without 0x":        digits,
		"capital X":         "0X" + digits,
		"capital letters":   "0x" + strings.ToUpper(digits),
		"a digit left out":  "0x" + digits[1:],
		"both at once":      digits[1:],
		"0X, and one short": "0X" + digits[1:],
	} {
		m := interpret(t, personal(msg, "https://evil.example"))
		if m.Facts.Summary.Text != text || len(judge(t, m)["TXS-SIGN-006"]) != 1 {
			t.Errorf("%s: read as %q", name, m.Facts.Summary.Text)
		}
	}
	// Codes and names that only look like hex stay what they are.
	for _, msg := range []string{"123456", "decade", "5", "0xhello", "c0ffee", "00000000"} {
		if m := interpret(t, personal(msg, "")); m.Facts.Summary.Text != msg || m.Facts.Summary.Kind != models.SignatureText {
			t.Errorf("%q: read as %q (%s)", msg, m.Facts.Summary.Text, m.Facts.Summary.Kind)
		}
	}
}

func TestPlainMessages(t *testing.T) {
	hash := "0x" + strings.Repeat("c3", 32)
	cases := []struct {
		name, msg string
		method    models.SignatureMethod
		kind      models.SignatureKind
		rules     []string
	}{
		{"text", "Hello there", models.SignPersonal, models.SignatureText, nil},
		{"empty", "", models.SignPersonal, models.SignatureText, nil},
		{"emoji", "gm 👩‍🚀", models.SignPersonal, models.SignatureText, nil},
		{"32 readable characters", "0x" + common.Bytes2Hex([]byte("exactly thirty-two characters ok")), models.SignPersonal, models.SignatureText, nil},
		{"hash", hash, models.SignPersonal, models.SignatureOpaque, []string{"005"}},
		{"hash as text", "0x" + common.Bytes2Hex([]byte(hash)), models.SignPersonal, models.SignatureOpaque, []string{"005"}},
		{"binary", "0x00ff00ff01", models.SignPersonal, models.SignatureOpaque, []string{"005"}},
		{"hidden characters", "Pay \u202eCDSU\u202c now", models.SignPersonal, models.SignatureText, []string{"008"}},
		{"eth_sign hash", hash, models.SignEth, models.SignatureOpaque, []string{"004"}},
		{"eth_sign text", "hello", models.SignEth, models.SignatureText, []string{"004"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := personal(c.msg, "")
			in.Method = c.method
			m := interpret(t, in)
			if m.Facts.Summary.Kind != c.kind {
				t.Fatalf("kind = %s", m.Facts.Summary.Kind)
			}
			wantRules(t, judge(t, m), c.rules...)
		})
	}
}

func TestHashOnlyTypedData(t *testing.T) {
	m := interpret(t, input(payload(t, "Root", types("Root(bytes32 root)"), domain(token), map[string]any{"root": "0x" + strings.Repeat("ab", 32)})))
	wantRules(t, judge(t, m), "005")
}

func FuzzInterpret(f *testing.F) {
	f.Add(`{"types":{"A":[{"name":"x","type":"uint8"}]},"primaryType":"A","domain":{},"message":{"x":1}}`, siwe)
	f.Add(`[{"type":"bool","name":"a","value":"false"}]`, "0x00")
	f.Add(`{"types":{"A":[{"name":"x","type":"A[2]"}]},"primaryType":"A","message":{"x":[{},null]}}`, " wants you to sign in with your ethereum account")
	f.Fuzz(func(t *testing.T, typedData, message string) {
		for _, in := range []*models.SignatureInput{input(json.RawMessage(typedData)), personal(message, "https://a.example")} {
			m, err := Interpret(in)
			if err != nil {
				continue
			}
			if m.Facts.Summary.Kind == "" || m.Facts.Summary.Description == "" {
				t.Fatalf("empty summary for %q", typedData)
			}
			judge(t, m)
			if _, err := json.Marshal(m.Facts.Summary); err != nil {
				t.Fatal(err)
			}
		}
	})
}
