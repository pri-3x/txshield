package rules

import (
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/tests/fixtures"
)

// The tests in this file replay how people lose money today. Each table also
// holds the honest transaction that looks most like the scam.

func addr(s string) common.Address { return common.HexToAddress(s) }

func one(t *testing.T, name string, got map[string][]models.Finding, id string, want models.Severity) models.Finding {
	t.Helper()
	f := got[id]
	if want == 0 {
		if len(f) != 0 {
			t.Errorf("%s: unexpected %s: %s", name, id, f[0].Description)
		}
		return models.Finding{}
	}
	if len(f) != 1 || f[0].Severity != want {
		t.Errorf("%s: %s is %+v, want one of severity %s", name, id, f, want)
		return models.Finding{}
	}
	return f[0]
}

// A "claim" that takes money and hands it back while it is being checked. One
// person lost 143 ETH to this.
func TestMoneyThatComesBackOnlyInTheSimulation(t *testing.T) {
	ten, cent := eth(10), big.NewInt(1e16)
	in := func(n *big.Int) models.AssetTransfer { return moved(native, user, drainer, n) }
	out := func(n *big.Int) models.AssetTransfer { return moved(native, drainer, user, n) }
	for name, c := range map[string]struct {
		value     *big.Int
		transfers []models.AssetTransfer
		want      models.Severity
	}{
		"all of it comes back":    {ten, []models.AssetTransfer{in(ten), out(ten)}, models.SeverityHigh},
		"a little more":           {ten, []models.AssetTransfer{in(ten), out(eth(11))}, models.SeverityHigh},
		"in two parts":            {ten, []models.AssetTransfer{in(ten), out(eth(5)), out(eth(5))}, models.SeverityHigh},
		"nearly all":              {ten, []models.AssetTransfer{in(ten), out(eth(9))}, models.SeverityHigh},
		"half of it":              {ten, []models.AssetTransfer{in(ten), out(eth(5))}, 0},
		"nothing comes back":      {ten, []models.AssetTransfer{in(ten)}, 0},
		"a purchase with change":  {ten, []models.AssetTransfer{in(ten), out(eth(9)), erc20(usdc, drainer, user, "2000000000")}, 0},
		"a few cents":             {new(big.Int).Sub(cent, big.NewInt(1)), []models.AssetTransfer{in(cent), out(cent)}, 0},
		"money for somebody else": {ten, []models.AssetTransfer{in(ten), moved(native, drainer, attacker, ten)}, 0},
	} {
		tx := &models.Transaction{ChainID: 1, From: user, To: &drainer, Value: c.value, Data: common.FromHex("0x4e71d92d")}
		got := runAll(t, build(t, tx, interfaces.DecodeOptions{}, code(map[common.Address]bool{drainer: true, attacker: false}), sim(c.transfers, nil, nil)))
		if f := one(t, name, got, "TXS-VALUE-007", c.want); c.want != 0 && !strings.Contains(f.Description, "nothing forces the contract") {
			t.Errorf("%s: %s", name, f.Description)
		}
	}
}

// Honeypots: tokens that can be bought but not sold.
func TestTokensThatCannotBeSold(t *testing.T) {
	scam := addr("0x7777777777777777777777777777777777777777")
	for name, c := range map[string]struct {
		resale models.TokenResale
		want   models.Severity
	}{
		"refuses":        {models.TokenResale{Amount: "500", Arrived: "0", Refused: true}, models.SeverityHigh},
		"pretends":       {models.TokenResale{Amount: "500", Arrived: "0"}, models.SeverityHigh},
		"keeps 99%":      {models.TokenResale{Amount: "500", Arrived: "5"}, models.SeverityHigh},
		"keeps half":     {models.TokenResale{Amount: "500", Arrived: "250"}, models.SeverityHigh},
		"a fee of 10%":   {models.TokenResale{Amount: "500", Arrived: "450"}, 0},
		"an honest one":  {models.TokenResale{Amount: "500", Arrived: "500"}, 0},
		"nothing bought": {models.TokenResale{Amount: "0", Arrived: "0", Refused: true}, 0},
		"not a number":   {models.TokenResale{Amount: "", Arrived: "0"}, 0},
	} {
		c.resale.Token, c.resale.To = scam.Hex(), pool.Hex()
		got := runAll(t, ctxFor(t, router, 0, common.FromHex("0x12345678"), sim(nil, nil, nil), func(ac *interfaces.AnalysisContext) {
			ac.Simulation.Resales = []models.TokenResale{c.resale}
		}))
		one(t, name, got, "TXS-VALUE-008", c.want)
	}
}

// Fake trading bots, and withdrawals that a phishing site sends to itself: the
// wallet shows that nothing leaves.
func TestPayoutToAStranger(t *testing.T) {
	bot := safe
	for name, c := range map[string]struct {
		transfers []models.AssetTransfer
		people    map[common.Address]bool
		want      bool
	}{
		"start() empties the bot":  {[]models.AssetTransfer{moved(native, bot, attacker, eth(2))}, map[common.Address]bool{bot: true, attacker: false}, true},
		"a deposit for the thief":  {[]models.AssetTransfer{erc20(usdc, bot, attacker, "5000000")}, map[common.Address]bool{bot: true, attacker: false}, true},
		"between contracts":        {[]models.AssetTransfer{erc20(usdc, bot, pool, "5000000")}, map[common.Address]bool{bot: true, pool: true}, false},
		"to the sender":            {[]models.AssetTransfer{erc20(usdc, bot, user, "5000000")}, map[common.Address]bool{bot: true, attacker: false}, false},
		"burnt":                    {[]models.AssetTransfer{erc20(usdc, bot, common.Address{}, "5000000")}, map[common.Address]bool{bot: true, {}: false}, false},
		"nobody knows who that is": {[]models.AssetTransfer{erc20(usdc, bot, attacker, "5000000")}, map[common.Address]bool{bot: true}, false},
	} {
		got := runAll(t, ctxFor(t, bot, 0, common.FromHex("0xbe9a6555"), code(c.people), sim(c.transfers, nil, nil)))
		want := models.Severity(0)
		if c.want {
			want = models.SeverityMedium
		}
		if f := one(t, name, got, "TXS-VALUE-003", want); c.want && !strings.Contains(f.Description, attacker.Hex()) {
			t.Errorf("%s: %s", name, f.Description)
		}
	}
	// Trades that an exchange settles between others.
	cow := addr("0x9008D19f58AAbD9eD0D60971565AA8510560ab41")
	settle := sim([]models.AssetTransfer{erc20(usdc, attacker, cow, "5000000"), moved(native, cow, attacker, eth(1))}, nil, nil)
	lacks(t, runAll(t, ctxFor(t, cow, 0, common.FromHex("0x13d79a0b"), code(map[common.Address]bool{cow: true, attacker: false}), settle)), "TXS-VALUE-003")
	// Whoever executes a Safe's transaction is not the one who pays.
	exec := cd(t, "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)", attacker, eth(1), []byte{}, uint8(0), new(big.Int), new(big.Int), new(big.Int), common.Address{}, common.Address{}, []byte{1})
	lacks(t, runAll(t, ctxFor(t, safe, 0, exec, code(map[common.Address]bool{safe: true, attacker: false}), sim([]models.AssetTransfer{moved(native, safe, attacker, eth(1))}, nil, nil))), "TXS-VALUE-003")
}

// Address poisoning. The pairs are from real thefts.
func TestLookAlikeAddresses(t *testing.T) {
	real, fake := addr("0xbaf4b1af7e3b560d937da0458514552b6495f8b5"), addr("0xbaff2f13638c04b10f8119760b2d2ae86b08f8b5")
	paid := func(as ...common.Address) opt {
		return func(ac *interfaces.AnalysisContext) {
			ac.Paid = map[common.Address]bool{}
			for _, a := range as {
				ac.Paid[a] = true
			}
		}
	}
	send := func(to common.Address, o ...opt) *interfaces.AnalysisContext {
		return ctxFor(t, usdc, 0, cd(t, "transfer(address,uint256)", to, big.NewInt(1000)), o...)
	}
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want bool
	}{
		"the fake of a pair":          {send(fake, paid(real)), true},
		"another real pair":           {send(addr("0x6d9052b2df589de00324127fe2707eb34e592e48"), paid(addr("0x6d90cc8ce83b6d0acf634ed45d4bcc37eddd2e48"))), true},
		"a third one":                 {send(addr("0x053dc459bade1baf76aed6e8630823f8392fda3a"), paid(addr("0x053dba7292957341779cb0e9aae1aa7b139ada3a"))), true},
		"ETH instead of a token":      {ctxFor(t, fake, 1e9, nil, paid(real)), true},
		"the real one":                {send(real, paid(real)), false},
		"both were paid before":       {send(fake, paid(real, fake)), false},
		"nothing alike":               {send(attacker, paid(real)), false},
		"alike only at the start":     {send(addr("0xbaf0000000000000000000000000000000001234"), paid(real)), false},
		"no history":                  {send(fake), false},
		"looks like the sender":       {send(addr("0x1111111000000000000000000000000001111111")), true},
		"the sender":                  {send(user), false},
		"a spender like Permit2":      {ctxFor(t, usdc, 0, cd(t, "approve(address,uint256)", addr("0x000056789012345678901234567890123AC78BA3"), big.NewInt(1))), true},
		"Permit2 itself":              {ctxFor(t, usdc, 0, cd(t, "approve(address,uint256)", addr("0x000000000022D473030F116dDEE9F6B43aC78BA3"), big.NewInt(1))), false},
		"a contract like USDC":        {ctxFor(t, addr("0xa0b8000000000000000000000000000000001b48"), 0, common.FromHex("0x4e71d92d")), true},
		"many zeros are no imitation": {ctxFor(t, usdc, 0, cd(t, "approve(address,uint256)", addr("0x0000000000001234567890123456789012345678"), big.NewInt(1))), false},
	} {
		want := models.Severity(0)
		if c.want {
			want = models.SeverityCritical
		}
		one(t, name, runAll(t, c.ac), "TXS-INTERACT-007", want)
	}
}

// EIP-7702 sweepers: stolen accounts that pass on whatever arrives.
func TestAccountsThatPassMoneyOn(t *testing.T) {
	thief := addr("0x2222222222222222222222222222222222222222")
	sweeper := addr("0x072c2673AdE3632594337A98A473D32a17505fDB")
	delegated := func(a, to common.Address) opt {
		return func(ac *interfaces.AnalysisContext) {
			ac.ContractsKnown = true
			ac.Contracts[a] = &models.ContractInfo{Address: a.Hex(), Implementation: to.Hex()}
		}
	}
	in := moved(native, user, attacker, eth(1))
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity
	}{
		"passes it on":              {ctxFor(t, attacker, 1e18, nil, delegated(attacker, pool), sim([]models.AssetTransfer{in, moved(native, attacker, thief, eth(1))}, nil, nil)), models.SeverityHigh},
		"keeps a little":            {ctxFor(t, attacker, 1e18, nil, delegated(attacker, pool), sim([]models.AssetTransfer{in, moved(native, attacker, thief, big.NewInt(9e17))}, nil, nil)), models.SeverityHigh},
		"known code, no simulation": {ctxFor(t, attacker, 1e18, nil, delegated(attacker, sweeper)), models.SeverityHigh},
		"a wallet's own code":       {ctxFor(t, attacker, 1e18, nil, delegated(attacker, pool), sim([]models.AssetTransfer{in}, nil, nil)), 0},
		"an ordinary account":       {ctxFor(t, attacker, 1e18, nil, code(map[common.Address]bool{attacker: false}), sim([]models.AssetTransfer{in}, nil, nil)), 0},
		"a contract that forwards":  {ctxFor(t, attacker, 1e18, nil, code(map[common.Address]bool{attacker: true}), sim([]models.AssetTransfer{in, moved(native, attacker, thief, eth(1))}, nil, nil)), 0},
		"my own account is stolen":  {ctxFor(t, pool, 0, common.FromHex("0x4e71d92d"), delegated(user, sweeper)), models.SeverityCritical},
		"my account's wallet code":  {ctxFor(t, pool, 0, common.FromHex("0x4e71d92d"), delegated(user, pool)), 0},
	} {
		one(t, name, runAll(t, c.ac), "TXS-INTERACT-008", c.want)
	}
}

func TestCounterfeitTokens(t *testing.T) {
	fake := addr("0x647a139b234dcf9f91b1b749993604e715d3acb8")
	usdt := addr("0xdAC17F958D2ee523a2206206994597C13D831ec7")
	get := func(tok common.Address, symbol string, chain uint64) *interfaces.AnalysisContext {
		ac := ctxFor(t, router, 0, common.FromHex("0x12345678"), sim([]models.AssetTransfer{erc20(tok, pool, user, "5")}, nil, nil))
		ac.Tx.ChainID = chain
		ac.TokenSymbol = map[common.Address]string{tok: symbol}
		return ac
	}
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity
	}{
		"USDT":                 {get(fake, "USDT", 1), models.SeverityHigh},
		"small letters":        {get(fake, "usdt", 1), models.SeverityHigh},
		"with a tugrik sign":   {get(fake, "USD₮", 1), models.SeverityHigh},
		"Cyrillic letters":     {get(fake, "UЅDТ", 1), models.SeverityHigh},
		"invisible characters": {get(fake, "US\u200bDT", 1), models.SeverityHigh},
		"full-width":           {get(fake, "ＵＳＤＴ", 1), models.SeverityHigh},
		"a token called ETH":   {get(fake, "ETH", 1), models.SeverityHigh},
		"the real one":         {get(usdt, "USDT", 1), 0},
		"another name":         {get(fake, "PEPE", 1), 0},
		"a different word":     {get(fake, "USDTあ", 1), 0},
		"no name":              {get(fake, "", 1), 0},
		"on another network":   {get(fake, "USDT", 11155111), 0},
	} {
		one(t, name, runAll(t, c.ac), "TXS-INTERACT-009", c.want)
	}
	// Selling a worthless token takes nothing real from anyone.
	sell := ctxFor(t, router, 0, common.FromHex("0x12345678"), sim([]models.AssetTransfer{erc20(fake, user, pool, "5")}, nil, nil))
	sell.TokenSymbol = map[common.Address]string{fake: "USDT"}
	lacks(t, runAll(t, sell), "TXS-INTERACT-009")
}

// Orders and transactions that are approved by a number nobody can read.
func TestOrdersApprovedOnChain(t *testing.T) {
	cow, sixth := addr("0x9008D19f58AAbD9eD0D60971565AA8510560ab41"), [32]byte{6}
	for name, c := range map[string]struct {
		to   common.Address
		data []byte
		want models.Severity
	}{
		"CoW order":            {cow, cd(t, "setPreSignature(bytes,bool)", make([]byte, 56), true), models.SeverityMedium},
		"taking it back":       {cow, cd(t, "setPreSignature(bytes,bool)", make([]byte, 56), false), 0},
		"a Safe's transaction": {safe, cd(t, "approveHash(bytes32)", sixth), models.SeverityMedium},
		"an ordinary approval": {usdc, cd(t, "approve(address,uint256)", pool, big.NewInt(1)), 0},
	} {
		one(t, name, runAll(t, ctxFor(t, c.to, 0, c.data)), "TXS-PATTERN-011", c.want)
	}
}

func word(v any) string {
	switch x := v.(type) {
	case common.Address:
		return common.Bytes2Hex(common.LeftPadBytes(x[:], 32))
	case int:
		return fmt.Sprintf("%064x", x)
	case *big.Int:
		return fmt.Sprintf("%064x", x)
	}
	panic("word")
}

// listing encodes Seaport's validate() with one order that sells an NFT and
// pays price to payee.
func listing(offerer, payee common.Address, price *big.Int) []byte {
	w := []string{
		word(0x20), word(1), word(0x20), // one order
		word(0x40), word(0x40 + 13*32 + 6*32 + 7*32), // parameters, signature
		word(offerer), word(0), word(11 * 32), word(11*32 + 6*32), // zone, offer, consideration
		word(0), word(0), word(1), word(0), word(0), word(0), word(1), // type, times, zoneHash, salt, conduit, count
		word(1), word(2), word(nft), word(7), word(1), word(1), // offer: one ERC-721
		word(1), word(0), word(0), word(0), word(price), word(price), word(payee), // consideration: ETH
	}
	w = append(w[:4], append([]string{word(0x40 + 11*32 + 6*32 + 7*32)}, w[5:]...)...)
	return common.FromHex("88147732" + strings.Join(w, "") + word(0))
}

func TestListingsPutOnChain(t *testing.T) {
	seaport := addr("0x0000000000000068F116a894984e2DB1123eB395")
	for name, c := range map[string]struct {
		data []byte
		want models.Severity
	}{
		"paid to a stranger": {listing(user, attacker, eth(1)), models.SeverityCritical},
		"for nothing":        {listing(user, user, new(big.Int)), models.SeverityCritical},
		"an honest price":    {listing(user, user, eth(1)), models.SeverityMedium},
		"someone else's":     {listing(attacker, attacker, eth(1)), models.SeverityMedium},
	} {
		one(t, name, runAll(t, ctxFor(t, seaport, 0, c.data)), "TXS-PATTERN-011", c.want)
	}
}

func TestSwapsThatAcceptAnyPrice(t *testing.T) {
	v2, v3 := addr("0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D"), addr("0xE592427A0AEce92De3Edee1F18E0157C05861564")
	path, nothing, some := []common.Address{weth, usdc}, new(big.Int), big.NewInt(1000)
	single := "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96))"
	type params struct {
		TokenIn, TokenOut                                       common.Address
		Fee                                                     *big.Int
		Recipient                                               common.Address
		Deadline, AmountIn, AmountOutMinimum, SqrtPriceLimitX96 *big.Int
	}
	v3swap := func(min *big.Int, to common.Address) []byte {
		return cd(t, single, params{usdc, weth, big.NewInt(500), to, some, some, min, nothing})
	}
	gives := func(n *big.Int) opt {
		return func(ac *interfaces.AnalysisContext) {
			prices(ac)
			sim(nil, []models.BalanceChange{held(native, eth(100), new(big.Int).Sub(eth(100), n))}, nil)(ac)
		}
	}
	buy := func(min *big.Int) []byte {
		return cd(t, "swapExactETHForTokens(uint256,address[],address,uint256)", min, path, user, some)
	}
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity
	}{
		"V2, no limit":          {ctxFor(t, v2, 1e18, buy(nothing)), models.SeverityMedium},
		"V2 with a limit":       {ctxFor(t, v2, 1e18, buy(some)), 0},
		"V3, no limit":          {ctxFor(t, v3, 0, v3swap(nothing, user)), models.SeverityMedium},
		"V3 with a limit":       {ctxFor(t, v3, 0, v3swap(some, user)), 0},
		"limit on the way out":  {ctxFor(t, v3, 0, cd(t, "multicall(bytes[])", [][]byte{v3swap(nothing, v3), cd(t, "unwrapWETH9(uint256,address)", some, user)})), 0},
		"no limit there either": {ctxFor(t, v3, 0, cd(t, "multicall(bytes[])", [][]byte{v3swap(nothing, v3), cd(t, "unwrapWETH9(uint256,address)", nothing, user)})), models.SeverityMedium},
		"worth a lot":           {ctxFor(t, v2, 1e18, buy(nothing), gives(eth(1))), models.SeverityMedium},
		"worth a few cents":     {ctxFor(t, v2, 1e14, buy(nothing), gives(big.NewInt(1e14))), 0},
	} {
		one(t, name, runAll(t, c.ac), "TXS-PATTERN-012", c.want)
	}
}

// Airdropped tokens that burn the gas of whoever touches them, and sites that
// ask for an absurd fee.
func TestWastedFees(t *testing.T) {
	approve := cd(t, "approve(address,uint256)", pool, big.NewInt(1))
	uses := func(gas uint64) opt {
		return func(ac *interfaces.AnalysisContext) {
			sim(nil, nil, nil)(ac)
			ac.Simulation.GasUsed = gas
		}
	}
	tip := func(gwei int64) opt {
		return func(ac *interfaces.AnalysisContext) {
			ac.Tx.MaxPriorityFeePerGas = new(big.Int).Mul(big.NewInt(gwei), big.NewInt(1e9))
		}
	}
	oldPrice := func(gwei int64) opt {
		return func(ac *interfaces.AnalysisContext) {
			ac.Tx.GasPrice = new(big.Int).Mul(big.NewInt(gwei), big.NewInt(1e9))
		}
	}
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity
	}{
		"a gas price of 5,000 gwei":   {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(200_000), oldPrice(5000)), models.SeverityMedium},
		"a gas price of 30 gwei":      {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(200_000), oldPrice(30)), 0},
		"an approval that mints":      {ctxFor(t, usdc, 0, approve, uses(5_000_000)), models.SeverityMedium},
		"an ordinary approval":        {ctxFor(t, usdc, 0, approve, uses(46_000)), 0},
		"a big job elsewhere":         {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(5_000_000)), 0},
		"a tip of 5,000 gwei":         {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(200_000), tip(5000)), models.SeverityMedium},
		"a tip of 100 gwei":           {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(200_000), tip(100)), 0},
		"high tip, but little to pay": {ctxFor(t, router, 0, common.FromHex("0x12345678"), uses(10_000), tip(600)), 0},
	} {
		one(t, name, runAll(t, c.ac), "TXS-PATTERN-013", c.want)
	}
}

// Requests that hand a smart account over: a site can ask for them like for
// anything else.
func TestSmartAccountTakeover(t *testing.T) {
	self := func(data []byte) *interfaces.AnalysisContext {
		return calls(t, []models.Call{{To: user, Value: new(big.Int), Data: data}, {To: pool, Value: new(big.Int), Data: common.FromHex("0x4e71d92d")}})
	}
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity
	}{
		"a new owner":               {self(cd(t, "addOwnerAddress(address)", attacker)), models.SeverityHigh},
		"a new key":                 {self(cd(t, "addOwnerPublicKey(bytes32,bytes32)", [32]byte{1}, [32]byte{2})), models.SeverityHigh},
		"a module":                  {self(cd(t, "installModule(uint256,address,bytes)", big.NewInt(1), attacker, []byte{})), models.SeverityHigh},
		"something unknown":         {self(common.FromHex("0xdeadbeef")), models.SeverityMedium},
		"another account of mine":   {ctxFor(t, safe, 0, cd(t, "addOwnerAddress(address)", attacker)), models.SeverityHigh},
		"an unknown call elsewhere": {ctxFor(t, safe, 0, common.FromHex("0xdeadbeef")), 0},
		"a payment to myself":       {ctxFor(t, user, 1, nil), 0},
	} {
		one(t, name, runAll(t, c.ac), "TXS-PATTERN-004", c.want)
	}
}

// ERC-1155 tokens sent in bulk, as in the attack on Polymarket's users.
func TestBulkNFTSend(t *testing.T) {
	id, n := big.NewInt(7), big.NewInt(500)
	ref := models.AssetRef{Kind: models.AssetERC1155, Address: nft.Hex(), TokenID: "7"}
	data := cd(t, "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)", user, attacker, []*big.Int{id}, []*big.Int{n}, []byte{})
	got := runAll(t, ctxFor(t, nft, 0, data, code(map[common.Address]bool{nft: true, attacker: false}), sim([]models.AssetTransfer{moved(ref, user, attacker, n)}, []models.BalanceChange{held(ref, n, new(big.Int))}, nil)))
	has(t, got, "TXS-VALUE-005")
}

func TestScamsDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/scams.md")
	if err != nil {
		t.Fatal(err)
	}
	all, err := fixtures.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if strings.HasPrefix(s.Name, "scam-") && !strings.Contains(string(doc), "`"+s.Name+"`") {
			t.Errorf("%s is missing from docs/scams.md", s.Name)
		}
	}
}

// A fee of a few cents is no loss that deserves "don't sign this", and moving
// 0 tokens is none at all.
func TestNextToNothing(t *testing.T) {
	for wei, want := range map[int64]models.Severity{1_000_000_000: models.SeverityLow, 99_999_999_999_999: models.SeverityLow, 100_000_000_000_000: models.SeverityHigh} {
		got := runAll(t, ctxFor(t, drainer, wei, cd(t, "claim()"), sim(nil, nil, nil)))["TXS-VALUE-003"]
		if len(got) != 1 || got[0].Severity != want {
			t.Errorf("%d wei: %+v", wei, got)
		}
	}
	lacks(t, runAll(t, ctxFor(t, usdc, 0, cd(t, "withdraw(uint256)", big.NewInt(0)), sim([]models.AssetTransfer{erc20(usdc, user, common.Address{}, "0")}, nil, nil))), "TXS-VALUE-001", "TXS-VALUE-003", "TXS-VALUE-005")
	// A token on top is a loss, however small the ETH is.
	got := runAll(t, ctxFor(t, drainer, 1, cd(t, "claim()"), sim([]models.AssetTransfer{erc20(usdc, user, attacker, "1000")}, nil, nil)))["TXS-VALUE-003"]
	if len(got) != 1 || got[0].Severity != models.SeverityHigh {
		t.Errorf("a token on top: %+v", got)
	}
}

// Routers carry the steps of a swap with them. An approval in there is the
// router's own; a transferFrom, or a call for the signer's own smart account,
// can take the signer's tokens.
func TestStepsOfASwap(t *testing.T) {
	approve := cd(t, "approve(address,uint256)", attacker, big.NewInt(5))
	quiet := sim(nil, nil, nil)
	for name, c := range map[string]struct {
		ctx  *interfaces.AnalysisContext
		want models.Severity
	}{
		"a step of a swap":         {ctxFor(t, drainer, 0, cd(t, "swapThrough(uint256,bytes)", big.NewInt(1), approve), quiet), models.SeverityLow},
		"not simulated":            {ctxFor(t, drainer, 0, cd(t, "swapThrough(uint256,bytes)", big.NewInt(1), approve)), models.SeverityHigh},
		"takes the user's tokens":  {ctxFor(t, drainer, 0, cd(t, "swapThrough(uint256,bytes)", big.NewInt(1), cd(t, "transferFrom(address,address,uint256)", user, attacker, big.NewInt(5))), quiet), models.SeverityHigh},
		"for a smart account":      {ctxFor(t, drainer, 0, cd(t, "execute(bytes32,bytes)", [32]byte{1}, approve), quiet), models.SeverityHigh},
		"my own delegated account": {ctxFor(t, user, 0, cd(t, "swapThrough(uint256,bytes)", big.NewInt(1), approve), quiet), models.SeverityHigh},
	} {
		got := runAll(t, c.ctx)["TXS-PATTERN-008"]
		if len(got) == 0 || got[0].Severity != c.want {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
}
