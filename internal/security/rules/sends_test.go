package rules

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

var (
	nft     = common.HexToAddress("0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D")
	fixed18 = big.NewInt(1e18)
)

func eth(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), fixed18) }

// held is what the sender has of an asset before and after.
func held(a models.AssetRef, before, after *big.Int) models.BalanceChange {
	return models.BalanceChange{Owner: user.Hex(), Asset: a, Before: models.QuantityFromBig(before), After: models.QuantityFromBig(after), Delta: models.QuantityFromBig(new(big.Int).Sub(after, before))}
}

func coin(tok common.Address) models.AssetRef {
	return models.AssetRef{Kind: models.AssetERC20, Address: tok.Hex()}
}

var native = models.AssetRef{Kind: models.AssetNative}

func moved(a models.AssetRef, from, to common.Address, amount *big.Int) models.AssetTransfer {
	return models.AssetTransfer{Asset: a, From: from.Hex(), To: to.Hex(), Amount: models.QuantityFromBig(amount)}
}

func calls(t *testing.T, list []models.Call, opts ...opt) *interfaces.AnalysisContext {
	t.Helper()
	tx := &models.Transaction{ChainID: 1, From: user, Value: new(big.Int)}
	tx.SetCalls(list)
	return build(t, tx, interfaces.DecodeOptions{}, opts...)
}

func prices(ac *interfaces.AnalysisContext) {
	one := big.NewInt(1)
	ac.Prices = map[common.Address]interfaces.TokenPrice{
		weth: {Wei: one, Units: one},
		dai:  {Wei: one, Units: big.NewInt(2000), Depth: eth(500)},
	}
}

func TestWholeBalanceSends(t *testing.T) {
	send := func(n *big.Int) models.Call {
		return models.Call{To: dai, Value: new(big.Int), Data: cd(t, "transfer(address,uint256)", attacker, n)}
	}
	pay := func(n *big.Int) models.Call { return models.Call{To: attacker, Value: n} }
	router02 := common.HexToAddress("0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D")
	for name, c := range map[string]struct {
		ac   *interfaces.AnalysisContext
		want models.Severity // 0: no finding
	}{
		"all of a token":       {calls(t, []models.Call{send(eth(100))}, sim(nil, []models.BalanceChange{held(coin(dai), eth(100), new(big.Int))}, nil)), models.SeverityMedium},
		"nearly all":           {calls(t, []models.Call{send(eth(90))}, sim(nil, []models.BalanceChange{held(coin(dai), eth(100), eth(10))}, nil)), models.SeverityMedium},
		"in two parts":         {calls(t, []models.Call{send(eth(50)), send(eth(45))}, sim(nil, []models.BalanceChange{held(coin(dai), eth(100), eth(5))}, nil)), models.SeverityMedium},
		"half of it":           {calls(t, []models.Call{send(eth(50))}, sim(nil, []models.BalanceChange{held(coin(dai), eth(100), eth(50))}, nil)), 0},
		"nearly all the ETH":   {calls(t, []models.Call{pay(eth(99))}, sim(nil, []models.BalanceChange{held(native, eth(100), eth(1))}, nil)), models.SeverityMedium},
		"some ETH":             {calls(t, []models.Call{pay(eth(1))}, sim(nil, []models.BalanceChange{held(native, eth(100), eth(99))}, nil)), 0},
		"a few cents of ETH":   {calls(t, []models.Call{pay(big.NewInt(1e14))}, sim(nil, []models.BalanceChange{held(native, big.NewInt(1e14), new(big.Int))}, nil)), models.SeverityLow},
		"a cent of DAI":        {calls(t, []models.Call{send(big.NewInt(1e16))}, prices, sim(nil, []models.BalanceChange{held(coin(dai), big.NewInt(1e16), new(big.Int))}, nil)), models.SeverityLow},
		"selling all of it":    {calls(t, []models.Call{{To: router02, Value: new(big.Int), Data: cd(t, "swapExactTokensForETH(uint256,uint256,address[],address,uint256)", eth(100), eth(1), []common.Address{dai, weth}, user, eth(1))}}, sim(nil, []models.BalanceChange{held(coin(dai), eth(100), new(big.Int))}, nil)), models.SeverityLow},
		"spending all the ETH": {calls(t, []models.Call{{To: router02, Value: eth(99), Data: cd(t, "swapExactETHForTokens(uint256,address[],address,uint256)", eth(1), []common.Address{weth, dai}, user, eth(1))}}, sim(nil, []models.BalanceChange{held(native, eth(100), eth(1))}, nil)), 0},
		"a send that failed":   {calls(t, []models.Call{send(eth(100)), pay(eth(1))}, sim(nil, []models.BalanceChange{held(native, eth(100), eth(99))}, nil)), 0},
	} {
		got := runAll(t, c.ac)["TXS-VALUE-005"]
		if c.want == 0 {
			if len(got) > 0 {
				t.Errorf("%s: %s", name, got[0].Description)
			}
			continue
		}
		if len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
}

func TestNFTSends(t *testing.T) {
	ape := models.AssetRef{Kind: models.AssetERC721, Address: nft.Hex(), TokenID: "7"}
	send := func(sig string, contract bool) []models.Finding {
		return runAll(t, ctxFor(t, nft, 0, cd(t, sig, user, attacker, big.NewInt(7)), sim([]models.AssetTransfer{moved(ape, user, attacker, big.NewInt(1))}, nil, nil), func(ac *interfaces.AnalysisContext) {
			ac.ContractsKnown = true
			ac.Contracts[nft] = &models.ContractInfo{IsContract: true}
			ac.Contracts[attacker] = &models.ContractInfo{IsContract: contract}
		}))["TXS-VALUE-005"]
	}
	for _, sig := range []string{"transferFrom(address,address,uint256)", "safeTransferFrom(address,address,uint256)"} {
		if f := send(sig, false); len(f) != 1 || f[0].Severity != models.SeverityMedium {
			t.Errorf("%s to an account: %+v", sig, f)
		}
		if f := send(sig, true); len(f) != 0 { // how NFTs are staked
			t.Errorf("%s to a contract: %+v", sig, f)
		}
	}
}

// Calls that look like plain transfers can hide a payment to their target.
func TestPaymentHiddenAmongTransfers(t *testing.T) {
	inner := cd(t, "transfer(address,uint256)", attacker, big.NewInt(1))
	type sub struct {
		Target       common.Address
		AllowFailure bool
		Value        *big.Int
		CallData     []byte
	}
	aggregate := func(v int64) []byte {
		return cd(t, "aggregate3Value((address target, bool allowFailure, uint256 value, bytes callData)[] calls)", []sub{{attacker, true, big.NewInt(v), nil}})
	}
	keeps := func(to common.Address) opt {
		return sim([]models.AssetTransfer{moved(native, user, to, big.NewInt(100))}, nil, nil)
	}
	has(t, runAll(t, ctxFor(t, drainer, 100, cd(t, "multicall(bytes[])", [][]byte{inner}), keeps(drainer))), "TXS-VALUE-003")
	has(t, runAll(t, ctxFor(t, drainer, 100, aggregate(1), keeps(drainer))), "TXS-VALUE-003")
	has(t, runAll(t, ctxFor(t, drainer, 100, aggregate(100), keeps(drainer))), "TXS-VALUE-003") // not the real Multicall3
	has(t, runAll(t, ctxFor(t, multicall3, 100, aggregate(1), keeps(multicall3))), "TXS-VALUE-003")
	lacks(t, runAll(t, ctxFor(t, multicall3, 100, aggregate(100), keeps(multicall3))), "TXS-VALUE-003")
}

func TestPositionPaidOutToSomeoneElse(t *testing.T) {
	type params struct {
		TokenId    *big.Int //nolint:revive // the ABI package derives this name
		Recipient  common.Address
		Amount0Max *big.Int
		Amount1Max *big.Int
	}
	npm := common.HexToAddress("0xC36442b4a4522E871399CD717aBDD847Ab11FE88")
	collect := func(to common.Address) []byte {
		return cd(t, "collect((uint256 tokenId, address recipient, uint128 amount0Max, uint128 amount1Max) params)", params{big.NewInt(1), to, big.NewInt(9), big.NewInt(9)})
	}
	unwrap := func(to common.Address) []byte {
		return cd(t, "multicall(bytes[])", [][]byte{collect(common.Address{}), cd(t, "unwrapWETH9(uint256,address)", big.NewInt(1), to)})
	}
	paid := func(to common.Address) opt {
		return sim([]models.AssetTransfer{erc20(usdc, pool, to, "1000")}, nil, nil)
	}
	has(t, runAll(t, ctxFor(t, npm, 0, collect(attacker), paid(attacker))), "TXS-VALUE-003")
	has(t, runAll(t, ctxFor(t, npm, 0, unwrap(attacker), paid(attacker))), "TXS-VALUE-003")
	lacks(t, runAll(t, ctxFor(t, npm, 0, collect(user), paid(user))), "TXS-VALUE-003")
	lacks(t, runAll(t, ctxFor(t, npm, 0, unwrap(user), paid(user))), "TXS-VALUE-003")
}

func TestUnfairTrades(t *testing.T) {
	trade := func(changes ...models.BalanceChange) map[string][]models.Finding {
		return runAll(t, ctxFor(t, router, 0, cd(t, "claim()"), prices, sim(nil, changes, nil)))
	}
	gives := held(native, eth(100), eth(90)) // 10 ETH
	gets := func(n int64) models.BalanceChange { return held(coin(dai), new(big.Int), eth(n)) }
	lacks(t, trade(gives, gets(19_000)), "TXS-VALUE-006")
	lacks(t, trade(gives, gets(10_100)), "TXS-VALUE-006") // a bad price, but not absurd
	half := trade(gives, gets(9_000))
	has(t, half, "TXS-VALUE-006")
	tenth := trade(gives, gets(1_000))
	has(t, tenth, "TXS-VALUE-006")
	if half["TXS-VALUE-006"][0].Confidence != models.ConfidenceMedium || tenth["TXS-VALUE-006"][0].Confidence != models.ConfidenceHigh {
		t.Error("the bigger the gap, the surer the finding")
	}
	// Something without a market may be worth anything.
	lacks(t, trade(gives, gets(1), held(coin(usdc), new(big.Int), eth(1))), "TXS-VALUE-006")
	// Small change is not worth a warning, and nothing back is TXS-VALUE-003.
	lacks(t, trade(held(native, eth(1), new(big.Int).Sub(eth(1), big.NewInt(1e15))), gets(0)), "TXS-VALUE-006")
	lacks(t, trade(gives), "TXS-VALUE-006")
	// A pile of tokens counts for no more than their market could pay (500 ETH).
	lacks(t, trade(held(coin(dai), eth(1_000_000_000), new(big.Int)), held(native, new(big.Int), eth(300))), "TXS-VALUE-006")
}

func TestOwnershipOfOtherContracts(t *testing.T) {
	for _, data := range [][]byte{cd(t, "setOwner(address)", attacker), cd(t, "setOwner(bytes32,address)", [32]byte{1}, attacker), cd(t, "grantRole(bytes32,address)", [32]byte{}, attacker)} {
		has(t, runAll(t, ctxFor(t, drainer, 0, data)), "TXS-PATTERN-004")
	}
}
