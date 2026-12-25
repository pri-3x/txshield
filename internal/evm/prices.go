package evm

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Token prices come from the Uniswap V2 and V3 pools on Ethereum, all in one
// eth_call through Multicall3. They answer one question: is what comes back
// worth roughly what is given away? They are not exact, and a pool can be
// manipulated, so a price only ever adds a finding, and only pools with real
// money in them count.

const pricedChain = 1

// MaxPricedTokens bounds how many tokens of one request are priced.
const MaxPricedTokens = 8

// minDepthWei is how much a pool must hold on the other side of the token
// (5 ETH). Below that a price means little.
var minDepthWei = new(big.Int).Mul(big.NewInt(5), big.NewInt(1e18))

var (
	multicall3    = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")
	wrappedNative = common.HexToAddress("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")
	// Tokens that others are commonly traded against, besides WETH.
	stables = []common.Address{
		common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"), // USDC
		common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7"), // USDT
	}

	v2Factory  = common.HexToAddress("0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f")
	v2InitHash = common.FromHex("96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f")
	v3Factory  = common.HexToAddress("0x1F98431c8aD98523631AE4a59f267346ea31F984")
	v3InitHash = common.FromHex("e34f199b19b2b4f47f68442619d555527d244f78a3297ea89325f843f87b8b54")
	v3Fees     = []int64{100, 500, 3000, 10000}

	selGetReserves = common.FromHex("0902f1ac")
	selSlot0       = common.FromHex("3850c7bd")
	selLiquidity   = common.FromHex("1a686502")
	two192         = new(big.Int).Lsh(big.NewInt(1), 192)
)

var multicallABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(`[{"name":"aggregate3","type":"function","stateMutability":"payable",
"inputs":[{"name":"calls","type":"tuple[]","components":[{"name":"target","type":"address"},{"name":"allowFailure","type":"bool"},{"name":"callData","type":"bytes"}]}],
"outputs":[{"name":"returnData","type":"tuple[]","components":[{"name":"success","type":"bool"},{"name":"returnData","type":"bytes"}]}]}]`))
	if err != nil {
		panic(err) // a constant
	}
	return a
}()

type multicallCall struct {
	Target       common.Address
	AllowFailure bool
	CallData     []byte
}

// sorted returns the pool's token order, and whether token comes first.
func sorted(token, quote common.Address) (a, b common.Address, tokenFirst bool) {
	if token.Cmp(quote) < 0 {
		return token, quote, true
	}
	return quote, token, false
}

func v2Pair(token, quote common.Address) common.Address {
	a, b, _ := sorted(token, quote)
	return crypto.CreateAddress2(v2Factory, crypto.Keccak256Hash(a[:], b[:]), v2InitHash)
}

func v3Pool(token, quote common.Address, fee int64) common.Address {
	a, b, _ := sorted(token, quote)
	key := append(append(common.LeftPadBytes(a[:], 32), common.LeftPadBytes(b[:], 32)...), common.LeftPadBytes(big.NewInt(fee).Bytes(), 32)...)
	return crypto.CreateAddress2(v3Factory, crypto.Keccak256Hash(key), v3InitHash)
}

// market is one token/quote pair and where its answers are in the batch.
type market struct {
	token, quote common.Address
	at           int
}

// Prices reads what tokens trade for in the chain's native currency at blk. A
// token without a pool that holds enough is missing from the result. Chains
// other than Ethereum have no prices.
func Prices(ctx context.Context, r interfaces.ChainReader, chainID uint64, tokens []common.Address, blk *big.Int) (map[common.Address]interfaces.TokenPrice, error) {
	if chainID != pricedChain || len(tokens) == 0 {
		return nil, nil
	}
	var calls []multicallCall
	var markets []market
	ask := func(token, quote common.Address) {
		markets = append(markets, market{token, quote, len(calls)})
		calls = append(calls, multicallCall{v2Pair(token, quote), true, selGetReserves})
		for _, fee := range v3Fees {
			pool := v3Pool(token, quote, fee)
			calls = append(calls, multicallCall{pool, true, selSlot0}, multicallCall{pool, true, selLiquidity},
				multicallCall{quote, true, append(append([]byte{}, selBalanceOf...), common.LeftPadBytes(pool[:], 32)...)})
		}
	}
	for _, s := range stables {
		ask(s, wrappedNative)
	}
	seen := map[common.Address]bool{wrappedNative: true, stables[0]: true, stables[1]: true}
	n := 0
	for _, t := range tokens {
		if seen[t] || n == MaxPricedTokens {
			continue
		}
		seen[t] = true
		n++
		ask(t, wrappedNative)
		for _, s := range stables {
			ask(t, s)
		}
	}
	data, err := multicallABI.Pack("aggregate3", calls)
	if err != nil {
		return nil, err
	}
	to := multicall3
	raw, err := r.CallContract(ctx, &models.Transaction{To: &to, Data: data, Value: new(big.Int)}, blk)
	if err != nil {
		return nil, err
	}
	var results []struct {
		Success    bool
		ReturnData []byte
	}
	if err := multicallABI.UnpackIntoInterface(&results, "aggregate3", raw); err != nil || len(results) != len(calls) {
		return nil, fmt.Errorf("unexpected answer from the multicall contract")
	}
	word := func(i, w int) *big.Int {
		if d := results[i].ReturnData; results[i].Success && len(d) >= 32*(w+1) {
			return new(big.Int).SetBytes(d[32*w : 32*(w+1)])
		}
		return new(big.Int)
	}

	one := big.NewInt(1)
	out := map[common.Address]interfaces.TokenPrice{wrappedNative: {Wei: one, Units: one}}
	// The stable coins come first, so that their own price is known when
	// another token's is converted.
	for _, m := range markets {
		quote, ok := out[m.quote]
		if !ok {
			continue
		}
		offer := func(paid, units, held *big.Int) {
			if paid.Sign() == 0 || units.Sign() == 0 {
				return
			}
			p := interfaces.TokenPrice{Wei: new(big.Int).Mul(paid, quote.Wei), Units: new(big.Int).Mul(units, quote.Units), Depth: quote.Of(held)}
			if best, ok := out[m.token]; p.Depth.Cmp(minDepthWei) >= 0 && (!ok || p.Depth.Cmp(best.Depth) > 0) {
				out[m.token] = p
			}
		}
		_, _, first := sorted(m.token, m.quote)
		r0, r1 := word(m.at, 0), word(m.at, 1)
		if !first {
			r0, r1 = r1, r0
		}
		offer(r1, r0, r1)
		for i := range v3Fees {
			at := m.at + 1 + 3*i
			sqrt, liquidity, held := word(at, 0), word(at+1, 0), word(at+2, 0)
			if liquidity.Sign() == 0 {
				continue
			}
			// slot0 holds sqrt(token1 per token0) * 2^96.
			square := new(big.Int).Mul(sqrt, sqrt)
			if first {
				offer(square, two192, held)
			} else {
				offer(two192, square, held)
			}
		}
	}
	return out, nil
}
