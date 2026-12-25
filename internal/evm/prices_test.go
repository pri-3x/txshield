package evm

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

// poolReader answers the multicall that Prices sends, from a set of pools.
type poolReader struct {
	fakeReader
	t       *testing.T
	answers map[string][]byte // target address + selector
	calls   int
}

func (p *poolReader) CallContract(_ context.Context, tx *models.Transaction, _ *big.Int) ([]byte, error) {
	p.calls++
	m := multicallABI.Methods["aggregate3"]
	args, err := m.Inputs.Unpack(tx.Data[4:])
	if err != nil {
		p.t.Fatal(err)
	}
	type result struct {
		Success    bool
		ReturnData []byte
	}
	var out []result
	for _, c := range args[0].([]struct {
		Target       common.Address `json:"target"`
		AllowFailure bool           `json:"allowFailure"`
		CallData     []byte         `json:"callData"`
	}) {
		key := c.Target.Hex() + common.Bytes2Hex(c.CallData[:4])
		if len(c.CallData) == 36 {
			key += common.BytesToAddress(c.CallData[4:]).Hex()
		}
		a, ok := p.answers[key]
		out = append(out, result{ok, a})
	}
	enc, err := m.Outputs.Pack(out)
	if err != nil {
		p.t.Fatal(err)
	}
	return enc, nil
}

func words(vs ...*big.Int) []byte {
	var out []byte
	for _, v := range vs {
		out = append(out, common.LeftPadBytes(v.Bytes(), 32)...)
	}
	return out
}

func ether(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

func TestPoolAddresses(t *testing.T) {
	// The factories on Ethereum name these pools for LINK and WETH.
	link := common.HexToAddress("0x514910771AF9Ca656af840dff83E8264EcF986CA")
	if got := v2Pair(link, wrappedNative).Hex(); got != "0xa2107FA5B38d9bbd2C461D6EDf11B11A50F6b974" {
		t.Errorf("V2 pair = %s", got)
	}
	if got := v3Pool(wrappedNative, link, 3000).Hex(); got != "0xa6Cc3C2531FdaA6Ae1A3CA84c2855806728693e8" {
		t.Errorf("V3 pool = %s", got)
	}
}

func TestPrices(t *testing.T) {
	low, high := common.HexToAddress("0x0000000000000000000000000000000000000101"), common.HexToAddress("0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF")
	shallow, viaUSDC := common.HexToAddress("0x0000000000000000000000000000000000000102"), common.HexToAddress("0x0000000000000000000000000000000000000103")
	usdc := stables[0]
	answers := map[string][]byte{}
	v2 := func(token, quote common.Address, tokens, quotes *big.Int) {
		_, _, first := sorted(token, quote)
		if !first {
			tokens, quotes = quotes, tokens
		}
		answers[v2Pair(token, quote).Hex()+"0902f1ac"] = words(tokens, quotes, big.NewInt(1))
	}
	v3 := func(token, quote common.Address, fee int64, sqrt int64, held *big.Int) {
		pool := v3Pool(token, quote, fee)
		answers[pool.Hex()+"3850c7bd"] = words(new(big.Int).Lsh(big.NewInt(sqrt), 96))
		answers[pool.Hex()+"1a686502"] = words(big.NewInt(1))
		answers[quote.Hex()+"70a08231"+pool.Hex()] = words(held)
	}
	// 1 USDC = 1/2000 ETH, with 100 ETH in the pool.
	v2(usdc, wrappedNative, big.NewInt(200_000_000_000), ether(100))
	// token1 per token0 is sqrt squared: 4 WETH per low, and 4 high per WETH.
	v3(low, wrappedNative, 3000, 2, ether(50))
	v2(low, wrappedNative, ether(1), ether(10)) // a smaller pool with another price
	v3(high, wrappedNative, 500, 2, ether(50))
	v2(shallow, wrappedNative, ether(1000), ether(4))
	v2(viaUSDC, usdc, ether(1000), big.NewInt(100_000_000_000))

	r := &poolReader{t: t, answers: answers}
	got, err := Prices(context.Background(), r, 1, []common.Address{low, high, shallow, viaUSDC, low}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.calls != 1 {
		t.Errorf("%d calls to the chain, want one", r.calls)
	}
	for name, c := range map[string]struct {
		token  common.Address
		amount *big.Int
		want   *big.Int
		depth  *big.Int
	}{
		"WETH":                      {wrappedNative, ether(3), ether(3), nil},
		"USDC":                      {usdc, big.NewInt(2_000_000_000), ether(1), ether(100)},
		"the deeper of two pools":   {low, ether(1), ether(4), ether(50)},
		"a token after the quote":   {high, ether(4), ether(1), ether(50)},
		"a token traded for dollar": {viaUSDC, ether(20), ether(1), ether(50)},
	} {
		p, ok := got[c.token]
		if !ok || p.Of(c.amount).Cmp(c.want) != 0 || (c.depth == nil) != (p.Depth == nil) || c.depth != nil && p.Depth.Cmp(c.depth) != 0 {
			t.Errorf("%s: %+v, worth %s, want %s", name, p, p.Of(c.amount), c.want)
		}
	}
	if _, ok := got[shallow]; ok {
		t.Error("a pool with little money in it must not set a price")
	}
	if got, err := Prices(context.Background(), r, 137, []common.Address{low}, nil); got != nil || err != nil || r.calls != 1 {
		t.Errorf("another network: %v %v", got, err)
	}
	if _, err := Prices(context.Background(), &failingReader{}, 1, []common.Address{low}, nil); err == nil {
		t.Error("an unreachable endpoint must be an error")
	}
}
