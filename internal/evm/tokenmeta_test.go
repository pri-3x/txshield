package evm

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

func abiString(s string) []byte {
	out := common.LeftPadBytes(big.NewInt(32).Bytes(), 32)
	out = append(out, common.LeftPadBytes(big.NewInt(int64(len(s))).Bytes(), 32)...)
	return append(out, common.RightPadBytes([]byte(s), (len(s)+31)/32*32)...)
}

func TestParseSymbol(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{abiString("USDC"), "USDC"},
		{abiString("USD₮0"), "USD₮0"},
		{common.RightPadBytes([]byte("MKR"), 32), "MKR"},                           // bytes32 symbol
		{abiString("US\u202eDC"), "USDC"},                                          // bidi override stripped
		{abiString("A\u200bB C\n"), "ABC"},                                         // zero-width, space, newline stripped
		{abiString(strings.Repeat("X", 100)), strings.Repeat("X", MaxSymbolRunes)}, // capped
		{abiString("<script>"), "script"},
		{[]byte{1, 2, 3}, ""},
		{append(common.LeftPadBytes(big.NewInt(1<<20).Bytes(), 32), make([]byte, 32)...), ""}, // offset out of range
		{abiString("\xff\xfe"), ""},                                                           // invalid UTF-8
	}
	for _, c := range cases {
		if got := parseSymbol(c.in); got != c.want {
			t.Errorf("parseSymbol(%x) = %q, want %q", c.in, got, c.want)
		}
	}
}

type failingReader struct{ fakeReader }

func (*failingReader) CallContract(context.Context, *models.Transaction, *big.Int) ([]byte, error) {
	return nil, errors.New("connection refused")
}

func TestTotalSupply(t *testing.T) {
	tok := common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
	for name, c := range map[string]struct {
		calls map[string][]byte
		want  *big.Int
	}{
		"token":              {map[string][]byte{tok.Hex() + "|18160ddd": common.LeftPadBytes(big.NewInt(1000).Bytes(), 32)}, big.NewInt(1000)},
		"no such function":   {nil, nil},
		"not a number":       {map[string][]byte{tok.Hex() + "|18160ddd": {1, 2, 3}}, nil},
		"account, not token": {map[string][]byte{tok.Hex() + "|18160ddd": {}}, nil},
	} {
		got, err := TotalSupply(context.Background(), &fakeReader{calls: c.calls}, tok, nil)
		if err != nil || (got == nil) != (c.want == nil) || (got != nil && got.Cmp(c.want) != 0) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	if _, err := TotalSupply(context.Background(), &failingReader{}, tok, nil); err == nil {
		t.Error("a broken connection must not look like a token without a supply")
	}
}
