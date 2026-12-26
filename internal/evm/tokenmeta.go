package evm

import (
	"context"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
)

var selSymbol = common.FromHex("95d89b41")

// MaxSymbolRunes bounds a token symbol taken from a contract.
const MaxSymbolRunes = 16

// TokenMetadata reads a token's self-reported symbol and decimals at blk.
//
// Both values come from the token contract and are display hints only: any
// contract can claim to be "USDC" with 6 decimals. Callers must label them
// as unverified and never trust a token because of them. The only decision they
// may lead to is a warning about a token that imitates another one. Missing or
// malformed values are returned empty (symbol "", decimals nil); only
// infrastructure failures are errors.
func TokenMetadata(ctx context.Context, r interfaces.ChainReader, token common.Address, blk *big.Int) (string, *uint8, error) {
	out, ok, err := staticCall(ctx, r, token, selSymbol, blk)
	if err != nil {
		return "", nil, err
	}
	symbol := ""
	if ok {
		symbol = parseSymbol(out)
	}
	var decimals *uint8
	out, ok, err = staticCall(ctx, r, token, selDecimals, blk)
	if err != nil {
		return "", nil, err
	}
	if ok && len(out) == 32 {
		if d, ok := boundedWord(out, 77); ok {
			v := uint8(d) //nolint:gosec // boundedWord guarantees 0 <= d <= 77
			decimals = &v
		}
	}
	return symbol, decimals, nil
}

// TotalSupply reads how many base units of a token exist at blk. It returns
// nil when the contract has no readable supply; only infrastructure failures
// are errors.
//
// The value is self-reported. It may only be used to judge the size of a
// permission over that same token: a contract that lies about its supply
// hides nothing but the risk to its own, worthless token.
func TotalSupply(ctx context.Context, r interfaces.ChainReader, token common.Address, blk *big.Int) (*big.Int, error) {
	out, ok, err := staticCall(ctx, r, token, selTotalSupply, blk)
	if err != nil || !ok || len(out) != 32 {
		return nil, err
	}
	return new(big.Int).SetBytes(out), nil
}

// TokenBalance reads how many base units of an ERC-20 token owner holds at
// blk. It returns nil when the contract does not say; only infrastructure
// failures are errors. Like the supply, it is self-reported and may only be
// used to judge a permission over that same token.
func TokenBalance(ctx context.Context, r interfaces.ChainReader, token, owner common.Address, blk *big.Int) (*big.Int, error) {
	data := append(append([]byte{}, selBalanceOf...), common.LeftPadBytes(owner[:], 32)...)
	out, ok, err := staticCall(ctx, r, token, data, blk)
	if err != nil || !ok || len(out) != 32 {
		return nil, err
	}
	return new(big.Int).SetBytes(out), nil
}

// parseSymbol decodes an ABI `string` return value, or the `bytes32` that
// some older tokens return, and keeps only printable characters.
func parseSymbol(out []byte) string {
	var raw []byte
	switch {
	case len(out) >= 64:
		o, ok := boundedWord(out[:32], len(out)-32)
		if !ok {
			return ""
		}
		n, ok := boundedWord(out[o:o+32], len(out)-o-32)
		if !ok {
			return ""
		}
		raw = out[o+32 : o+32+n]
	case len(out) == 32:
		raw = []byte(strings.TrimRight(string(out), "\x00"))
	default:
		return ""
	}
	if !utf8.Valid(raw) {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, c := range string(raw) {
		// Letters, digits, currency signs (USD₮), and common punctuation
		// only: no spaces, control, format (bidi, zero-width), or
		// combining characters.
		allowed := unicode.IsLetter(c) || unicode.IsDigit(c) || unicode.Is(unicode.Sc, c) || strings.ContainsRune(".-_+", c)
		if !allowed {
			continue
		}
		if n == MaxSymbolRunes {
			break
		}
		b.WriteRune(c)
		n++
	}
	return b.String()
}

// boundedWord reads a 32-byte big-endian word as an int in [0, max].
func boundedWord(word []byte, max int) (int, bool) {
	if max < 0 {
		return 0, false
	}
	v := new(big.Int).SetBytes(word)
	if v.Cmp(big.NewInt(int64(max))) > 0 {
		return 0, false
	}
	return int(v.Int64()), true
}
