package evm

import (
	"context"
	"errors"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

var topicTransfer = common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")

// historySpans are how many blocks to look back, in the order they are tried:
// about a week and about a day on Ethereum. Free endpoints refuse the first.
var historySpans = []uint64{50_000, 9_500}

// PaymentTokens adds the tokens that most payments are made in, which is where
// earlier recipients are found.
func PaymentTokens(chainID uint64, tokens []common.Address) []common.Address {
	const maxTokens = 8
	out := tokens[:min(len(tokens), maxTokens):min(len(tokens), maxTokens)]
	if chainID == pricedChain {
		for _, s := range stables {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// PaidBefore returns the addresses that owner sent any of the tokens to in the
// time before block. Payments of nothing do not count: anyone can put those
// into someone else's history.
func (c *Client) PaidBefore(ctx context.Context, owner common.Address, tokens []common.Address, block uint64) (map[common.Address]bool, error) {
	if len(tokens) == 0 {
		return nil, errors.New("no tokens to look for")
	}
	var logs []struct {
		Topics []common.Hash `json:"topics"`
		Data   hexutil.Bytes `json:"data"`
	}
	var err error
	for i := int(c.historySpan.Load()); i < len(historySpans); i++ {
		from := uint64(0)
		if span := historySpans[i]; block >= span {
			from = block - span + 1
		}
		err = c.Call(ctx, &logs, "eth_getLogs", map[string]any{
			"fromBlock": hexutil.EncodeUint64(from), "toBlock": hexutil.EncodeUint64(block), "address": tokens,
			"topics": []any{topicTransfer, common.BytesToHash(owner[:])},
		})
		if err == nil {
			c.historySpan.Store(int32(i)) //nolint:gosec // index of a two-element list
			break
		}
		if ctx.Err() != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	out := map[common.Address]bool{}
	for _, l := range logs {
		if len(l.Topics) != 3 || new(common.Hash).Cmp(common.BytesToHash(l.Data)) == 0 {
			continue
		}
		out[common.BytesToAddress(l.Topics[2][:])] = true
	}
	return out, nil
}
