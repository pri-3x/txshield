package evm

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

func TestPaidBefore(t *testing.T) {
	owner, friend, poison, token := common.Address{1}, common.Address{2}, common.Address{3}, common.Address{4}
	word := func(b []byte) string { return hexutil.Encode(common.LeftPadBytes(b, 32)) }
	var asked []string
	limit := uint64(10_000)
	_, c := newNode(t, func(m string, p []json.RawMessage) (int, any, *RPCError) {
		if m != "eth_getLogs" {
			return 0, "0x1", nil
		}
		var q struct {
			FromBlock, ToBlock hexutil.Uint64
			Address            []common.Address
			Topics             []common.Hash
		}
		if err := json.Unmarshal(p[0], &q); err != nil {
			t.Error(err)
		}
		asked = append(asked, fmt.Sprintf("%d-%d", q.FromBlock, q.ToBlock))
		if len(q.Topics) != 2 || q.Topics[1] != common.BytesToHash(owner[:]) || len(q.Address) != 1 || q.Address[0] != token {
			t.Errorf("query: %+v", q)
		}
		if uint64(q.ToBlock-q.FromBlock) >= limit {
			return 0, nil, &RPCError{Code: -32701, Message: "exceed maximum block range: 10000"}
		}
		log := func(to common.Address, n int64) any {
			return map[string]any{"topics": []string{topicTransfer.Hex(), word(owner[:]), word(to[:])}, "data": word(big.NewInt(n).Bytes())}
		}
		return 0, []any{log(friend, 5), log(poison, 0), map[string]any{"topics": []string{topicTransfer.Hex(), word(owner[:])}, "data": "0x"}}, nil
	})
	for range 2 {
		paid, err := c.PaidBefore(context.Background(), owner, []common.Address{token}, 100_000)
		if err != nil || len(paid) != 1 || !paid[friend] {
			t.Fatalf("a payment of nothing is not a payment: %v %v", paid, err)
		}
	}
	// The endpoint's limit is learned once.
	if got := strings.Join(asked, " "); got != "50001-100000 90501-100000 90501-100000" {
		t.Errorf("asked for %s", got)
	}
	if paid, err := c.PaidBefore(context.Background(), owner, []common.Address{token}, 5); err != nil || !paid[friend] || asked[len(asked)-1] != "0-5" {
		t.Errorf("a young chain: %v %v %v", paid, err, asked)
	}
	limit = 1
	if paid, err := c.PaidBefore(context.Background(), owner, []common.Address{token}, 100_000); err == nil || paid != nil {
		t.Errorf("no answer must not look like an empty history: %v", paid)
	}
	if _, err := c.PaidBefore(context.Background(), owner, nil, 100_000); err == nil {
		t.Error("asking for no token would ask for all of them")
	}
}

func TestPaymentTokens(t *testing.T) {
	if got := PaymentTokens(1, []common.Address{stables[0]}); len(got) != 2 {
		t.Errorf("%v", got)
	}
	if got := PaymentTokens(11155111, nil); len(got) != 0 {
		t.Errorf("%v", got)
	}
	many := make([]common.Address, 30)
	if got := PaymentTokens(1, many); len(got) != 10 || many[8] != (common.Address{}) {
		t.Errorf("%d tokens; the caller's list must stay as it is", len(got))
	}
}
