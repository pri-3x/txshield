package analyzer

import (
	"context"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// historyTimeout bounds how long a report waits for earlier payments. They
// only ever add a finding.
const historyTimeout = 2500 * time.Millisecond

// payment reports whether the request is nothing but payments, and the tokens
// that it pays in. Only then does it matter whom the sender paid before.
func payment(tx *models.Transaction, decoded *models.DecodedCall) (tokens []common.Address, ok bool) {
	calls := core.TopCalls(tx, decoded)
	for _, c := range calls {
		switch {
		case c.Call == nil:
			return nil, false
		case c.Call.Kind == models.CallNativeTransfer:
		case c.Call.Kind == models.CallContract && (c.Call.Method == "transfer" || c.Call.Method == "transferFrom"):
			tokens = append(tokens, c.To)
		default:
			return nil, false
		}
	}
	return tokens, len(calls) > 0
}

// noHistory is what a report says when a payment's recipient could be compared
// only with the sender and with well-known addresses.
const noHistory = "earlier payments could not be read, so the recipient was not compared with addresses that were paid before"

// paidBefore returns the addresses that the sender recently sent tokens to, if
// the request is a payment, and a warning when that could not be found out.
func (a *Analyzer) paidBefore(ctx context.Context, tx *models.Transaction, decoded *models.DecodedCall, block uint64) (map[common.Address]bool, string) {
	tokens, ok := payment(tx, decoded)
	if !ok || a.d.Chains == nil || block == 0 {
		return nil, "" // not a payment, or a server without a network: the report says that
	}
	r, err := a.d.Chains.Reader(tx.ChainID)
	if err != nil {
		return nil, ""
	}
	h, ok := r.(interfaces.PaymentHistory)
	if !ok {
		return nil, noHistory
	}
	tokens = evm.PaymentTokens(tx.ChainID, tokens)
	if len(tokens) == 0 {
		return nil, noHistory // the network's own currency leaves no trace
	}
	ctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	paid, err := h.PaidBefore(ctx, tx.From, tokens, block)
	if err != nil {
		return nil, noHistory
	}
	return paid, ""
}

func symbols(meta map[common.Address]tokenMeta) map[common.Address]string {
	out := make(map[common.Address]string, len(meta))
	for a, m := range meta {
		out[a] = m.symbol
	}
	return out
}
