package analyzer

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// historyChain knows whom the sender paid.
type historyChain struct {
	supplyChain
	paid  map[common.Address]bool // nil: the endpoint refuses
	asked int
}

func (c *historyChain) Reader(uint64) (interfaces.ChainReader, error) { return c, nil }
func (c *historyChain) PaidBefore(_ context.Context, _ common.Address, _ []common.Address, block uint64) (map[common.Address]bool, error) {
	c.asked++
	if c.paid == nil || block != 77 {
		return nil, errors.New("exceed maximum block range")
	}
	return c.paid, nil
}

// $76 million were lost to look-alike addresses in the year to July 2026.
func TestPaymentToALookAlike(t *testing.T) {
	real, fake := common.HexToAddress("0xbaf4b1af7e3b560d937da0458514552b6495f8b5"), common.HexToAddress("0xbaff2f13638c04b10f8119760b2d2ae86b08f8b5")
	transfer := func(to common.Address) []byte {
		return append(append(common.FromHex("a9059cbb"), common.LeftPadBytes(to[:], 32)...), common.LeftPadBytes([]byte{9}, 32)...)
	}
	run := func(c *historyChain, tx *models.Transaction) *models.RiskReport {
		t.Helper()
		a, err := Build(BuildOptions{Chains: c, Inspector: erc20Inspector{}})
		if err != nil {
			t.Fatal(err)
		}
		tx.ChainID, tx.From = 1, from
		r, err := a.Analyze(context.Background(), Request{Tx: tx})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	known := func() *historyChain { return &historyChain{paid: map[common.Address]bool{real: true}} }
	flagged := func(r *models.RiskReport) bool {
		return slices.ContainsFunc(r.Findings, func(f models.Finding) bool { return f.RuleID == "TXS-INTERACT-007" })
	}
	looked := func(r *models.RiskReport) bool { return slices.Contains(r.EnabledChecks, "payment-history") }

	if r := run(known(), &models.Transaction{To: &usdc, Value: new(big.Int), Data: transfer(fake)}); !flagged(r) || r.Risk.Score < 80 || !looked(r) {
		t.Errorf("tokens to the fake: %d %v", r.Risk.Score, r.EnabledChecks)
	}
	if r := run(known(), &models.Transaction{To: &fake, Value: big.NewInt(1)}); !flagged(r) {
		t.Errorf("ETH to the fake: %d", r.Risk.Score)
	}
	if r := run(known(), &models.Transaction{To: &usdc, Value: new(big.Int), Data: transfer(real)}); flagged(r) || !looked(r) {
		t.Errorf("tokens to the real one: %+v", r.Findings)
	}
	// Without the history the report must not say that it was checked.
	if r := run(&historyChain{}, &models.Transaction{To: &usdc, Value: new(big.Int), Data: transfer(fake)}); flagged(r) || looked(r) || !slices.Contains(r.Warnings, noHistory) {
		t.Errorf("no history: %v", r.EnabledChecks)
	}
	// Whom somebody paid is nobody's business when it is not a payment.
	c := known()
	run(c, &models.Transaction{To: &usdc, Value: new(big.Int), Data: append(common.FromHex("095ea7b3"), transfer(fake)[4:]...)})
	if c.asked != 0 {
		t.Error("the history was read for an approval")
	}
}
