package analyzer

import (
	"context"
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// supplyChain answers totalSupply() and nothing else.
type supplyChain struct {
	interfaces.ChainRegistry
	interfaces.ChainReader
	supply *big.Int // nil: the endpoint is down
	asked  *big.Int // the block that was read
}

func (c *supplyChain) Reader(uint64) (interfaces.ChainReader, error) { return c, nil }
func (c *supplyChain) ResolveBlock(context.Context, models.BlockRef) (models.BlockInfo, error) {
	return models.BlockInfo{Number: 77}, nil
}
func (c *supplyChain) CallContract(_ context.Context, tx *models.Transaction, blk *big.Int) ([]byte, error) {
	if common.Bytes2Hex(tx.Data) != "18160ddd" || c.supply == nil {
		return nil, errors.New("connection refused")
	}
	c.asked = blk
	return common.LeftPadBytes(c.supply.Bytes(), 32), nil
}

type erc20Inspector struct{}

func (erc20Inspector) Inspect(_ context.Context, _ uint64, a common.Address, _ uint64) (*models.ContractInfo, error) {
	return &models.ContractInfo{Address: a.Hex(), IsContract: true, Standards: []string{"erc20"}}, nil
}

// The extension stops a request from a score of 20 up.
func TestApprovalOfMoreThanExistsIsStopped(t *testing.T) {
	spender := common.HexToAddress("0xe50a2dbc466d01a34c3e8b7e8e45fce4f7da39e6")
	approve := func(chain *supplyChain, amount uint64) *models.RiskReport {
		t.Helper()
		a, err := Build(BuildOptions{Chains: chain, Inspector: erc20Inspector{}})
		if err != nil {
			t.Fatal(err)
		}
		data := append(common.FromHex("095ea7b3"), common.LeftPadBytes(spender[:], 32)...)
		data = append(data, common.LeftPadBytes(new(big.Int).SetUint64(amount).Bytes(), 32)...)
		r, err := a.Analyze(context.Background(), Request{Tx: &models.Transaction{ChainID: 1, From: from, To: &usdc, Value: new(big.Int), Data: data}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	chain := &supplyChain{supply: big.NewInt(46_000_000_000_000_000)}
	if r := approve(chain, math.MaxUint64); r.Risk.Score < 20 || len(r.Findings) != 1 || r.Findings[0].RuleID != "TXS-APPROVAL-002" {
		t.Errorf("score %d, findings %v", r.Risk.Score, ruleIDs(r.Findings))
	}
	if chain.asked == nil || chain.asked.Uint64() != 77 {
		t.Errorf("read at block %v, want the block of the analysis", chain.asked)
	}
	if r := approve(chain, 100_000_000); r.Risk.Score != 0 {
		t.Errorf("approving 100 USDC scored %d: %v", r.Risk.Score, ruleIDs(r.Findings))
	}
	if r := approve(&supplyChain{}, math.MaxUint64); !strings.Contains(strings.Join(r.Warnings, "\n"), "supply of 1 token(s) could not be read") {
		t.Errorf("warnings = %q", r.Warnings)
	}
}
