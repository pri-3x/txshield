package simulator

import (
	"context"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

type sentCall struct {
	From, To            string
	Value, Gas          string
	Input, Data         string
	MaxFeePerGas        string
	MaxPriorityFeePerGa string `json:"maxPriorityFeePerGas"`
}

type sentPayload struct {
	BlockStateCalls []struct {
		BlockOverrides map[string]string            `json:"blockOverrides"`
		StateOverrides map[string]map[string]string `json:"stateOverrides"`
		Calls          []sentCall                   `json:"calls"`
	} `json:"blockStateCalls"`
}

const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

func transferLog(tok, from, to common.Address, n int64) map[string]any {
	return map[string]any{"address": tok.Hex(), "topics": []string{transferTopic, addrWord(from), addrWord(to)}, "data": amountWord(n)}
}

func done(logs ...any) map[string]any {
	if logs == nil {
		logs = []any{}
	}
	return map[string]any{"status": "0x1", "gasUsed": "0x5208", "returnData": amountWord(0), "logs": logs}
}

// chain answers eth_simulateV1 with what answer returns for the request.
func chain(t *testing.T, answer func(p sentPayload, n int) (any, *evm.RPCError)) *simNode {
	t.Helper()
	node := &simNode{}
	node.handle = func(m string, ps []json.RawMessage, n int) (any, *evm.RPCError) {
		if m == "eth_getBlockByNumber" {
			return map[string]any{
				"number": "0x100", "hash": "0x" + strings.Repeat("ab", 32), "timestamp": "0x64", "baseFeePerGas": "0x3b9aca00", "gasLimit": "0x1c9c380",
				"miner": attacker.Hex(), "mixHash": "0x" + strings.Repeat("cd", 32),
			}, nil
		}
		if r, e, ok := baseHandler(m); ok {
			return r, e
		}
		var p sentPayload
		if err := json.Unmarshal(ps[0], &p); err != nil {
			t.Error(err)
		}
		return answer(p, n)
	}
	return node
}

func simulate(t *testing.T, node *simNode, tx *models.Transaction) *models.SimulationResult {
	t.Helper()
	res, err := newSim(t, node).Simulate(context.Background(), interfaces.SimulationRequest{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A contract that compares the block's values with zero must not be able to
// tell that it is being simulated.
func TestSimulationLooksReal(t *testing.T) {
	node := chain(t, func(p sentPayload, _ int) (any, *evm.RPCError) {
		b := p.BlockStateCalls[0]
		for k, want := range map[string]string{"baseFeePerGas": "0x3b9aca00", "prevRandao": "0x" + strings.Repeat("cd", 32), "feeRecipient": strings.ToLower(attacker.Hex())} {
			if strings.ToLower(b.BlockOverrides[k]) != want {
				t.Errorf("%s is %q, want %s", k, b.BlockOverrides[k], want)
			}
		}
		if len(b.Calls) != 2 {
			t.Fatalf("calls: %+v", b.Calls)
		}
		top, tx := b.Calls[0], b.Calls[1]
		if !strings.EqualFold(tx.From, sender.Hex()) || tx.Gas != "0xf42400" || tx.MaxFeePerGas == "" || tx.MaxPriorityFeePerGa == "" {
			t.Errorf("the transaction does not look real: %+v", tx)
		}
		fee, _ := new(big.Int).SetString(tx.MaxFeePerGas[2:], 16)
		if want := new(big.Int).Mul(fee, big.NewInt(defaultGas)); top.Value != "0x"+want.Text(16) || !strings.EqualFold(top.To, sender.Hex()) {
			t.Errorf("gas money: %+v, want 0x%s", top, want.Text(16))
		}
		return []any{map[string]any{"calls": []any{paidGas, done()}}}, nil
	})
	if res := simulate(t, node, drainTx()); res.Backend != "rpc-simulate" || res.Status != models.SimSuccess {
		t.Fatalf("%+v", res)
	}
}

// Some senders cannot be given money, and some endpoints know no overrides.
func TestPlainSimulationWhenTheRealOneIsRefused(t *testing.T) {
	node := chain(t, func(p sentPayload, n int) (any, *evm.RPCError) {
		if n == 1 {
			return nil, &evm.RPCError{Code: -32602, Message: "unknown field"}
		}
		if b := p.BlockStateCalls[0]; len(b.Calls) != 1 || len(b.BlockOverrides) != 0 {
			t.Errorf("the second try must be plain: %+v", b)
		}
		return []any{map[string]any{"calls": []any{done()}}}, nil
	})
	if res := simulate(t, node, drainTx()); res.Backend != "rpc-simulate" || res.Status != models.SimSuccess {
		t.Fatalf("%+v", res)
	}
}

// buying answers like a market that sells 500 tokens for 1 ETH, and then lets
// resale decide what happens when they are sent back.
func buying(t *testing.T, resale map[string]any) *simNode {
	t.Helper()
	bought := done(
		map[string]any{"address": "0xfffffffffffffffffffffffffffffffffffffffe", "topics": []string{transferTopic, addrWord(sender), addrWord(drainer)}, "data": amountWord(1e18)},
		// from the market through a router
		transferLog(token, attacker, drainer, 500), transferLog(token, drainer, sender, 500))
	return chain(t, func(p sentPayload, n int) (any, *evm.RPCError) {
		if n == 1 {
			return []any{map[string]any{"calls": []any{paidGas, bought}}}, nil
		}
		if len(p.BlockStateCalls) != 2 {
			t.Fatalf("no second block: %+v", p)
		}
		later := p.BlockStateCalls[1]
		if later.BlockOverrides["time"] != "0xa0" { // 100 + 60 seconds
			t.Errorf("sale at %q", later.BlockOverrides["time"])
		}
		c := later.Calls[0]
		if want := "0xa9059cbb" + addrWord(attacker)[2:] + amountWord(500)[2:]; c.Input != want && c.Data != want || !strings.EqualFold(c.From, sender.Hex()) || !strings.EqualFold(c.To, token.Hex()) {
			t.Errorf("sale: %+v", c)
		}
		have := func(n int64) map[string]any {
			return map[string]any{"status": "0x1", "gasUsed": "0x1", "returnData": amountWord(n), "logs": []any{}}
		}
		return []any{
			map[string]any{"calls": []any{paidGas, have(0), bought, have(500)}},
			map[string]any{"calls": []any{resale}},
		}, nil
	})
}

func TestBoughtTokensAreSoldAgain(t *testing.T) {
	refused := map[string]any{"status": "0x0", "gasUsed": "0x1", "returnData": "0x", "logs": []any{}, "error": map[string]any{"code": 3, "message": "execution reverted"}}
	for name, c := range map[string]struct {
		resale  map[string]any
		arrived models.Quantity
		refused bool
	}{
		"honest":           {done(transferLog(token, sender, attacker, 500)), "500", false},
		"keeps nearly all": {done(transferLog(token, sender, attacker, 5), transferLog(token, sender, drainer, 495)), "5", false},
		"says yes only":    {done(), "0", false},
		"refuses":          {refused, "0", true},
	} {
		res := simulate(t, buying(t, c.resale), drainTx())
		if len(res.Resales) != 1 {
			t.Fatalf("%s: %+v", name, res.Resales)
		}
		if r := res.Resales[0]; r.Token != token.Hex() || r.To != attacker.Hex() || r.Amount != "500" || r.Arrived != c.arrived || r.Refused != c.refused {
			t.Errorf("%s: %+v", name, r)
		}
		if len(res.BalanceChanges) != 2 || res.BalanceChanges[1].After != "500" {
			t.Errorf("%s: balances must not include the sale: %+v", name, res.BalanceChanges)
		}
	}
}

func TestWhatIsSoldAgain(t *testing.T) {
	x := func(tok, from, to common.Address, n string) models.AssetTransfer {
		return models.AssetTransfer{Asset: models.AssetRef{Kind: models.AssetERC20, Address: tok.Hex()}, From: from.Hex(), To: to.Hex(), Amount: models.Quantity(n)}
	}
	pay := x(drainer, sender, attacker, "1")
	for name, c := range map[string]struct {
		in   []models.AssetTransfer
		want []models.TokenResale
	}{
		"an airdrop":          {[]models.AssetTransfer{x(token, attacker, sender, "5")}, nil},
		"newly made":          {[]models.AssetTransfer{pay, x(token, common.Address{}, sender, "5")}, nil},
		"straight from it":    {[]models.AssetTransfer{pay, x(token, attacker, sender, "5")}, []models.TokenResale{{Token: token.Hex(), To: attacker.Hex(), Amount: "5"}}},
		"partly passed on":    {[]models.AssetTransfer{pay, x(token, attacker, sender, "5"), x(token, sender, drainer, "2")}, []models.TokenResale{{Token: token.Hex(), To: attacker.Hex(), Amount: "3"}}},
		"passed on entirely":  {[]models.AssetTransfer{pay, x(token, attacker, sender, "5"), x(token, sender, drainer, "5")}, nil},
		"round trip of money": {[]models.AssetTransfer{pay, x(token, attacker, drainer, "5"), x(token, drainer, attacker, "5"), x(token, attacker, sender, "5")}, []models.TokenResale{{Token: token.Hex(), To: drainer.Hex(), Amount: "5"}}},
	} {
		got := resales(sender, c.in)
		if len(got) != len(c.want) || len(got) == 1 && got[0] != c.want[0] {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// An account handed to a contract runs that contract's code from the same
// transaction on.
func TestDelegatedAccountRunsItsNewCode(t *testing.T) {
	tx := drainTx()
	tx.Authorizations = []models.Authorization{{ChainID: new(big.Int), Delegate: attacker}}
	want := "0xef0100" + strings.ToLower(attacker.Hex()[2:])
	node := chain(t, func(p sentPayload, _ int) (any, *evm.RPCError) {
		found := false
		for a, o := range p.BlockStateCalls[0].StateOverrides {
			found = found || strings.EqualFold(a, sender.Hex()) && strings.EqualFold(o["code"], want)
		}
		if !found {
			t.Errorf("overrides: %+v", p.BlockStateCalls[0].StateOverrides)
		}
		return []any{map[string]any{"calls": []any{paidGas, done()}}}, nil
	})
	simulate(t, node, tx)
}
