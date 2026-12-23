//go:build integration

package integration

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/analyzer"
	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/internal/security/signature"
	"github.com/pri-3x/txshield/internal/simulator"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// The batch executor is embedded as bytecode; it must be the reviewed source.
func TestBatchCodeMatchesSource(t *testing.T) {
	getWorld(t) // compiles the contracts
	raw, err := os.ReadFile(filepath.Join(repoRoot(), "contracts", "out", "BatchExecutor.sol", "BatchExecutor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var art struct {
		DeployedBytecode struct {
			Object string `json:"object"`
		} `json:"deployedBytecode"`
	}
	if err := json.Unmarshal(raw, &art); err != nil {
		t.Fatal(err)
	}
	code := hexutil.MustDecode(art.DeployedBytecode.Object)
	code = code[:len(code)-2-int(binary.BigEndian.Uint16(code[len(code)-2:]))] // drop the metadata suffix
	if hexutil.Encode(code) != simulator.BatchCode {
		t.Fatal("internal/simulator/batch.go is not the compiled contracts/fixtures/BatchExecutor.sol")
	}
}

func batch(t *testing.T, from common.Address, calls ...models.CallRequest) *models.Transaction {
	t.Helper()
	x, err := models.ParseTransaction(models.TransactionRequest{ChainID: chainID, From: from.Hex(), Calls: calls}, models.ParseLimits{MaxCalldataBytes: 1 << 17})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func call(to common.Address, value *big.Int, data []byte) models.CallRequest {
	c := models.CallRequest{To: to.Hex(), Data: hexutil.Encode(data)}
	if value != nil {
		c.Value = models.QuantityFromBig(value)
	}
	return c
}

func TestBatchSimulation(t *testing.T) {
	w := getWorld(t)
	before := w.snapshot(t)
	amount := new(big.Int).Mul(big.NewInt(3), oneEther)
	good := batch(t, victim,
		call(w.token, nil, cd("transfer(address,uint256)", attacker, amount)),
		call(w.exchange, nil, cd("swap(address,address,uint256)", w.token, w.token2, amount)),
		call(poor, oneEther, nil),
	)
	// The last call fails, so nothing in the batch may count.
	bad := batch(t, victim,
		call(w.token, nil, cd("transfer(address,uint256)", attacker, amount)),
		call(w.reverter, nil, cd("swap(uint256)", big.NewInt(1))),
	)
	for name, s := range map[string]interfaces.Simulator{
		"anvil":        newAnvil(t, w),
		"rpc-simulate": simulator.NewRPCSimulate(w.registry(), 0),
		"rpc-trace":    simulator.NewRPCTrace(w.registry(), 0),
	} {
		t.Run(name, func(t *testing.T) {
			res := simulate(t, s, good)
			if res.Backend != name || res.Status != models.SimSuccess {
				t.Fatalf("%+v", res)
			}
			got := map[string]string{}
			for _, tr := range res.AssetTransfers {
				got[tr.Asset.Address+" "+tr.From+" "+tr.To] = string(tr.Amount)
			}
			for key, want := range map[string]*big.Int{
				w.token.Hex() + " " + victim.Hex() + " " + attacker.Hex():    amount,
				w.token.Hex() + " " + victim.Hex() + " " + w.exchange.Hex():  amount,
				w.token2.Hex() + " " + w.exchange.Hex() + " " + victim.Hex(): amount,
				" " + victim.Hex() + " " + poor.Hex():                        oneEther,
			} {
				if got[key] != want.String() {
					t.Errorf("transfer %q = %q, want %s (all: %v)", key, got[key], want, got)
				}
			}
			if name != "rpc-trace" {
				deltas := map[string]models.Quantity{}
				for _, b := range res.BalanceChanges {
					deltas[b.Asset.Address] = b.Delta
				}
				if deltas[w.token.Hex()] != models.Quantity("-"+new(big.Int).Mul(big.NewInt(2), amount).String()) || deltas[w.token2.Hex()] != models.QuantityFromBig(amount) || deltas[""] != models.Quantity("-"+oneEther.String()) {
					t.Errorf("balance changes = %v", deltas)
				}
			}
			res = simulate(t, s, bad)
			if res.Status != models.SimReverted || !strings.Contains(res.RevertReason, "EXPIRED") || len(res.AssetTransfers) != 0 {
				t.Fatalf("a failing call fails the batch: %+v", res)
			}
		})
	}
	if after := w.snapshot(t); after.block != before.block || after.victimNonce != before.victimNonce || after.victimToken.Cmp(before.victimToken) != 0 {
		t.Fatal("simulating a batch changed the real chain")
	}
}

// A Safe transaction is simulated as sent by the Safe, which is a contract.
func TestSafeSignatureSimulatesContractSender(t *testing.T) {
	w := getWorld(t)
	zero := common.Address{}.Hex()
	typed := `{"types":{"EIP712Domain":[{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
		"SafeTx":[{"name":"to","type":"address"},{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},{"name":"operation","type":"uint8"},{"name":"safeTxGas","type":"uint256"},{"name":"baseGas","type":"uint256"},{"name":"gasPrice","type":"uint256"},{"name":"gasToken","type":"address"},{"name":"refundReceiver","type":"address"},{"name":"nonce","type":"uint256"}]},
		"primaryType":"SafeTx","domain":{"chainId":31337,"verifyingContract":"` + w.exchange.Hex() + `"},
		"message":{"to":"` + w.token2.Hex() + `","value":"0","data":"` + hexutil.Encode(cd("transfer(address,uint256)", attacker, oneEther)) + `","operation":0,"safeTxGas":0,"baseGas":0,"gasPrice":0,"gasToken":"` + zero + `","refundReceiver":"` + zero + `","nonce":0}}`
	for name, s := range map[string]interfaces.Simulator{"anvil": newAnvil(t, w), "rpc-simulate": simulator.NewRPCSimulate(w.registry(), 0)} {
		t.Run(name, func(t *testing.T) {
			a, err := analyzer.Build(analyzer.BuildOptions{EngineVersion: "test", Chains: w.registry(), Inspector: evm.NewInspector(w.registry(), 0), Simulator: s})
			if err != nil {
				t.Fatal(err)
			}
			m, err := signature.Interpret(&models.SignatureInput{ChainID: chainID, From: victim, Method: models.SignTypedDataV4, TypedData: json.RawMessage(typed)})
			if err != nil {
				t.Fatal(err)
			}
			r, err := a.AnalyzeSignature(context.Background(), analyzer.SignatureRequest{Message: m})
			if err != nil {
				t.Fatal(err)
			}
			sim := r.Transaction.Simulation
			if sim.Status != models.SimSuccess || len(sim.AssetTransfers) != 1 || sim.AssetTransfers[0].From != w.exchange.Hex() || sim.AssetTransfers[0].Amount != models.QuantityFromBig(oneEther) {
				t.Fatalf("simulation = %+v", sim)
			}
			if sim.AssetTransfers[0].Asset.Symbol != "OTH" {
				t.Errorf("token label missing: %+v", sim.AssetTransfers[0].Asset)
			}
		})
	}
}
