//go:build integration

package integration

import (
	"context"
	"math/big"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/internal/simulator"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// On chains with EIP-7708 (Amsterdam; live on Sepolia) every native transfer
// also writes a log that looks like a token transfer. It must be reported as
// one native transfer, not as a token leaving the wallet.
func TestNativeTransferLogs(t *testing.T) {
	requireTools(t)
	const sepolia = 11155111 // Anvil picks a fork's rules by chain ID
	url := "http://127.0.0.1:" + strconv.Itoa(freePort())
	cmd := exec.CommandContext(t.Context(), "anvil", "--host", "127.0.0.1", "--port", url[len("http://127.0.0.1:"):],
		"--chain-id", strconv.Itoa(sepolia), "--hardfork", "amsterdam", "--silent")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ctx := context.Background()
	node, err := evm.DialLocal(ctx, url, evm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if _, err := node.BlockNumber(ctx); err == nil {
			break
		}
		if i > 100 {
			t.Fatal("anvil did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// A contract that passes on whatever it is sent:
	// call(gas, poor, callvalue, 0, 0, 0, 0)
	forwarder := common.HexToAddress("0x000000000000000000000000000000000000F0F0")
	code := append(append(common.FromHex("5f5f5f5f3473"), poor.Bytes()...), common.FromHex("5af100")...)
	if err := node.Call(ctx, nil, "anvil_setCode", forwarder, hexutil.Bytes(code)); err != nil {
		t.Fatal(err)
	}
	if err := node.Call(ctx, nil, "anvil_mine"); err != nil {
		t.Fatal(err)
	}

	reg := evm.NewRegistry(map[uint64]string{sepolia: url}, evm.Options{})
	fork := simulator.NewAnvil(reg, simulator.AnvilOptions{Workers: 1})
	t.Cleanup(fork.Close)
	for name, s := range map[string]interfaces.Simulator{
		"anvil":        fork,
		"rpc-simulate": simulator.NewRPCSimulate(reg, 0),
		"rpc-trace":    simulator.NewRPCTrace(reg, 0),
	} {
		t.Run(name, func(t *testing.T) {
			res := simulate(t, s, &models.Transaction{ChainID: sepolia, From: victim, To: &forwarder, Value: big.NewInt(7)})
			if res.Backend != name || res.Status != models.SimSuccess {
				t.Fatalf("%+v", res)
			}
			if len(res.AssetTransfers) != 2 {
				t.Fatalf("want two native transfers, got %+v", res.AssetTransfers)
			}
			for i, want := range [][2]common.Address{{victim, forwarder}, {forwarder, poor}} {
				tr := res.AssetTransfers[i]
				if tr.Asset.Kind != models.AssetNative || tr.From != want[0].Hex() || tr.To != want[1].Hex() || tr.Amount != "7" {
					t.Errorf("transfer %d = %+v", i, tr)
				}
			}
			if name != "rpc-trace" && (len(res.BalanceChanges) != 1 || res.BalanceChanges[0].Delta != "-7") {
				t.Errorf("balance changes %+v", res.BalanceChanges)
			}
			if len(res.Logs) != 0 {
				t.Errorf("no contract emitted a log: %+v", res.Logs)
			}
			if name == "anvil" && res.Completeness != models.CompletenessFull {
				t.Errorf("incomplete: %v", res.IncompleteReasons)
			}
		})
	}
}
