package analyzer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

func metaTxJSON(from, data string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
		"MetaTransaction":[{"name":"nonce","type":"uint256"},{"name":"from","type":"address"},{"name":"functionSignature","type":"bytes"}]},
		"primaryType":"MetaTransaction","domain":{"name":"USD Coin","chainId":1,"verifyingContract":"%s"},
		"message":{"nonce":0,"from":"%s","functionSignature":"%s"}}`, sigToken, from, data))
}

// A message that has someone else send a call for the signer is judged by what
// that call does.
func TestRelayedCall(t *testing.T) {
	usdc := models.AssetRef{Kind: models.AssetERC20, Address: sigToken}
	sim := &recordingSimulator{fakeSimulator: fakeSimulator{res: &models.SimulationResult{Backend: "fixture", Status: models.SimSuccess, Completeness: models.CompletenessFull, ChainID: 1,
		AssetTransfers: []models.AssetTransfer{{Asset: usdc, From: sigUser, To: sigSpender, Amount: "500"}},
		BalanceChanges: []models.BalanceChange{
			{Owner: sigUser, Asset: usdc, Before: "500", After: "0", Delta: "-500"},
			{Owner: sigSpender, Asset: usdc, Before: "0", After: "500", Delta: "500"},
		}}}}
	word := func(hex string) string { return strings.Repeat("0", 64-len(hex)) + hex }
	send := analyzeSig(t, signatureAnalyzer(t, sim), models.SignatureInput{TypedData: metaTxJSON(sigUser, "0xa9059cbb"+word(sigSpender[2:])+word("1f4"))})
	if len(sim.got) != 1 || sim.got[0].From.Hex() != sigUser || sim.got[0].To.Hex() != sigToken {
		t.Fatalf("the call must be simulated as sent by the signer: %+v", sim.got)
	}
	if !sigRules(send)["TXS-VALUE-005"] || send.Signature.Kind != models.SignatureRelayedTransaction {
		t.Fatalf("sending everything must count: %v %+v", sigRules(send), send.Signature)
	}
	if len(send.Outgoing) != 1 || send.Outgoing[0].Amount != "500" || len(send.Incoming) != 0 {
		t.Fatalf("what leaves = %+v, what comes = %+v", send.Outgoing, send.Incoming)
	}

	// Without a simulation nothing is found, which must not look like nothing wrong.
	for name, s := range map[string]interfaces.Simulator{
		"no simulator":  nil,
		"it failed":     fakeSimulator{err: errors.New("down")},
		"it reverts":    fakeSimulator{res: &models.SimulationResult{Status: models.SimReverted, Completeness: models.CompletenessFull}},
		"it saw little": fakeSimulator{res: &models.SimulationResult{Status: models.SimSuccess, Completeness: models.CompletenessNone}},
	} {
		blind := analyzeSig(t, signatureAnalyzer(t, s), models.SignatureInput{TypedData: metaTxJSON(sigUser, "0x12345678")})
		if blind.Risk.Score < 20 || !sigRules(blind)["TXS-SIGN-005"] || blind.Risk.Confidence != models.ConfidenceLow {
			t.Errorf("%s: %d %v", name, blind.Risk.Score, sigRules(blind))
		}
	}

	approve := "0x095ea7b3" + word(sigSpender[2:]) + strings.Repeat("f", 64)
	grant := analyzeSig(t, signatureAnalyzer(t, nil, sigSpender), models.SignatureInput{TypedData: metaTxJSON(sigUser, approve)})
	if len(grant.Approvals) != 1 || !grant.Approvals[0].Unlimited || grant.Risk.Score < 80 || !sigRules(grant)["TXS-APPROVAL-005"] {
		t.Fatalf("a permission given by the call must count: %+v %d %v", grant.Approvals, grant.Risk.Score, sigRules(grant))
	}
}
