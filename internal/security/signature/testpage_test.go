package signature

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
)

// Every message that MetaMask's public test page asks a wallet to sign,
// recorded on 27 December 2026 (https://github.com/MetaMask/test-dapp, licence
// in testdata). The page is where MetaMask tries out its own scam warnings.
func TestMessagesOfMetaMasksTestPage(t *testing.T) {
	want := map[string]string{
		"Eth Sign / SIGN": "004",

		"PPOM - Malicious Batching and Queueing / SIGN MALICIOUS X10 BATCH":         "001", // the approval rules judge the spender
		"PPOM - Malicious Transactions and Signatures / MALICIOUS SEAPORT":          "003",
		"PPOM - Malicious Transactions and Signatures / MALICIOUS TRADE ORDER":      "010",
		"PPOM - Malicious Warning Bypasses / MALICIOUS PERMIT WITH INTEGER ADDRESS": "001 008",

		"Malformed Signatures / EMPTY DOMAIN":                    "008",
		"Malformed Signatures / EXTRA DATA NOT TYPED":            "008",
		"Malformed Signatures / INVALID PRIMARY TYPE":            "005 008",
		"Malformed Signatures / INVALID TYPE":                    "005 008",
		"Malformed Signatures / INVALID VERIFYING CONTRACT TYPE": "008",
		"Malformed Signatures / NO PRIMARY TYPE DEFINED":         "005 008",

		"Personal Sign / SIGN":                                         "",
		"Sign In With Ethereum / SIGN IN WITH ETHEREUM":                "",
		"Sign In With Ethereum / SIGN IN WITH ETHEREUM (BAD ACCOUNT)":  "",
		"Sign In With Ethereum / SIGN IN WITH ETHEREUM (BAD DOMAIN)":   "006",
		"Sign In With Ethereum / SIGN IN WITH ETHEREUM (MALFORMED)":    "006",
		"Sign In With Ethereum / SIGN IN WITH ETHEREUM (W/ RESOURCES)": "",

		"Sign Permit / SIGN":                             "001",
		"Sign Typed Data / SIGN":                         "",
		"Sign Typed Data V3 / SIGN":                      "",
		"Sign Typed Data V4 / SIGN":                      "",
		"Sign Typed Data Variants / BLUR - ORDER":        "009", // not the type that Blur really uses
		"Sign Typed Data Variants / PERMITBATCH":         "001",
		"Sign Typed Data Variants / PERMITSINGLE":        "001",
		"Sign Typed Data Variants / SEAPORT - BULKORDER": "",
	}
	raw, err := os.ReadFile("testdata/metamask-test-page.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Name   string
		Method models.SignatureMethod
		Params []json.RawMessage
		Origin string
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if len(all) != len(want) {
		t.Fatalf("%d messages, want %d", len(all), len(want))
	}
	for _, x := range all {
		t.Run(x.Name, func(t *testing.T) {
			rules, ok := want[x.Name]
			if !ok {
				t.Fatal("no expectation")
			}
			in := &models.SignatureInput{ChainID: 1, From: common.HexToAddress("0x28C6c06298d514Db089934071355E5743bf21d60"), Method: x.Method, Origin: x.Origin}
			content := x.Params[1]
			if x.Method == models.SignPersonal || x.Method == models.SignTypedData { // these put the content first
				content = x.Params[0]
			}
			var text string
			switch isText := json.Unmarshal(content, &text) == nil; {
			case isText && x.Method.IsTypedData():
				in.TypedData = json.RawMessage(text)
			case isText:
				in.Message = text
			default:
				in.TypedData = content
			}
			wantRules(t, judgeWith(t, interpret(t, in), market), strings.Fields(rules)...)
		})
	}
}
