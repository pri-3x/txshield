package evm

import (
	"encoding/json"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Taken from Ethereum, transaction 0x2f8ab3c2…abfe3. The account that signed
// it has run the code of this contract ever since.
const realAuthorization = `{"chainId":"0x1","address":"0xb94b392b61c16ddb7118849d4970570c07f75dd1","nonce":"0x0","yParity":"0x1",
	"r":"0xe048f3acb7fa2b31ee3675377104428070bc664e484cffeedce01f10621c8c5e","s":"0x3757ab188acbb1cb095fa23df610b20cf9284f046946ceb916cf84ec8bb9a38d"}`

func TestAuthority(t *testing.T) {
	var a SignedAuthorization
	if err := json.Unmarshal([]byte(realAuthorization), &a); err != nil {
		t.Fatal(err)
	}
	if who, err := a.Authority(); err != nil || who != common.HexToAddress("0x91aeb04E3c3868DA2285C4E7386d75AbE38949B0") {
		t.Fatalf("signed by %s, %v", who, err)
	}
	other := a
	other.Nonce = 1
	if who, err := other.Authority(); err == nil && who == common.HexToAddress("0x91aeb04E3c3868DA2285C4E7386d75AbE38949B0") {
		t.Error("another authorization has another signer")
	}
	for name, change := range map[string]func(*SignedAuthorization){
		"no signature":    func(a *SignedAuthorization) { a.R = nil },
		"no network":      func(a *SignedAuthorization) { a.ChainID = nil },
		"impossible sign": func(a *SignedAuthorization) { a.YParity = 27 },
	} {
		bad := a
		change(&bad)
		if _, err := bad.Authority(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
