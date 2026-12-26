package simulator

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/pkg/models"
)

// batchNote is added to every batch simulation.
const batchNote = "The calls were simulated in order, as one all-or-nothing batch sent by the account itself. A wallet that sends them one by one can stop halfway."

// batchCode is the runtime code of contracts/fixtures/BatchExecutor.sol
// (without the metadata suffix). It is given to the sender's address inside a
// simulation only.
var batchCode = hexutil.MustDecode(BatchCode)

// BatchCode is batchCode as hex.
const BatchCode = "0x" +
	"608060405260043610610021575f3560e01c806334fcd5be1461009257610028565b3661002857005b630a85bd0160e11b6001600160e01b03195f35" +
	"161480610059575063f23a6e6160e01b6001600160e01b03195f3516145b80610075575063bc197c8160e01b6001600160e01b03195f3516145b1561" +
	"0090575f80356001600160e01b03191680825290602090f35b005b6100906100a03660046101ba565b3330146100ab575f80fd5b5f5b818110156101" +
	"b5575f808484848181106100c9576100c9610229565b90506020028101906100db919061023d565b6100e990602081019061025b565b6001600160a0" +
	"1b031685858581811061010457610104610229565b9050602002810190610116919061023d565b6020013586868681811061012c5761012c61022956" +
	"5b905060200281019061013e919061023d565b61014c906040810190610288565b60405161015a9291906102d2565b5f6040518083038185875af192" +
	"5050503d805f8114610194576040519150601f19603f3d011682016040523d82523d5f602084013e610199565b606091505b5091509150816101ab57" +
	"805160208201fd5b50506001016100ad565b505050565b5f80602083850312156101cb575f80fd5b823567ffffffffffffffff808211156101e2575f" +
	"80fd5b818501915085601f8301126101f5575f80fd5b813581811115610203575f80fd5b8660208260051b8501011115610217575f80fd5b60209290" +
	"920196919550909350505050565b634e487b7160e01b5f52603260045260245ffd5b5f8235605e19833603018112610251575f80fd5b919091019291" +
	"5050565b5f6020828403121561026b575f80fd5b81356001600160a01b0381168114610281575f80fd5b9392505050565b5f808335601e1984360301" +
	"811261029d575f80fd5b83018035915067ffffffffffffffff8211156102b7575f80fd5b6020019150368190038213156102cb575f80fd5b92509290" +
	"50565b818382375f910190815291905056fe"

type accountOverride struct {
	Code    *hexutil.Bytes `json:"code,omitempty"`
	Balance *hexutil.Big   `json:"balance,omitempty"`
}

// delegationPrefix marks an account that runs another contract's code (EIP-7702).
var delegationPrefix = common.FromHex("ef0100")

// senderCode returns the code that the sender's address has while the
// transaction runs, when that differs from now: the batch executor, or what an
// EIP-7702 authorization points to.
func senderCode(tx *models.Transaction) (code []byte, ok bool) {
	if tx.IsBatch() {
		return batchCode, true
	}
	delegate, ok := tx.Delegate()
	if !ok {
		return nil, false
	}
	if delegate == (common.Address{}) {
		return []byte{}, true
	}
	return append(append([]byte{}, delegationPrefix...), delegate[:]...), true
}

// overridesFor returns the state overrides a transaction needs, nil for none.
func overridesFor(tx *models.Transaction) map[common.Address]accountOverride {
	code, ok := senderCode(tx)
	if !ok {
		return nil
	}
	b := hexutil.Bytes(code)
	return map[common.Address]accountOverride{tx.From: {Code: &b}}
}
