package evm

import (
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// SignedAuthorization is an entry of a transaction's EIP-7702 list, as nodes
// return it.
type SignedAuthorization struct {
	ChainID *hexutil.Big   `json:"chainId"`
	Address common.Address `json:"address"`
	Nonce   hexutil.Uint64 `json:"nonce"`
	YParity hexutil.Uint64 `json:"yParity"`
	R       *hexutil.Big   `json:"r"`
	S       *hexutil.Big   `json:"s"`
}

// Authority returns the account that signed the authorization. Anyone can
// carry someone else's authorization in a transaction.
func (a SignedAuthorization) Authority() (common.Address, error) {
	if a.ChainID == nil || a.R == nil || a.S == nil || a.YParity > 1 {
		return common.Address{}, errors.New("incomplete authorization")
	}
	r, s := (*big.Int)(a.R), (*big.Int)(a.S)
	if !crypto.ValidateSignatureValues(byte(a.YParity), r, s, true) {
		return common.Address{}, errors.New("invalid signature")
	}
	body, err := rlp.EncodeToBytes([]any{(*big.Int)(a.ChainID), a.Address, uint64(a.Nonce)})
	if err != nil {
		return common.Address{}, err
	}
	sig := make([]byte, 65)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:64])
	sig[64] = byte(a.YParity)
	pub, err := crypto.SigToPub(crypto.Keccak256([]byte{0x05}, body), sig)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(*pub), nil
}
