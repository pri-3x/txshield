package simulator

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/pkg/models"
)

// By default a node simulates with a base fee, a gas price, and a random value
// of zero, and with an enormous amount of gas. None of that ever happens in a
// real block, so a dishonest contract can look at it and behave well only while
// it is being simulated. The types here make a simulated transaction look like
// a real one.

// blockOverride sets what contracts see of the block they run in.
type blockOverride struct {
	BaseFee      *hexutil.Big    `json:"baseFeePerGas,omitempty"`
	FeeRecipient *common.Address `json:"feeRecipient,omitempty"`
	Random       *common.Hash    `json:"prevRandao,omitempty"`
	Time         *hexutil.Uint64 `json:"time,omitempty"`
}

// feeArgs is a call that pays for its gas.
type feeArgs struct {
	evm.CallArgs
	MaxFee *hexutil.Big `json:"maxFeePerGas,omitempty"`
	Tip    *hexutil.Big `json:"maxPriorityFeePerGas,omitempty"`
}

const (
	// defaultGas is used when the request names no gas limit. Ethereum
	// allows at most 2^24 (EIP-7825).
	defaultGas = 16_000_000
	topUpGas   = 100_000
	// resaleDelay is how long after the transaction a token is sold again:
	// honest tokens may refuse a sale within the same block.
	resaleDelay = 60
)

// bank is an address nobody uses. It pays the sender's gas, so that the
// simulated fee neither needs nor changes what the sender has.
var bank = common.HexToAddress("0x7853686965c164000000000000000000BA2c0001")

// lifelike is a simulated transaction that looks real from the inside.
type lifelike struct {
	block  *blockOverride
	topUp  feeArgs
	tx     feeArgs
	states map[common.Address]accountOverride
}

// newLifelike returns nil when the block is unknown or has no base fee.
func newLifelike(tx *models.Transaction, block models.BlockInfo) *lifelike {
	base, ok := new(big.Int).SetString(block.BaseFee, 10)
	if !ok || base.Sign() <= 0 {
		return nil
	}
	tip := big.NewInt(100_000_000) // 0.1 gwei
	maxFee := new(big.Int).Add(new(big.Int).Lsh(base, 1), tip)
	gas := uint64(defaultGas)
	if tx.Gas != nil {
		gas = *tx.Gas
	}
	if limit := block.GasLimit; limit > 2*topUpGas && gas > limit-2*topUpGas {
		gas = limit - 2*topUpGas
	}
	fee := new(big.Int).Mul(maxFee, new(big.Int).SetUint64(gas))

	l := &lifelike{block: &blockOverride{BaseFee: (*hexutil.Big)(base)}, states: map[common.Address]accountOverride{}}
	if block.Miner != (common.Address{}) {
		l.block.FeeRecipient = &block.Miner
	}
	if block.Random != (common.Hash{}) {
		l.block.Random = &block.Random
	}
	for a, o := range overridesFor(tx) {
		l.states[a] = o
	}
	l.states[bank] = accountOverride{Balance: (*hexutil.Big)(new(big.Int).Lsh(fee, 1))}

	sender, from := tx.From, bank
	small := hexutil.Uint64(topUpGas)
	l.topUp = feeArgs{CallArgs: evm.CallArgs{From: &from, To: &sender, Value: (*hexutil.Big)(fee), Gas: &small}}
	l.tx = feeArgs{CallArgs: evm.ArgsFor(tx), MaxFee: (*hexutil.Big)(maxFee), Tip: (*hexutil.Big)(tip)}
	g := hexutil.Uint64(gas)
	l.tx.Gas = &g
	return l
}

// around returns the simulated block with calls before and after the
// transaction, and the position of the transaction among its calls. A nil
// lifelike gives a plain simulation.
func (l *lifelike) around(tx *models.Transaction, before, after []evm.CallArgs) (simBlock, int) {
	b := simBlock{}
	if l == nil {
		b.StateOverrides = overridesFor(tx)
	} else {
		b.StateOverrides, b.BlockOverrides = l.states, l.block
		b.Calls = append(b.Calls, l.topUp)
	}
	for _, c := range before {
		b.Calls = append(b.Calls, feeArgs{CallArgs: c})
	}
	at := len(b.Calls)
	if l == nil {
		b.Calls = append(b.Calls, feeArgs{CallArgs: evm.ArgsFor(tx)})
	} else {
		b.Calls = append(b.Calls, l.tx)
	}
	for _, c := range after {
		b.Calls = append(b.Calls, feeArgs{CallArgs: c})
	}
	return b, at
}

// maxResales bounds how many received tokens are sold again.
const maxResales = 4

// resales returns the sales to try: every fungible token that owner bought
// goes back to where it came from. Only what was bought counts, so nothing is
// tried when owner gives nothing.
func resales(owner common.Address, transfers []models.AssetTransfer) []models.TokenResale {
	o := owner.Hex()
	paid := false
	for _, t := range transfers {
		paid = paid || t.From == o
	}
	if !paid {
		return nil
	}
	var out []models.TokenResale
	at := map[string]int{}
	sums := map[string]*big.Int{}
	for _, t := range transfers {
		if t.Asset.Kind != models.AssetERC20 || (t.To != o && t.From != o) {
			continue
		}
		amt, ok := new(big.Int).SetString(string(t.Amount), 10)
		if !ok {
			continue
		}
		if sums[t.Asset.Address] == nil {
			sums[t.Asset.Address] = new(big.Int)
		}
		if t.From == o {
			sums[t.Asset.Address].Sub(sums[t.Asset.Address], amt)
			continue
		}
		sums[t.Asset.Address].Add(sums[t.Asset.Address], amt)
		if _, seen := at[t.Asset.Address]; seen {
			continue
		}
		from := origin(t, transfers)
		if from == (common.Address{}).Hex() || from == o || len(out) == maxResales {
			continue // newly made tokens did not come out of a market
		}
		at[t.Asset.Address] = len(out)
		out = append(out, models.TokenResale{Token: t.Asset.Address, To: from})
	}
	kept := out[:0]
	for _, r := range out {
		if n := sums[r.Token]; n.Sign() > 0 {
			r.Amount = models.QuantityFromBig(n)
			kept = append(kept, r)
		}
	}
	return kept
}

// origin follows a token back through routers to the address that first sent
// it, which is the market it was bought from.
func origin(t models.AssetTransfer, transfers []models.AssetTransfer) string {
	from := t.From
	seen := map[string]bool{from: true}
	for {
		next := ""
		for _, x := range transfers {
			if x.Asset.Kind == t.Asset.Kind && x.Asset.Address == t.Asset.Address && x.To == from && !seen[x.From] {
				next = x.From
				break
			}
		}
		if next == "" || next == (common.Address{}).Hex() {
			return from
		}
		from = next
		seen[from] = true
	}
}

var selTransfer = common.FromHex("a9059cbb")

// resaleBlock is a later block in which owner sells the tokens.
func resaleBlock(owner common.Address, rs []models.TokenResale, after models.BlockInfo) simBlock {
	b := simBlock{}
	if after.Timestamp > 0 {
		at := hexutil.Uint64(after.Timestamp + resaleDelay)
		b.BlockOverrides = &blockOverride{Time: &at}
	}
	gas := hexutil.Uint64(2_000_000)
	for _, r := range rs {
		from, token := owner, common.HexToAddress(r.Token)
		amt, _ := new(big.Int).SetString(string(r.Amount), 10)
		to := common.HexToAddress(r.To)
		data := append(append(append([]byte{}, selTransfer...), common.LeftPadBytes(to[:], 32)...), common.LeftPadBytes(amt.Bytes(), 32)...)
		b.Calls = append(b.Calls, feeArgs{CallArgs: evm.CallArgs{From: &from, To: &token, Data: data, Gas: &gas}})
	}
	return b
}

// readResales fills in what became of the sales.
func readResales(owner common.Address, rs []models.TokenResale, calls []simCallResult) []models.TokenResale {
	if len(calls) != len(rs) {
		return nil
	}
	for i := range rs {
		arrived := new(big.Int)
		if calls[i].Status == 1 && calls[i].Error == nil {
			for _, t := range ParseLogs(calls[i].Logs).Transfers {
				if t.Asset.Address == rs[i].Token && t.From == owner.Hex() && t.To == rs[i].To {
					if n, ok := new(big.Int).SetString(string(t.Amount), 10); ok {
						arrived.Add(arrived, n)
					}
				}
			}
		} else {
			rs[i].Refused = true
		}
		rs[i].Arrived = models.QuantityFromBig(arrived)
	}
	return rs
}
