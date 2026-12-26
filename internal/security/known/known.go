// Package known lists the contracts of widely used applications, so that
// ordinary use of them is not reported like a request from a stranger.
//
// The list never clears a request. It only lowers the findings that are about
// not knowing the other side: who gets a permission, or where a deposit goes.
// Everything else, such as a blocklisted address or tokens that go to someone
// else, is judged as usual.
//
// Every address was compared with the contract name in its published source
// code (Sourcify) on 2026-12-25. Add one only after checking it the same way
// and in the application's own documentation.
package known

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/reputation"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Contract says what a known contract is for.
type Contract struct {
	// Name is what people call it.
	Name string
	// Spender: applications ask for lasting token permissions for it, and it
	// moves tokens only when their owner calls it or signs for it.
	Spender bool
	// Deposits: it takes assets and keeps the books itself, so nothing comes
	// back to the wallet in the same transaction (repaying a loan, bridging).
	Deposits bool
	// Bridge: what was deposited arrives on another network.
	Bridge bool
}

const ethereum = 1

var contracts = map[uint64]map[common.Address]Contract{ethereum: byAddress(raw)}

// raw keeps the addresses as written, so that a test can verify their checksums.
var raw = map[string]Contract{
	// Uniswap
	"0x000000000022D473030F116dDEE9F6B43aC78BA3": {Name: "Uniswap's Permit2", Spender: true},
	"0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D": {Name: "Uniswap", Spender: true},
	"0xE592427A0AEce92De3Edee1F18E0157C05861564": {Name: "Uniswap", Spender: true},
	"0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45": {Name: "Uniswap", Spender: true},
	"0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD": {Name: "Uniswap", Spender: true},
	"0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af": {Name: "Uniswap", Spender: true},
	"0xC36442b4a4522E871399CD717aBDD847Ab11FE88": {Name: "Uniswap", Spender: true},
	"0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e": {Name: "Uniswap", Spender: true},
	// UniswapX and CoW Swap take tokens by signed orders, and not every kind
	// of order can be read, so they are only named, not trusted with a
	// permission.
	"0x6000da47483062A0D734Ba3dc7576Ce6A0B645C4": {Name: "UniswapX"},
	"0x00000011F84B9aa48e5f8aA8B9897600006289Be": {Name: "UniswapX"},
	"0x9008D19f58AAbD9eD0D60971565AA8510560ab41": {Name: "CoW Swap"},
	// The same goes for signed orders at 1inch and the old 0x contract.
	"0x1111111254EEB25477B68fb85Ed929f73A960582": {Name: "1inch"},
	"0x111111125421cA6dc452d289314280a0f8842A65": {Name: "1inch"},
	"0xDef1C0ded9bec7F1a1670819833240f027b25EfF": {Name: "0x"},
	// These pass on what an order at 1inch pays, less a fee. The last one is
	// not in 1inch's documentation; it has the same owner as the exchange.
	"0x2Ad5004c60e16E54d5007C80CE329Adde5B51Ef5": {Name: "1inch"},
	"0xc0DFdB9E7a392c3dBBE7c6FBe8FBC1789C9FE05e": {Name: "1inch"},
	"0x399740157391A9f1bF4E9921a8834f9Bc8f2678e": {Name: "1inch"},
	// Other exchanges
	"0x0000000000001fF3684f28c67538d4D072C22734": {Name: "0x", Spender: true},
	"0xC92E8bdf79f0507f65a392b0ab4667716BFE0110": {Name: "CoW Swap", Spender: true},
	"0xbA3cB449bD2B4ADddBc894D8697F5170800EAdeC": {Name: "CoW Swap", Deposits: true},
	"0x40A50cf069e992AA4536211B23F286eF88752187": {Name: "CoW Swap", Deposits: true},
	"0x881D40237659C251811CEC9c364ef91dC08D300C": {Name: "MetaMask Swaps", Spender: true},
	// OpenSea
	"0x1E0049783F008A0085193E00003D00cd54003c71": {Name: "OpenSea", Spender: true},
	"0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC": {Name: "OpenSea"},
	"0x0000000000000068F116a894984e2DB1123eB395": {Name: "OpenSea"},
	// Lending
	"0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2": {Name: "Aave", Spender: true, Deposits: true},
	"0x7d2768dE32b0b80b7a3454c06BdAc94A69DDc7A9": {Name: "Aave", Spender: true, Deposits: true},
	"0xd01607c3C5eCABa394D8be377a08590149325722": {Name: "Aave", Spender: true, Deposits: true},
	"0xA434D495249abE33E031Fe71a969B81f3c07950D": {Name: "Aave", Spender: true, Deposits: true},
	"0x893411580e590D62dDBca8a703d61Cc4A8c7b2b9": {Name: "Aave", Spender: true, Deposits: true},
	"0xC13e21B648A5Ee794902342038FF3aDAB66BE987": {Name: "Spark", Spender: true, Deposits: true},
	"0xa397a8C2086C554B531c02E29f3291c9704B00c7": {Name: "Compound", Spender: true},
	"0x38B0C12AB81976e9417D4ebfe2A34DB6DF22e6AD": {Name: "Morpho", Spender: true},
	"0x02912516d49dE997db75B9D7858faAE59209650B": {Name: "Morpho", Spender: true},
	// Staking and wrapping
	"0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84": {Name: "Lido"},
	"0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0": {Name: "Lido", Spender: true},
	"0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1": {Name: "Lido", Spender: true},
	"0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2": {Name: "WETH"},
	"0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401": {Name: "ENS", Spender: true},
	// Bridges
	"0x4cD00E387622C35bDDB9b4c962C136462338BC31": {Name: "Relay", Spender: true, Deposits: true, Bridge: true},
	"0xa5F565650890fBA1824Ee0F21EbBbF660a179934": {Name: "Relay"},
	"0xBd3fa81B58Ba92a82136038B25aDec7066af3155": {Name: "Circle's bridge", Spender: true, Deposits: true, Bridge: true},
	"0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d": {Name: "Circle's bridge", Spender: true, Deposits: true, Bridge: true},
	"0x4Dbd4fc535Ac27206064B68FfCf827b0A60BAB3f": {Name: "the Arbitrum bridge", Deposits: true, Bridge: true},
	"0x72Ce9c846789fdB6fC1f34aC4AD25Dd9ef7031ef": {Name: "the Arbitrum bridge", Spender: true, Deposits: true, Bridge: true},
	"0x99C9fc46f92E8a1c0deC1b1747d010903E884bE1": {Name: "the Optimism bridge", Spender: true, Deposits: true, Bridge: true},
	"0x3154Cf16ccdb4C6d922629664174b904d80F2C35": {Name: "the Base bridge", Spender: true, Deposits: true, Bridge: true},
	"0x49048044D57e1C92A77f79988d21Fa8fAF74E97e": {Name: "the Base bridge", Deposits: true, Bridge: true},
	"0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5": {Name: "Across", Spender: true},
	"0xeF4fB24aD0916217251F553c0596F8Edc630EB66": {Name: "deBridge", Spender: true},
	"0x0439e60F02a8900a951603950d8D4527f400C3f1": {Name: "MetaMask's bridge", Spender: true},
}

// Delegates are the contracts that wallets themselves let accounts run
// (EIP-7702). Each was compared with its published source code on 2026-12-26.
var delegates = named(map[string]string{
	"0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B": "MetaMask",
	"0xD2e28229F6f2c235e57De2EbC727025A1D0530FB": "Trust Wallet",
	"0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d": "Ambire",
	"0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00": "Uniswap Wallet",
	"0x69007702764179f14F51cdce752f4f775d74E139": "Alchemy",
	"0x7702cb554e6bFb442cb743A7dF23154544a7176C": "Coinbase",
	"0x4Cd241E8d1510e30b2076397afc7508Ae59C66c9": "the Ethereum Foundation's sample account",
})

// sweepers are contracts that thieves let stolen accounts run: whatever
// arrives there is sent on to them. They are named in "EIP-7702 Phishing
// Attack" (arXiv 2512.12174). On 2026-12-26 all of them had code on Ethereum,
// accounts were still being switched to one of them, and two passed on a
// simulated payment to an account that runs them.
var sweepers = named(map[string]string{
	"0x072c2673AdE3632594337A98A473D32a17505fDB": "", "0x3C3d718877a7d95857e1ae74B3963bdDefb81931": "",
	"0xb59f313dCf8C8107AdFfEAbD0c041C896C64dfCA": "", "0x84D05511614272694D3a9cebE896514DBDE51F40": "",
	"0x0E04736A85433445EF602D07946671685eC94647": "", "0x8eAc07Ec5c61138C5472616E39CCb176CA068C25": "",
	"0x08f5e230d412F0cd475B03b9Acb51d1562f730F9": "",
})

// forwarders carry out any call for anyone, so a permission for one of them is
// a permission for everybody.
var forwarders = named(map[string]string{
	"0xcA11bde05977b3631167028862bE2a173976CA11": "Multicall3",
	"0x5BA1e12693Dc8F9c48aAD8770482f4739bEeD696": "Multicall2",
	"0xeefBa1e63905eF1D7ACbA5a8513c70307C1cE441": "Multicall",
})

// tokens are the tokens that are worth imitating, by the name in their
// contract.
var tokens = map[uint64]map[string]common.Address{ethereum: {
	"USDT":   common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7"),
	"USDC":   common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
	"DAI":    common.HexToAddress("0x6B175474E89094C44Da98b954EedeAC495271d0F"),
	"USDS":   common.HexToAddress("0xdC035D45d973E3EC169d2276DDab16f1e407384F"),
	"USDE":   common.HexToAddress("0x4c9EDD5852cd905f086C759E8383e09bff1E68B3"),
	"PYUSD":  common.HexToAddress("0x6c3ea9036406852006290770BEdFcAbA0e23A0e8"),
	"GHO":    common.HexToAddress("0x40D16FC0246aD3160Ccc09B8D0D3A2cD28aE6C2f"),
	"WETH":   common.HexToAddress("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
	"STETH":  common.HexToAddress("0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84"),
	"WSTETH": common.HexToAddress("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"),
	"WBTC":   common.HexToAddress("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
	"CBBTC":  common.HexToAddress("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"),
	"LINK":   common.HexToAddress("0x514910771AF9Ca656af840dff83E8264EcF986CA"),
	"UNI":    common.HexToAddress("0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"),
	"ETH":    {}, // the network's own currency is not a token
}}

func named(in map[string]string) map[common.Address]string {
	out := make(map[common.Address]string, len(in))
	for a, n := range in {
		out[common.HexToAddress(a)] = n
	}
	return out
}

// Delegate returns whose wallet lets accounts run the contract at addr, or "".
func Delegate(addr common.Address) string { return delegates[addr] }

// Sweeper reports whether addr is code that empties the accounts that run it.
func Sweeper(addr common.Address) bool { _, ok := sweepers[addr]; return ok }

// Forwarder returns the name of the contract at addr if it carries out any
// call for anyone, or "". These have the same address on every network.
func Forwarder(addr common.Address) string { return forwarders[addr] }

// Token returns the contract of the token that a name stands for. ok is false
// for names that are not worth imitating, and on networks without a list. The
// zero address stands for the network's own currency.
func Token(chainID uint64, name string) (addr common.Address, ok bool) {
	addr, ok = tokens[chainID][name]
	return addr, ok
}

// IsToken reports whether addr is one of the tokens that Token knows.
func IsToken(chainID uint64, addr common.Address) bool {
	for _, a := range tokens[chainID] {
		if a == addr && a != (common.Address{}) {
			return true
		}
	}
	return false
}

// Each calls fn for every contract on the lists of a network.
func Each(chainID uint64, fn func(addr common.Address, name string)) {
	for a, c := range contracts[chainID] {
		fn(a, c.Name)
	}
	for name, a := range tokens[chainID] {
		if a != (common.Address{}) {
			fn(a, "the "+name+" token")
		}
	}
	for a, name := range forwarders {
		fn(a, name)
	}
}

func byAddress(in map[string]Contract) map[common.Address]Contract {
	out := make(map[common.Address]Contract, len(in))
	for a, c := range in {
		out[common.HexToAddress(a)] = c
	}
	return out
}

// Name returns what people call the contract at addr, or "".
func Name(chainID uint64, addr common.Address) string { return contracts[chainID][addr].Name }

// Lookup returns the contract at addr, unless a reputation source warns about
// it: a list may know of a break-in that this one does not.
func Lookup(ac *interfaces.AnalysisContext, addr common.Address) (Contract, bool) {
	c, ok := contracts[ac.Tx.ChainID][addr]
	if !ok {
		return Contract{}, false
	}
	switch reputation.Effective(ac.Reputation[addr]) {
	case models.ReputationBlocked, models.ReputationSuspicious:
		return Contract{}, false
	}
	return c, true
}

// payIns lists the functions with which people pay into the applications
// above, and the arguments that say on whose behalf or to whom. Those must be
// the sender: the call that repays your loan can repay a stranger's, and a
// bridge can pay out to one. A function that is not listed is judged as usual.
//
// Left out on purpose: functions whose arguments can sell the deposit for next
// to nothing (Across, deBridge) or hide the recipient (MetaMask's bridge).
var payIns = map[[4]byte][]int{}

func init() {
	for sig, sender := range map[string][]int{
		// Aave and Spark
		"supply(address,uint256,address,uint16)":                                           {2},
		"supplyWithPermit(address,uint256,address,uint16,uint256,uint8,bytes32,bytes32)":   {2},
		"deposit(address,uint256,address,uint16)":                                          {2},
		"withdraw(address,uint256,address)":                                                {2},
		"repay(address,uint256,uint256,address)":                                           {3},
		"repayWithPermit(address,uint256,uint256,address,uint256,uint8,bytes32,bytes32)":   {3},
		"repayWithATokens(address,uint256,uint256)":                                        {},
		"depositETH(address,address,uint16)":                                               {1},
		"withdrawETH(address,uint256,address)":                                             {2},
		"withdrawETHWithPermit(address,uint256,address,uint256,uint8,bytes32,bytes32)":     {2},
		"repayETH(address,uint256,address)":                                                {2},
		"repayETH(address,uint256,uint256,address)":                                        {3},
		"createOrder((address,address,uint256,uint256,bytes32,uint256,uint32,bool,int64))": {1}, // CoW Swap, selling ETH
		"depositNative(address,bytes32)":                                                   {0}, // Relay
		"depositErc20(address,address,uint256,bytes32)":                                    {0},
		"depositErc20(address,address,bytes32)":                                            {0},
		"depositForBurn(uint256,uint32,bytes32,address)":                                   {2}, // Circle
		"depositForBurn(uint256,uint32,bytes32,address,bytes32,uint256,uint32)":            {2},
		"depositEth()": {}, // Arbitrum
		"outboundTransfer(address,address,uint256,uint256,uint256,bytes)":                     {1},
		"outboundTransferCustomRefund(address,address,address,uint256,uint256,uint256,bytes)": {1, 2},
		"depositETH(uint32,bytes)":                                     {}, // Optimism and Base
		"bridgeETH(uint32,bytes)":                                      {},
		"depositETHTo(address,uint32,bytes)":                           {0},
		"bridgeETHTo(address,uint32,bytes)":                            {0},
		"depositERC20(address,address,uint256,uint32,bytes)":           {},
		"bridgeERC20(address,address,uint256,uint32,bytes)":            {},
		"depositERC20To(address,address,address,uint256,uint32,bytes)": {2},
		"bridgeERC20To(address,address,address,uint256,uint32,bytes)":  {2},
		"depositTransaction(address,uint256,uint64,bool,bytes)":        {0},
	} {
		payIns[[4]byte(crypto.Keccak256([]byte(sig)))] = sender
	}
}

// Deposit returns the known application that the transaction pays into for the
// sender. It is false when the transaction also calls anything else, except to
// approve tokens first.
func Deposit(ac *interfaces.AnalysisContext) (Contract, bool) {
	var app Contract
	found := false
	for _, tc := range core.TopCalls(ac.Tx, ac.Decoded) {
		if c, ok := Lookup(ac, tc.To); ok && c.Deposits && paysInFor(tc.Data, ac.Tx.From) {
			app, found = c, true
			continue
		}
		if !isApproval(tc) {
			return Contract{}, false
		}
	}
	return app, found
}

func paysInFor(data []byte, sender common.Address) bool {
	if len(data) < 4 {
		return false
	}
	words, ok := payIns[[4]byte(data[:4])]
	if !ok {
		return false
	}
	for _, i := range words {
		off := 4 + 32*i
		if len(data) < off+32 || common.BytesToHash(data[off:off+32]) != common.BytesToHash(sender[:]) {
			return false
		}
	}
	return true
}

func isApproval(tc core.TopCall) bool {
	return tc.Call != nil && tc.Call.Kind == models.CallContract && (tc.Value == nil || tc.Value.Sign() == 0) &&
		(tc.Call.Method == "approve" || tc.Call.Method == "increaseAllowance")
}
