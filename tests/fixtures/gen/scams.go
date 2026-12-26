package main

import (
	"encoding/json"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/tests/fixtures"
)

// The scenarios in this file are the tricks that empty wallets today (2025 and
// 2026), each next to the honest request that looks most like it.

const (
	zero     = "0x0000000000000000000000000000000000000000"
	permit2  = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
	cow      = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
	seaport  = "0x0000000000000068F116a894984e2DB1123eB395"
	uniswapX = "0x6000da47483062A0D734Ba3dc7576Ce6A0B645C4"

	// stops is the score from which the browser extension stops a request.
	stops = 20
)

var (
	coin     = common.HexToAddress("0x7777777777777777777777777777777777777777")
	fakeUSDT = common.HexToAddress("0x647a139b234dcf9f91b1b749993604e715d3acb8")
	oneEther = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	none     = new(big.Int)
)

func ether(from, to common.Address, wei string) models.AssetTransfer {
	return models.AssetTransfer{Asset: models.AssetRef{Kind: models.AssetNative}, From: from.Hex(), To: to.Hex(), Amount: models.Quantity(wei)}
}

func balance(a models.AssetRef, before, after, delta string) models.BalanceChange {
	return models.BalanceChange{Owner: user.Hex(), Asset: a, Before: models.Quantity(before), After: models.Quantity(after), Delta: models.Quantity(delta)}
}

func wants(rules ...string) []string {
	for i := range rules {
		rules[i] = "TXS-" + rules[i]
	}
	return rules
}

func stopped(rules ...string) fixtures.Expect {
	return fixtures.Expect{Rules: wants(rules...), MinScore: stops, MaxScore: 100}
}

func passes(absent ...string) fixtures.Expect {
	return fixtures.Expect{AbsentRules: wants(absent...), MinScore: 0, MaxScore: stops - 1}
}

// typed builds the JSON that a wallet is asked to sign. The first of defs is
// the message's own type.
func typed(domain map[string]any, msg map[string]any, defs ...string) json.RawMessage {
	fields := func(list string) []map[string]string {
		var out []map[string]string
		for _, f := range strings.Split(list, ",") {
			typ, name, _ := strings.Cut(f, " ")
			out = append(out, map[string]string{"type": typ, "name": name})
		}
		return out
	}
	types := map[string]any{"EIP712Domain": fields("string name,uint256 chainId,address verifyingContract")}
	primary := ""
	for _, d := range defs {
		name, rest, _ := strings.Cut(d, "(")
		types[name] = fields(strings.TrimSuffix(rest, ")"))
		if primary == "" {
			primary = name
		}
	}
	b, err := json.Marshal(map[string]any{"types": types, "primaryType": primary, "domain": domain, "message": msg})
	if err != nil {
		panic(err)
	}
	return b
}

func domain(name, contract string) map[string]any {
	return map[string]any{"name": name, "chainId": 1, "verifyingContract": contract}
}

func sign(origin string, data json.RawMessage) *models.SignatureRequest {
	return &models.SignatureRequest{ChainID: 1, From: user.Hex(), Method: models.SignTypedDataV4, TypedData: data, Origin: origin}
}

func text(origin, msg string) *models.SignatureRequest {
	return &models.SignatureRequest{ChainID: 1, From: user.Hex(), Method: models.SignPersonal, Message: msg, Origin: origin}
}

func batch(calls ...models.CallRequest) models.TransactionRequest {
	return models.TransactionRequest{ChainID: 1, From: user.Hex(), Calls: calls}
}

func scams() []fixtures.Scenario {
	return append(append(scamTransactions(), scamPermissions()...), scamMessages()...)
}

func scamTransactions() []fixtures.Scenario {
	usdcRef := models.AssetRef{Kind: models.AssetERC20, Address: usdc.Hex()}
	bought := func(arrived string, refused bool) *models.SimulationResult {
		s := success([]models.AssetTransfer{ether(user, pool, "1000000000000000000"), xfer(models.AssetERC20, coin, pool, user, "5000")},
			[]models.BalanceChange{balance(models.AssetRef{Kind: models.AssetNative}, "5000000000000000000", "4000000000000000000", "-1000000000000000000"),
				balance(models.AssetRef{Kind: models.AssetERC20, Address: coin.Hex()}, "0", "5000", "5000")}, nil)
		s.Resales = []models.TokenResale{{Token: coin.Hex(), To: pool.Hex(), Amount: "5000", Arrived: models.Quantity(arrived), Refused: refused}}
		return s
	}
	buy := func(min int64) string {
		return cd("swapExactETHForTokens(uint256,address[],address,uint256)", big.NewInt(min), []common.Address{weth, coin}, user, big.NewInt(1_900_000_000))
	}
	market := []models.ContractInfo{contract(uniV2), contract(pool), contract(coin, "erc20"), contract(weth, "erc20")}
	burning := success(nil, nil, nil)
	burning.GasUsed = 6_000_000
	friend, poison := common.HexToAddress("0xbaf4b1af7e3b560d937da0458514552b6495f8b5"), common.HexToAddress("0xbaff2f13638c04b10f8119760b2d2ae86b08f8b5")
	pay := func(to common.Address) string { return cd("transfer(address,uint256)", to, big.NewInt(1_000_000)) }
	stolen := models.ContractInfo{ChainID: 1, Address: attacker.Hex(), AtBlock: 19000000, Implementation: lib.Hex()}
	hijacked := models.ContractInfo{ChainID: 1, Address: user.Hex(), AtBlock: 19000000, Implementation: "0x072c2673AdE3632594337A98A473D32a17505fDB"}

	return []fixtures.Scenario{
		{
			Name: "scam-simulation-spoofing", Kind: "malicious",
			Description: "A claim that takes 10 ETH. The contract hands it back while it is being simulated, and keeps it afterwards. One victim lost 143 ETH.",
			Tx:          tx(drainer, "10000000000000000000", cd("claim()")),
			Contracts:   []models.ContractInfo{contract(drainer)},
			Simulation:  success([]models.AssetTransfer{ether(user, drainer, "10000000000000000000"), ether(drainer, user, "10000000000000000000")}, nil, nil),
			Expect:      stopped("VALUE-007"),
		},
		{
			Name: "scam-security-update", Kind: "malicious",
			Description: "SecurityUpdate() with ETH attached: the name is all there is to it.",
			Tx:          tx(drainer, "2000000000000000000", cd("SecurityUpdate()")),
			Contracts:   []models.ContractInfo{contract(drainer)},
			Simulation: success([]models.AssetTransfer{ether(user, drainer, "2000000000000000000")},
				[]models.BalanceChange{balance(models.AssetRef{Kind: models.AssetNative}, "2100000000000000000", "100000000000000000", "-2000000000000000000")}, nil),
			Expect: stopped("VALUE-003"),
		},
		{
			Name: "scam-honeypot-token", Kind: "malicious",
			Description: "A token that everybody can buy and only its maker can sell.",
			Tx:          tx(uniV2, "1000000000000000000", buy(4900)),
			Contracts:   market,
			Simulation:  bought("0", true),
			Expect:      stopped("VALUE-008"),
		},
		{
			Name: "benign-token-purchase", Kind: "benign", FalsePositiveCase: true,
			Description: "The same purchase of an honest token that keeps 5% of every sale.",
			Tx:          tx(uniV2, "1000000000000000000", buy(4900)),
			Contracts:   market,
			Simulation:  bought("4750", false),
			Expect:      passes("VALUE-007", "VALUE-008", "PATTERN-012"),
		},
		{
			Name: "scam-swap-at-any-price", Kind: "malicious",
			Description: "A swap without a lowest price, which others can reduce to almost nothing (sandwich attack).",
			Tx:          tx(uniV2, "1000000000000000000", buy(0)),
			Contracts:   market,
			Simulation:  bought("5000", false),
			Expect:      stopped("PATTERN-012"),
		},
		{
			Name: "scam-counterfeit-usdt", Kind: "malicious",
			Description: "Pays real money for a token that calls itself USDT.",
			Tx:          tx(drainer, "0", cd("sell(uint256)", oneEther)),
			Contracts:   []models.ContractInfo{contract(drainer), contract(fakeUSDT, "erc20"), contract(dai, "erc20")},
			Symbols:     map[string]string{fakeUSDT.Hex(): "USD₮"},
			Simulation:  success([]models.AssetTransfer{xfer(models.AssetERC20, dai, user, drainer, "1000000000000000000000"), xfer(models.AssetERC20, fakeUSDT, drainer, user, "1000000000")}, nil, nil),
			Expect:      stopped("INTERACT-009"),
		},
		{
			Name: "scam-fake-trading-bot", Kind: "malicious",
			Description: "start() of a trading bot from a video tutorial. The money that the victim paid into it goes to the author.",
			Tx:          tx(coin, "0", cd("start()")),
			Contracts:   []models.ContractInfo{contract(coin), eoa(attacker)},
			Simulation:  success([]models.AssetTransfer{ether(coin, attacker, "2000000000000000000")}, nil, nil),
			Expect:      stopped("VALUE-003"),
		},
		{
			Name: "scam-withdrawal-to-thief", Kind: "malicious",
			Description: "Withdraws the victim's deposit from a lending application straight to the thief. The wallet shows that nothing leaves.",
			Tx:          tx(aave, "0", cd("withdraw(address,uint256,address)", usdc, maxU256, attacker)),
			Contracts:   []models.ContractInfo{contract(aave), contract(usdc, "erc20"), contract(lib), eoa(attacker)},
			Simulation:  success([]models.AssetTransfer{xfer(models.AssetERC20, usdc, lib, attacker, "5000000000")}, nil, nil),
			Expect:      stopped("VALUE-003"),
		},
		{
			Name: "scam-address-poisoning", Kind: "malicious",
			Description: "Sends USDC to an address that begins and ends like one that was paid before. The pair is from a real theft; 1,697 such thefts cost $76 million in the year to July 2026.",
			Tx:          tx(usdc, "0", pay(poison)),
			Contracts:   []models.ContractInfo{contract(usdc, "erc20"), eoa(poison)},
			Paid:        []string{friend.Hex()},
			Simulation:  success([]models.AssetTransfer{xfer(models.AssetERC20, usdc, user, poison, "1000000")}, nil, nil),
			Expect:      stopped("INTERACT-007"),
		},
		{
			Name: "benign-payment-to-known-recipient", Kind: "benign", FalsePositiveCase: true,
			Description: "The same payment to the address that was paid before.",
			Tx:          tx(usdc, "0", pay(friend)),
			Contracts:   []models.ContractInfo{contract(usdc, "erc20"), eoa(friend)},
			Paid:        []string{friend.Hex()},
			Simulation:  success([]models.AssetTransfer{xfer(models.AssetERC20, usdc, user, friend, "1000000")}, nil, nil),
			Expect:      passes("INTERACT-007"),
		},
		{
			Name: "scam-stolen-account-passes-money-on", Kind: "malicious",
			Description: "ETH sent to an account that runs a sweeper (EIP-7702): it goes on to the thief at once.",
			Tx:          tx(attacker, "1000000000000000000", ""),
			Contracts:   []models.ContractInfo{stolen, eoa(common.HexToAddress("0x8888888888888888888888888888888888888888"))},
			Simulation:  success([]models.AssetTransfer{ether(user, attacker, "1000000000000000000"), ether(attacker, common.HexToAddress("0x8888888888888888888888888888888888888888"), "1000000000000000000")}, nil, nil),
			Expect:      stopped("INTERACT-008"),
		},
		{
			Name: "scam-own-account-taken-over", Kind: "malicious",
			Description: "The sender's own account already runs a sweeper that thieves use.",
			Tx:          tx(usdc, "0", pay(friend)),
			Contracts:   []models.ContractInfo{hijacked, contract(usdc, "erc20"), eoa(friend)},
			Expect:      fixtures.Expect{Rules: wants("INTERACT-008"), MinScore: 80, MaxScore: 100},
		},
		{
			Name: "scam-gas-burning-airdrop", Kind: "malicious",
			Description: "An airdropped token whose approve() uses the victim's gas to do work for its maker.",
			Tx:          tx(coin, "0", cd("approve(address,uint256)", uniV2, oneEther)),
			Contracts:   []models.ContractInfo{contract(coin, "erc20"), contract(uniV2)},
			Simulation:  burning,
			Expect:      stopped("PATTERN-013"),
		},
		{
			Name: "scam-prediction-shares-sent-in-bulk", Kind: "malicious",
			Description: "safeBatchTransferFrom of every share a user holds, as in the attack on Polymarket's page in October 2026.",
			Tx:          tx(nft, "0", cd("safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)", user, attacker, []*big.Int{big.NewInt(42)}, []*big.Int{big.NewInt(900)}, []byte{})),
			Contracts:   []models.ContractInfo{contract(nft, "erc1155"), eoa(attacker)},
			Simulation: success([]models.AssetTransfer{{Asset: models.AssetRef{Kind: models.AssetERC1155, Address: nft.Hex(), TokenID: "42"}, From: user.Hex(), To: attacker.Hex(), Amount: "900"}},
				[]models.BalanceChange{balance(models.AssetRef{Kind: models.AssetERC1155, Address: nft.Hex(), TokenID: "42"}, "900", "0", "-900")}, nil),
			Expect: stopped("VALUE-005"),
		},
		{
			Name: "scam-whole-balance-transfer", Kind: "malicious",
			Description: "A plain transfer of every USDC in the wallet, presented as a verification.",
			Tx:          tx(usdc, "0", cd("transfer(address,uint256)", attacker, big.NewInt(5_000_000_000))),
			Contracts:   []models.ContractInfo{contract(usdc, "erc20"), eoa(attacker)},
			Simulation:  success([]models.AssetTransfer{xfer(models.AssetERC20, usdc, user, attacker, "5000000000")}, []models.BalanceChange{balance(usdcRef, "5000000000", "0", "-5000000000")}, nil),
			Expect:      stopped("VALUE-005"),
		},
	}
}

func scamPermissions() []fixtures.Scenario {
	delegation := func(to string) models.TransactionRequest {
		r := tx(user, "0", "")
		r.AuthorizationList = []models.AuthorizationRequest{{ChainID: "1", Address: to}}
		return r
	}
	people := []models.ContractInfo{contract(safe), eoa(attacker)}
	metamask := "0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B"
	call := func(to common.Address, data string) models.CallRequest {
		return models.CallRequest{To: to.Hex(), Data: data}
	}
	return []fixtures.Scenario{
		{
			Name: "scam-permission-for-multicall3", Kind: "malicious",
			Description: "An approval for Multicall3. It carries out calls for anyone, so whoever is first takes the tokens ($36,000 in August 2025).",
			Tx:          tx(usdc, "0", cd("approve(address,uint256)", mc3, big.NewInt(1_000_000))),
			Contracts:   []models.ContractInfo{contract(usdc, "erc20"), contract(mc3)},
			Expect:      stopped("APPROVAL-010"),
		},
		{
			Name: "scam-account-delegation", Kind: "malicious",
			Description: "An EIP-7702 authorization for an unknown contract: its code controls the account from then on.",
			Tx:          delegation(lib.Hex()),
			Contracts:   []models.ContractInfo{eoa(user), contract(lib)},
			Expect:      stopped("APPROVAL-011"),
		},
		{
			Name: "benign-wallet-upgrades-account", Kind: "benign", FalsePositiveCase: true,
			Description: "The same authorization for MetaMask's own account contract.",
			Tx:          delegation(metamask),
			Contracts:   []models.ContractInfo{eoa(user), contract(common.HexToAddress(metamask))},
			Expect:      passes(),
		},
		{
			Name: "scam-balancer-relayer", Kind: "malicious",
			Description: "Lets the thief move everything that the victim has at Balancer.",
			Tx:          tx(safe, "0", cd("setRelayerApproval(address,address,bool)", user, attacker, true)),
			Contracts:   people,
			Expect:      stopped("APPROVAL-009"),
		},
		{
			Name: "scam-maker-hope", Kind: "malicious",
			Description: "hope(): one word that hands over a loan and its collateral at Sky (Maker).",
			Tx:          tx(safe, "0", cd("hope(address)", attacker)),
			Contracts:   people,
			Expect:      stopped("APPROVAL-009"),
		},
		{
			Name: "scam-euler-operator", Kind: "malicious",
			Description: "Lets the thief act for the victim's accounts at Euler.",
			Tx:          tx(safe, "0", cd("setAccountOperator(address,address,bool)", user, attacker, true)),
			Contracts:   people,
			Expect:      stopped("APPROVAL-009"),
		},
		{
			Name: "benign-operator-taken-back", Kind: "benign", FalsePositiveCase: true,
			Description: "The same call with false: it ends the permission.",
			Tx:          tx(safe, "0", cd("setAccountOperator(address,address,bool)", user, attacker, false)),
			Contracts:   people,
			Expect:      passes("APPROVAL-009"),
		},
		{
			Name: "scam-hidden-cow-order", Kind: "malicious",
			Description: "Approves an order at CoW Swap by its number alone.",
			Tx:          tx(common.HexToAddress(cow), "0", cd("setPreSignature(bytes,bool)", make([]byte, 56), true)),
			Contracts:   []models.ContractInfo{contract(common.HexToAddress(cow))},
			Expect:      stopped("PATTERN-011"),
		},
		{
			Name: "scam-smart-account-new-owner", Kind: "malicious",
			Description: "A batch that quietly adds the thief as an owner of the victim's smart account.",
			Tx: batch(call(usdc, cd("approve(address,uint256)", uniV2, big.NewInt(1))),
				call(user, cd("addOwnerAddress(address)", attacker))),
			Expect: stopped("PATTERN-004"),
		},
		{
			Name: "scam-approvals-in-one-batch", Kind: "malicious",
			Description: "wallet_sendCalls with several unlimited approvals that are confirmed with one click.",
			Tx: batch(call(usdc, cd("approve(address,uint256)", attacker, maxU256)), call(dai, cd("approve(address,uint256)", attacker, maxU256)),
				call(nft, cd("setApprovalForAll(address,bool)", attacker, true))),
			Contracts: []models.ContractInfo{contract(usdc, "erc20"), contract(dai, "erc20"), contract(nft, "erc721"), eoa(attacker)},
			Expect:    stopped("APPROVAL-001", "APPROVAL-003", "APPROVAL-004"),
		},
		{
			Name: "scam-safe-replaced-code", Kind: "malicious",
			Description: "A Safe transaction that looks like transfer() but runs foreign code inside the Safe, as in the theft of $1.4 billion from Bybit.",
			Tx: tx(safe, "0", cd("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
				lib, none, bytesOf(cd("transfer(address,uint256)", attacker, none)), uint8(1), none, none, none, common.Address{}, common.Address{}, make([]byte, 65))),
			Contracts: []models.ContractInfo{contract(safe), contract(lib)},
			Expect:    stopped("PATTERN-001"),
		},
	}
}

func scamMessages() []fixtures.Scenario {
	const (
		permit  = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
		tokens  = "TokenPermissions(address token,uint256 amount)"
		details = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)"
		far     = "4102444800"
		opensea = "Welcome to OpenSea!\n\nClick to sign in and accept the OpenSea Terms of Service: https://opensea.io/tos\n\nThis request will not trigger a blockchain transaction or cost any gas fees."
	)
	me, thief := user.Hex(), attacker.Hex()
	facts := []models.ContractInfo{contract(usdc, "erc20"), contract(nft, "erc721"), eoa(attacker), contract(common.HexToAddress(permit2)), contract(common.HexToAddress(seaport)), contract(common.HexToAddress(uniswapX)), contract(common.HexToAddress(cow))}

	listing := func(payee string) json.RawMessage {
		return typed(domain("Seaport", seaport), map[string]any{
			"offerer": me, "zone": zero, "orderType": 0, "startTime": 0, "endTime": far, "zoneHash": "0x" + strings.Repeat("0", 64), "salt": 1, "conduitKey": "0x" + strings.Repeat("0", 64), "counter": 0,
			"offer":         []any{map[string]any{"itemType": 2, "token": nft.Hex(), "identifierOrCriteria": 42, "startAmount": 1, "endAmount": 1}},
			"consideration": []any{map[string]any{"itemType": 0, "token": zero, "identifierOrCriteria": 0, "startAmount": oneEther.String(), "endAmount": oneEther.String(), "recipient": payee}},
		}, "OrderComponents(address offerer,address zone,OfferItem[] offer,ConsiderationItem[] consideration,uint8 orderType,uint256 startTime,uint256 endTime,bytes32 zoneHash,uint256 salt,bytes32 conduitKey,uint256 counter)",
			"OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount)",
			"ConsiderationItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount,address recipient)")
	}
	uniswap := func(payee string) json.RawMessage {
		return typed(map[string]any{"name": "Permit2", "chainId": 1, "verifyingContract": permit2}, map[string]any{
			"permitted": map[string]any{"token": usdc.Hex(), "amount": "50000000"}, "spender": uniswapX, "nonce": 1, "deadline": far,
			"witness": map[string]any{"reactor": uniswapX, "outputs": []any{map[string]any{"token": weth.Hex(), "startAmount": "20000000000000000", "endAmount": "19000000000000000", "recipient": payee}}},
		}, "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,ExclusiveDutchOrder witness)", tokens,
			"ExclusiveDutchOrder(address reactor,DutchOutput[] outputs)", "DutchOutput(address token,uint256 startAmount,uint256 endAmount,address recipient)")
	}
	cowOrder := func(receiver string) json.RawMessage {
		return typed(domain("Gnosis Protocol", cow), map[string]any{
			"sellToken": usdc.Hex(), "buyToken": weth.Hex(), "receiver": receiver, "sellAmount": "50000000", "buyAmount": "19000000000000000", "validTo": 1900000000, "appData": "0x" + strings.Repeat("0", 64),
			"feeAmount": 0, "kind": "sell", "partiallyFillable": false, "sellTokenBalance": "erc20", "buyTokenBalance": "erc20",
		}, "Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,bytes32 appData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)")
	}
	hyperliquid := func(kind, fields string, msg map[string]any) json.RawMessage {
		msg["hyperliquidChain"] = "Mainnet"
		return typed(domain("HyperliquidSignTransaction", zero), msg, "HyperliquidTransaction:"+kind+"(string hyperliquidChain,"+fields+")")
	}
	polymarket := typed(domain("ClobAuthDomain", zero), map[string]any{"address": me, "timestamp": "1790000000", "nonce": 0, "message": "This message attests that I control the given wallet"},
		"ClobAuth(address address,string timestamp,uint256 nonce,string message)")
	siwe := func(site string) string {
		return site + " wants you to sign in with your Ethereum account:\n" + me + "\n\nWelcome back\n\nURI: https://" + site + "\nVersion: 1\nChain ID: 1\nNonce: 32891756\nIssued At: 2026-12-22T10:00:00Z"
	}

	return []fixtures.Scenario{
		{
			Name: "scam-sign-permit", Kind: "malicious",
			Description: "The most common way to steal tokens today: a signature that costs nothing and lets the thief spend every USDC.",
			Sign:        sign("https://claim.example", typed(domain("USD Coin", usdc.Hex()), map[string]any{"owner": me, "spender": thief, "value": maxU256.String(), "nonce": 0, "deadline": far}, permit)),
			Contracts:   facts,
			Expect:      stopped("APPROVAL-001", "APPROVAL-004"),
		},
		{
			Name: "scam-sign-permit2-batch", Kind: "malicious",
			Description: "One Permit2 signature for several tokens at once.",
			Sign: sign("https://claim.example", typed(map[string]any{"name": "Permit2", "chainId": 1, "verifyingContract": permit2}, map[string]any{
				"details": []any{map[string]any{"token": usdc.Hex(), "amount": maxU160.String(), "expiration": far, "nonce": 0}, map[string]any{"token": dai.Hex(), "amount": maxU160.String(), "expiration": far, "nonce": 0}},
				"spender": thief, "sigDeadline": far,
			}, "PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)", details)),
			Contracts: facts,
			Expect:    stopped("APPROVAL-001", "APPROVAL-004"),
		},
		{
			Name: "scam-sign-usdc-transfer", Kind: "malicious",
			Description: "TransferWithAuthorization: sends USDC with a signature instead of a transaction.",
			Sign: sign("https://claim.example", typed(domain("USD Coin", usdc.Hex()), map[string]any{"from": me, "to": thief, "value": "5000000000", "validAfter": 0, "validBefore": far, "nonce": "0x" + strings.Repeat("1", 64)},
				"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)")),
			Contracts: facts,
			Expect:    stopped("SIGN-002"),
		},
		{
			Name: "scam-sign-nft-listing", Kind: "malicious",
			Description: "A listing at OpenSea whose price goes to the thief.",
			Sign:        sign("https://mint.example", listing(thief)),
			Contracts:   facts,
			Expect:      stopped("SIGN-003"),
		},
		{
			Name: "benign-sign-nft-listing", Kind: "benign", FalsePositiveCase: true,
			Description: "The same listing, paid to the seller.",
			Sign:        sign("https://opensea.io", listing(me)),
			Contracts:   facts,
			Expect:      passes("SIGN-003", "SIGN-010"),
		},
		{
			Name: "scam-sign-uniswapx-order", Kind: "malicious",
			Description: "A Uniswap order that pays the thief. The wallet shows only a Permit2 message for a trusted contract.",
			Sign:        sign("https://claim.example", uniswap(thief)),
			Contracts:   facts,
			Expect:      stopped("SIGN-003"),
		},
		{
			Name: "benign-sign-uniswapx-order", Kind: "benign", FalsePositiveCase: true,
			Description: "The same order, paid to the signer.",
			Sign:        sign("https://app.uniswap.org", uniswap(me)),
			Contracts:   facts,
			Expect:      passes("SIGN-003", "SIGN-010"),
		},
		{
			Name: "scam-sign-cow-order", Kind: "malicious",
			Description: "A CoW Swap order with somebody else as the receiver.",
			Sign:        sign("https://claim.example", cowOrder(thief)),
			Contracts:   facts,
			Expect:      stopped("SIGN-003"),
		},
		{
			Name: "benign-sign-cow-order", Kind: "benign", FalsePositiveCase: true,
			Description: "The same order with the signer as the receiver.",
			Sign:        sign("https://swap.cow.fi", cowOrder(me)),
			Contracts:   facts,
			Expect:      passes("SIGN-003", "SIGN-010"),
		},
		{
			Name: "scam-sign-hyperliquid-withdrawal", Kind: "malicious",
			Description: "Empties a Hyperliquid account. A fake advertisement cost one user $550,000 in August 2026.",
			Sign:        sign("https://hyperliquid.example", hyperliquid("Withdraw", "string destination,string amount,uint64 time", map[string]any{"destination": thief, "amount": "550000", "time": 1})),
			Expect:      stopped("SIGN-011"),
		},
		{
			Name: "scam-sign-hyperliquid-takeover", Kind: "malicious",
			Description: "Turns a Hyperliquid account into one that only the thief can use.",
			Sign:        sign("https://hyperliquid.example", hyperliquid("ConvertToMultiSigUser", "string signers,uint64 nonce", map[string]any{"signers": `{"authorizedUsers":["` + thief + `"],"threshold":1}`, "nonce": 1})),
			Expect:      fixtures.Expect{Rules: wants("SIGN-011"), MinScore: 80, MaxScore: 100},
		},
		{
			Name: "benign-sign-hyperliquid-withdrawal", Kind: "benign", FalsePositiveCase: true,
			Description: "A withdrawal to the user's own address.",
			Sign:        sign("https://app.hyperliquid.xyz", hyperliquid("Withdraw", "string destination,string amount,uint64 time", map[string]any{"destination": me, "amount": "100", "time": 1})),
			Expect:      passes("SIGN-011"),
		},
		{
			Name: "scam-sign-polymarket-login", Kind: "malicious",
			Description: "The message that opens a trading session at Polymarket, asked for by another site.",
			Sign:        sign("https://polymarket-rewards.example", polymarket),
			Expect:      stopped("SIGN-006"),
		},
		{
			Name: "benign-sign-polymarket-login", Kind: "benign", FalsePositiveCase: true,
			Description: "The same message on polymarket.com.",
			Sign:        sign("https://polymarket.com", polymarket),
			Expect:      passes("SIGN-006"),
		},
		{
			Name: "scam-sign-login-for-another-site", Kind: "malicious",
			Description: "A sign-in (EIP-4361) for a site other than the one that asks.",
			Sign:        text("https://airdrop.example", siwe("app.example.org")),
			Expect:      stopped("SIGN-006"),
		},
		{
			Name: "scam-sign-old-login-for-another-site", Kind: "malicious",
			Description: "OpenSea's own sign-in text, asked for by another site.",
			Sign:        text("https://free-mint.example", opensea),
			Expect:      stopped("SIGN-006"),
		},
		{
			Name: "benign-sign-login", Kind: "benign", FalsePositiveCase: true,
			Description: "The same text on opensea.io.",
			Sign:        text("https://opensea.io", opensea),
			Expect:      passes("SIGN-006"),
		},
		{
			Name: "scam-sign-hash", Kind: "malicious",
			Description: "A bare hash. It can be a transaction, an order, or the hand-over of the whole account.",
			Sign:        text("https://claim.example", "0x"+strings.Repeat("9c41e7d0", 8)),
			Expect:      stopped("SIGN-005"),
		},
	}
}
