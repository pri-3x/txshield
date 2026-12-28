package rules

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// simUsable reports whether simulation produced executed state changes that
// value rules can rely on.
func simUsable(ac *interfaces.AnalysisContext) bool {
	s := ac.Simulation
	return s != nil && s.Status == models.SimSuccess && s.Completeness != models.CompletenessNone
}

func assetKey(a models.AssetRef) string {
	k := string(a.Kind) + ":" + strings.ToLower(a.Address)
	if a.TokenID != "" {
		k += "#" + string(a.TokenID)
	}
	return k
}

func assetLabel(a models.AssetRef) string {
	if a.Kind == models.AssetNative {
		return "native currency"
	}
	l := fmt.Sprintf("%s %s", a.Kind, a.Address)
	if a.TokenID != "" {
		l += " #" + string(a.TokenID)
	}
	return l
}

// outflows returns simulated transfers leaving the sender.
func outflows(ac *interfaces.AnalysisContext) []models.AssetTransfer {
	var out []models.AssetTransfer
	for _, t := range ac.Simulation.AssetTransfers {
		if common.HexToAddress(t.From) == ac.Tx.From && t.Amount != "0" { // moving nothing is no loss
			out = append(out, t)
		}
	}
	return out
}

func transferEvidence(t models.AssetTransfer) models.Evidence {
	return core.Evidence("simulation_transfer",
		fmt.Sprintf("%s of %s from %s to %s", t.Amount, assetLabel(t.Asset), t.From, t.To), models.SourceFact,
		map[string]string{"asset": t.Asset.Address, "kind": string(t.Asset.Kind), "from": t.From, "to": t.To, "amount": string(t.Amount)})
}

// --- TXS-VALUE-001 ----------------------------------------------------------

type unexpectedOutflowRule struct{}

func (unexpectedOutflowRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-001", Name: "Unexpected asset leaves the wallet",
		Description:       "In simulation, a token leaves the sender's wallet even though that token is not referenced anywhere in the transaction's calldata. Draining contracts typically move tokens the user never mentioned.",
		Category:          models.CategoryValueTransfer,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Do not sign unless you expect this token to leave your wallet. Revoke existing approvals for it if this came from an untrusted site.",
		FalsePositiveNotes: "Protocols that derive tokens on-chain (e.g. vault share redemptions, fee-on-transfer side effects) can move tokens not named in calldata. " +
			"Receipt and debt tokens that a well-known lending application destroys are not counted. " +
			"For undecoded calls, any address-shaped argument counts as referenced, so a drainer that receives token addresses as arguments is caught by TXS-VALUE-002/003 instead. Requires simulation.",
	}
}

func (r unexpectedOutflowRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) {
		return nil, nil
	}
	referenced := core.CollectAddresses(ac.Tx, ac.Decoded, ac.Approvals, nil)
	_, deposit := known.Deposit(ac)
	var out []models.Finding
	seen := map[string]bool{}
	for _, t := range outflows(ac) {
		// A lending app destroys its own receipt or debt token when its owner
		// withdraws or repays: nobody gets it.
		if deposit && common.HexToAddress(t.To) == (common.Address{}) {
			continue
		}
		if t.Asset.Kind == models.AssetNative || referenced[common.HexToAddress(t.Asset.Address)] != nil {
			continue
		}
		key := assetKey(t.Asset) + "|" + strings.ToLower(t.To)
		if seen[key] {
			continue
		}
		seen[key] = true
		f := core.NewFinding(r.Metadata(), assetKey(t.Asset), t.To)
		f.Description = fmt.Sprintf("%s of %s leaves the sender to %s, but the token is not referenced in the calldata.", t.Amount, assetLabel(t.Asset), t.To)
		if referenced[common.HexToAddress(t.To)] == nil {
			f.Description += " The recipient is not referenced either."
		}
		f.Evidence = []models.Evidence{transferEvidence(t)}
		f.Subjects = []string{t.Asset.Address, t.To}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-VALUE-002 ----------------------------------------------------------

type multiAssetOutflowRule struct{}

const multiAssetThreshold = 3

func (multiAssetOutflowRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-002", Name: "Several different assets leave the wallet",
		Description:        "In simulation, three or more distinct assets leave the sender's wallet in one transaction, a common shape of wallet-draining transactions.",
		Category:           models.CategoryValueTransfer,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceMedium,
		Mitigation:         "Review every outgoing asset in the simulation before signing.",
		FalsePositiveNotes: "Intentional batch payouts, portfolio migrations, and multi-asset deposits also move several assets.",
	}
}

func (r multiAssetOutflowRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) {
		return nil, nil
	}
	assets := map[string]models.AssetTransfer{}
	for _, t := range outflows(ac) {
		assets[assetKey(t.Asset)] = t
	}
	if ac.Tx.Value != nil && ac.Tx.Value.Sign() > 0 {
		assets["native:"] = models.AssetTransfer{Asset: models.AssetRef{Kind: models.AssetNative}}
	}
	if len(assets) < multiAssetThreshold {
		return nil, nil
	}
	keys := make([]string, 0, len(assets))
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	f := core.NewFinding(r.Metadata())
	f.Description = fmt.Sprintf("%d distinct assets leave the sender: %s", len(keys), strings.Join(keys, ", "))
	for _, k := range keys {
		if t := assets[k]; t.Asset.Kind != models.AssetNative {
			f.Evidence = append(f.Evidence, transferEvidence(t))
		}
	}
	return []models.Finding{f}, nil
}

// --- TXS-VALUE-003 ----------------------------------------------------------

type netLossRule struct{}

func (netLossRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-003", Name: "Assets leave the wallet and nothing comes back",
		Description:       "In simulation, the sender loses assets and receives nothing in return, while the call is not a plain transfer. Fake claim, mint, and airdrop pages produce this shape.",
		Category:          models.CategoryValueTransfer,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Make sure you intend to give these assets away. Legitimate swaps, mints, and claims return something.",
		FalsePositiveNotes: "Donations, fee payments, repaying loans, bridging (the return arrives on another chain), and deposits into protocols that track balances internally also match, and so do services that pay their customers out of a contract. " +
			"Severity is low for the well-known lending applications and bridges on TxShield's built-in list, when it pays in for the sender with a function known to do that, and for less than 0.0001 ETH.",
	}
}

func isExplicitSend(c *models.DecodedCall) bool {
	if c == nil {
		return false
	}
	switch c.Kind {
	case models.CallNativeTransfer:
		return true
	case models.CallContract:
	default:
		return false
	}
	switch c.Method {
	case "transfer", "transferFrom", "safeTransferFrom", "safeBatchTransferFrom":
		return true
	}
	if len(c.Children) > 0 && (c.Standard == "multicall" || c.Standard == "multicall3" || c.Standard == "account-batch") {
		for i := range c.Children {
			if !isExplicitSend(&c.Children[i]) {
				return false
			}
		}
		return true
	}
	return false
}

// multicall3 passes on the native currency it is given, and any contract can
// copy its function names.
var multicall3 = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")

// keepsValue reports whether a call that looks like nothing but plain
// transfers also pays its target, which the transfers in it do not explain.
func keepsValue(ac *interfaces.AnalysisContext) bool {
	for _, tc := range core.TopCalls(ac.Tx, ac.Decoded) {
		if tc.Value == nil || tc.Value.Sign() == 0 || tc.Call.Kind == models.CallNativeTransfer {
			continue
		}
		passedOn := new(big.Int)
		if tc.To == multicall3 {
			for _, c := range tc.Call.Children {
				if v, ok := new(big.Int).SetString(string(c.Value), 10); ok {
					passedOn.Add(passedOn, v)
				}
			}
		}
		if passedOn.Cmp(tc.Value) < 0 {
			return true
		}
	}
	return false
}

// payoutElsewhere returns the account that gets what the sender's Uniswap V3
// position pays out, when that is not the sender.
func payoutElsewhere(ac *interfaces.AnalysisContext) (common.Address, bool) {
	collects := false
	var other common.Address
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		var v any
		switch fr.Call.Method {
		case "collect":
			params, _ := core.Param(fr.Call, "params")
			v, _ = core.Field(params, "recipient")
			collects = collects || fr.Call.Standard == "uniswap-v3-position"
		case "unwrapWETH9", "sweepToken":
			v, _ = core.Param(fr.Call, "recipient")
		default:
			return
		}
		// Zero and the contract itself mean that a later call pays it out.
		if a, ok := core.AsAddress(v); ok && a != (common.Address{}) && a != ac.Tx.From && a != fr.Self {
			other = a
		}
	})
	return other, collects && other != (common.Address{})
}

// strangerPaid returns the personal account that a contract pays when the
// sender calls it, if the sender gets nothing. Withdrawing a deposit to a
// thief looks like this, and so does the "start" button of a fake trading bot.
func strangerPaid(ac *interfaces.AnalysisContext) (common.Address, bool) {
	// Who executes a Safe's or a smart account's transaction is not the one
	// whose money moves.
	if !ac.ContractsKnown || ac.Decoded == nil || ac.Decoded.Standard == "gnosis-safe" || ac.Decoded.Kind == models.CallNativeTransfer {
		return common.Address{}, false
	}
	// Exchanges settle trades between other people. Whoever pays there gets
	// something for it.
	trades := map[common.Address]bool{}
	if ac.Tx.To != nil && known.Name(ac.Tx.ChainID, *ac.Tx.To) != "" {
		for _, t := range ac.Simulation.AssetTransfers {
			trades[common.HexToAddress(t.From)] = true
		}
	}
	for _, t := range ac.Simulation.AssetTransfers {
		from, to := common.HexToAddress(t.From), common.HexToAddress(t.To)
		if trades[to] || from == ac.Tx.From || to == ac.Tx.From || to == (common.Address{}) || from == (common.Address{}) || from == to {
			continue
		}
		if payer, info := ac.Contracts[from], ac.Contracts[to]; payer != nil && payer.IsContract && info != nil && !info.IsContract {
			return to, true
		}
	}
	return common.Address{}, false
}

func (r netLossRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) || isExplicitSend(ac.Decoded) && !keepsValue(ac) {
		return nil, nil
	}
	outs := outflows(ac)
	nativeOut := ac.Tx.Value != nil && ac.Tx.Value.Sign() > 0
	payee, elsewhere := payoutElsewhere(ac)
	stranger := false
	if len(outs) == 0 && !nativeOut && !elsewhere {
		if payee, stranger = strangerPaid(ac); !stranger {
			return nil, nil
		}
	}
	for _, t := range ac.Simulation.AssetTransfers {
		if common.HexToAddress(t.To) == ac.Tx.From {
			return nil, nil
		}
	}
	for _, b := range ac.Simulation.BalanceChanges {
		if common.HexToAddress(b.Owner) == ac.Tx.From && b.Asset.Kind != models.AssetNative {
			if d, ok := new(big.Int).SetString(string(b.Delta), 10); ok && d.Sign() > 0 {
				return nil, nil
			}
		}
	}
	f := core.NewFinding(r.Metadata())
	if len(outs) == 0 && !nativeOut {
		f.Title = "What you are owed is paid to someone else"
		f.Description = fmt.Sprintf("The transaction pays out a position of the sender, but to %s. The sender receives nothing.", payee.Hex())
		f.Mitigation = "Check that this is your own account. If a website filled it in, do not sign."
		f.Subjects = []string{payee.Hex()}
		if stranger {
			f.Title = "The transaction pays someone else"
			f.Description = fmt.Sprintf("Nothing leaves the sender's wallet, but the contract pays out to %s, a personal account. The sender receives nothing.", payee.Hex())
			f.Mitigation = "If you expected to get this money, do not sign: it goes to someone else."
			f.Severity, f.Confidence = models.SeverityMedium, models.ConfidenceHigh
		}
		return []models.Finding{f}, nil
	}
	parts := []string{}
	// The call's value usually also appears as a simulated native transfer
	// from the sender; list it once.
	nativeListed := false
	for _, t := range outs {
		if t.Asset.Kind == models.AssetNative {
			nativeListed = true
		}
	}
	if nativeOut && !nativeListed {
		parts = append(parts, ac.Tx.Value.String()+" wei of native currency")
	}
	for _, t := range outs {
		parts = append(parts, fmt.Sprintf("%s of %s", t.Amount, assetLabel(t.Asset)))
		f.Evidence = append(f.Evidence, transferEvidence(t))
	}
	f.Description = "The sender gives away " + strings.Join(parts, ", ") + " and receives no assets in the simulation."
	if nextToNothing(ac, outs) {
		f.Title = "Next to nothing leaves the wallet"
		f.Severity = models.SeverityLow
	}
	if app, ok := known.Deposit(ac); ok {
		f.Severity = models.SeverityLow
		if app.Bridge {
			f.Title = "Assets go to a bridge"
			f.Description += fmt.Sprintf(" They go to %s, a well-known bridge: they should arrive on another network, which TxShield cannot check.", app.Name)
			f.Mitigation = "Check on the bridge's own site which network and which address the assets arrive at."
		} else {
			f.Title = "Assets go to a well-known application"
			f.Description += fmt.Sprintf(" They go to %s, a well-known application, on behalf of the sender.", app.Name)
			f.Mitigation = "Check that you meant to pay this in."
		}
	}
	return []models.Finding{f}, nil
}

// dustWei is 0.0001 ETH: a tiny fee, often less than the transaction costs.
// Fake claim pages ask for more.
var dustWei = big.NewInt(100_000_000_000_000)

// nextToNothing reports whether all that leaves the wallet is a tiny amount
// of the native currency.
func nextToNothing(ac *interfaces.AnalysisContext, outs []models.AssetTransfer) bool {
	sum := new(big.Int)
	for _, t := range outs {
		v, ok := new(big.Int).SetString(string(t.Amount), 10)
		if !ok || t.Asset.Kind != models.AssetNative {
			return false
		}
		sum.Add(sum, v)
	}
	if v := ac.Tx.Value; v != nil && v.Cmp(sum) > 0 {
		sum = v
	}
	return sum.Cmp(dustWei) < 0
}

// --- TXS-VALUE-004 ----------------------------------------------------------

type valueToNonPayableRule struct{}

func (valueToNonPayableRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-004", Name: "Native currency sent to a non-payable or unrecognized function",
		Description:        "The transaction sends native currency with a call that standard implementations do not accept payment for (token approvals, transfers, permits), or to a function TxShield cannot identify. Fake claim and airdrop contracts use payable functions to collect fees.",
		Category:           models.CategoryValueTransfer,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Check why this call needs native currency. Token approvals and transfers never require it.",
		FalsePositiveNotes: "Many legitimate unrecognized functions are payable (mints, deposits, bridge fees). Confidence is low for unrecognized functions, and so is the severity below 0.0001 ETH.",
	}
}

var nonPayableStandards = map[string]bool{
	"erc20": true, "erc20|erc721": true, "erc721": true, "erc721|erc1155": true, "erc1155": true,
	"eip2612-permit": true, "dai-permit": true, "permit2": true, "ownable": true,
}

func (r valueToNonPayableRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	seen := map[string]bool{}
	for _, tc := range core.TopCalls(ac.Tx, ac.Decoded) {
		if tc.Value == nil || tc.Value.Sign() == 0 {
			continue
		}
		c := tc.Call
		if _, ok := known.Deposit(ac); ok && c.Kind == models.CallUnknown {
			continue // the function is known to take payments
		}
		f := core.NewFinding(r.Metadata(), tc.To.Hex())
		switch {
		case c.Kind == models.CallUnknown:
			f.Confidence = models.ConfidenceLow
			f.Source = models.SourceHeuristic
			f.Description = fmt.Sprintf("%s wei sent with unrecognized function %s.", tc.Value, c.Selector)
			if tc.Value.Cmp(dustWei) < 0 {
				f.Severity = models.SeverityLow
			}
		case c.Kind == models.CallContract && nonPayableStandards[c.Standard]:
			f.Description = fmt.Sprintf("%s wei sent with %s, which standard %s contracts do not accept payment for.", tc.Value, c.Signature, c.Standard)
		default:
			continue
		}
		if seen[f.Description+tc.To.Hex()] {
			continue
		}
		seen[f.Description+tc.To.Hex()] = true
		f.Subjects = []string{tc.To.Hex()}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-VALUE-005 ----------------------------------------------------------

type fullBalanceRule struct{}

func (fullBalanceRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-005", Name: "Entire balance leaves the wallet",
		Description:       "In simulation, all or nearly all (90 %) of what the sender holds of an asset is sent to someone else with a plain transfer, which brings nothing back. An NFT that is sent to a personal account counts too.",
		Category:          models.CategoryValueTransfer,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Confirm that you started this transfer yourself and that the receiving address is right. A transfer cannot be taken back.",
		FalsePositiveNotes: "Moving everything to another wallet of your own looks the same. " +
			"Severity is low when the whole balance goes into an application instead, such as selling a full position, and for amounts worth less than 0.001 ETH.",
	}
}

// wholeBalancePercent is how much of a balance counts as all of it. A little
// less than everything empties a wallet just as well.
const wholeBalancePercent = 90

// pettyWei is an amount too small to warn about (0.001 ETH).
var pettyWei = big.NewInt(1_000_000_000_000_000)

func petty(ac *interfaces.AnalysisContext, a models.AssetRef, amount *big.Int) bool {
	if a.Kind == models.AssetNative {
		return amount.Cmp(pettyWei) < 0
	}
	p, ok := ac.Prices[common.HexToAddress(a.Address)]
	return ok && a.Kind == models.AssetERC20 && p.Of(amount).Cmp(pettyWei) < 0
}

// sent is what plain transfers in the calldata move from the sender to others.
type sent struct {
	amounts map[string]*big.Int // by asset key; for ERC-721 by collection
	to      map[string]common.Address
	nfts    []sentNFT
}

type sentNFT struct {
	collection, to common.Address
	id             string
}

func plainTransfers(ac *interfaces.AnalysisContext) sent {
	out := sent{amounts: map[string]*big.Int{}, to: map[string]common.Address{}}
	add := func(a models.AssetRef, to common.Address, amount *big.Int) {
		if to == ac.Tx.From || amount == nil || amount.Sign() <= 0 {
			return
		}
		k := assetKey(a)
		if out.amounts[k] == nil {
			out.amounts[k] = new(big.Int)
		}
		out.amounts[k].Add(out.amounts[k], amount)
		out.to[k] = to
	}
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		mine := fr.Sender == ac.Tx.From
		if c.Kind == models.CallNativeTransfer {
			value := ac.Tx.Value
			if fr.Depth > 0 {
				value, _ = new(big.Int).SetString(string(c.Value), 10)
			}
			if mine || fr.Sender == multicall3 {
				add(models.AssetRef{Kind: models.AssetNative}, fr.Self, value)
			}
			return
		}
		if c.Kind != models.CallContract || (c.Standard != "erc20" && c.Standard != "erc20|erc721" && c.Standard != "erc721" && c.Standard != "erc1155") {
			return
		}
		to, ok := core.Param(c, "to")
		if !ok {
			return
		}
		recipient, _ := core.AsAddress(to)
		if v, ok := core.Param(c, "from"); ok {
			from, _ := core.AsAddress(v)
			mine = from == ac.Tx.From
		}
		if !mine {
			return
		}
		number := func(name string) *big.Int {
			v, _ := core.Param(c, name)
			n, _ := core.AsBig(v)
			return n
		}
		token := fr.Self.Hex()
		switch c.Method {
		case "transfer":
			add(models.AssetRef{Kind: models.AssetERC20, Address: token}, recipient, number("amount"))
		case "transferFrom":
			// The number is an amount or an NFT's ID; the simulation tells.
			n := number("amountOrTokenId")
			add(models.AssetRef{Kind: models.AssetERC20, Address: token}, recipient, n)
			if n != nil && recipient != ac.Tx.From {
				out.nfts = append(out.nfts, sentNFT{fr.Self, recipient, n.String()})
			}
		case "safeBatchTransferFrom":
			ids, _ := core.Param(c, "ids")
			amounts, _ := core.Param(c, "amounts")
			is, _ := ids.([]any)
			as, _ := amounts.([]any)
			for i := 0; i < len(is) && i < len(as); i++ {
				id, ok := core.AsBig(is[i])
				if n, ok2 := core.AsBig(as[i]); ok && ok2 {
					add(models.AssetRef{Kind: models.AssetERC1155, Address: token, TokenID: models.QuantityFromBig(id)}, recipient, n)
				}
			}
		case "safeTransferFrom":
			if id := number("tokenId"); id != nil && recipient != ac.Tx.From {
				out.nfts = append(out.nfts, sentNFT{fr.Self, recipient, id.String()})
			}
			if id := number("id"); id != nil {
				add(models.AssetRef{Kind: models.AssetERC1155, Address: token, TokenID: models.QuantityFromBig(id)}, recipient, number("amount"))
			}
		}
	})
	return out
}

func (r fullBalanceRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) {
		return nil, nil
	}
	var out []models.Finding
	plain := plainTransfers(ac)
	for _, b := range ac.Simulation.BalanceChanges {
		if common.HexToAddress(b.Owner) != ac.Tx.From {
			continue
		}
		before, ok1 := new(big.Int).SetString(string(b.Before), 10)
		after, ok2 := new(big.Int).SetString(string(b.After), 10)
		if !ok1 || !ok2 || before.Sign() <= 0 {
			continue
		}
		lost := new(big.Int).Sub(before, after)
		most := func(v *big.Int) bool {
			return new(big.Int).Mul(v, big.NewInt(100)).Cmp(new(big.Int).Mul(before, big.NewInt(wholeBalancePercent))) >= 0
		}
		amount := plain.amounts[assetKey(b.Asset)]
		given := amount != nil && most(amount) && most(lost)
		// Something else that uses up a balance, such as selling all of it, is
		// ordinary and only worth a note.
		if !given && (after.Sign() != 0 || b.Asset.Kind == models.AssetNative) {
			continue
		}
		f := core.NewFinding(r.Metadata(), assetKey(b.Asset))
		if given {
			f.Description = fmt.Sprintf("The transaction sends %s of the %s that the sender has of %s to %s.", amount, before, assetLabel(b.Asset), plain.to[assetKey(b.Asset)].Hex())
			f.Subjects = []string{plain.to[assetKey(b.Asset)].Hex()}
		} else {
			f.Title = "Entire token balance is used"
			f.Description = fmt.Sprintf("Balance of %s goes from %s to 0.", assetLabel(b.Asset), b.Before)
			f.Mitigation = "Confirm you intend to move your full balance of this token."
		}
		if !given || petty(ac, b.Asset, amount) {
			f.Severity = models.SeverityLow
		}
		if b.Asset.Address != "" {
			f.Subjects = append(f.Subjects, b.Asset.Address)
		}
		f.Evidence = []models.Evidence{core.Evidence("simulation_balance", "pre/post balance from simulation", models.SourceFact,
			map[string]string{"asset": b.Asset.Address, "before": string(b.Before), "after": string(b.After)})}
		out = append(out, f)
	}
	return append(out, r.nfts(ac, plain)...), nil
}

// nfts reports NFTs that plain transfers hand to a personal account.
// Applications take NFTs in with the same call, so contracts are left out.
func (r fullBalanceRule) nfts(ac *interfaces.AnalysisContext, plain sent) []models.Finding {
	if !ac.ContractsKnown {
		return nil
	}
	var out []models.Finding
	for _, n := range plain.nfts {
		if info := ac.Contracts[n.to]; info == nil || info.IsContract {
			continue
		}
		for _, t := range outflows(ac) {
			if t.Asset.Kind != models.AssetERC721 || common.HexToAddress(t.Asset.Address) != n.collection || string(t.Asset.TokenID) != n.id {
				continue
			}
			f := core.NewFinding(r.Metadata(), assetKey(t.Asset))
			f.Title = "NFT is sent to another account"
			f.Description = fmt.Sprintf("The transaction sends %s to %s, a personal account, and nothing comes back for it.", assetLabel(t.Asset), n.to.Hex())
			f.Subjects = []string{n.to.Hex(), n.collection.Hex()}
			f.Evidence = []models.Evidence{transferEvidence(t)}
			out = append(out, f)
			break
		}
	}
	return out
}

// --- TXS-VALUE-006 ----------------------------------------------------------

type unfairTradeRule struct{}

func (unfairTradeRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-006", Name: "You give far more than you get",
		Description:       "In simulation, what comes back to the sender is worth less than half of what leaves, at current market prices. Fake swaps and swaps that pay someone else produce this shape.",
		Category:          models.CategoryValueTransfer,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Do not sign unless you know where the rest goes. Compare the amounts with a price you look up yourself.",
		FalsePositiveNotes: "Bridges that return a small remainder, and very large trades of rarely traded tokens, also match. " +
			"Only on Ethereum, and only when everything that comes back has a market on Uniswap V2 or V3; prices there can differ from other places. A price never lowers another finding.",
	}
}

// tradeFloorWei is the smallest trade worth comparing (0.01 ETH).
var tradeFloorWei = big.NewInt(10_000_000_000_000_000)

func (r unfairTradeRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) || len(ac.Prices) == 0 {
		return nil, nil
	}
	if _, ok := known.Deposit(ac); ok {
		return nil, nil // the rest arrives on another network or stays on deposit
	}
	var gives, gets []models.SignedAsset
	for _, b := range ac.Simulation.BalanceChanges {
		d, ok := new(big.Int).SetString(string(b.Delta), 10)
		if !ok || common.HexToAddress(b.Owner) != ac.Tx.From {
			continue
		}
		a := models.SignedAsset{Asset: b.Asset, Amount: models.QuantityFromBig(new(big.Int).Abs(d))}
		if d.Sign() < 0 {
			gives = append(gives, a)
		} else if d.Sign() > 0 {
			gets = append(gets, a)
		}
	}
	if len(gets) == 0 {
		return nil, nil // TXS-VALUE-003
	}
	paid, _ := core.Worth(ac.Prices, gives, true)
	back, all := core.Worth(ac.Prices, gets, false)
	if !all || paid.Cmp(tradeFloorWei) < 0 || new(big.Int).Lsh(back, 1).Cmp(paid) >= 0 {
		return nil, nil
	}
	f := core.NewFinding(r.Metadata())
	if new(big.Int).Mul(back, big.NewInt(10)).Cmp(paid) < 0 {
		f.Confidence = models.ConfidenceHigh
	}
	f.Description = fmt.Sprintf("At market prices, %s ETH worth of assets leaves the wallet and %s ETH worth comes back.", core.Ether(paid), core.Ether(back))
	f.Evidence = []models.Evidence{core.Evidence("market_price", "value at Uniswap prices", models.SourceFact, map[string]string{"givesWei": paid.String(), "getsWei": back.String()})}
	return []models.Finding{f}, nil
}

// --- TXS-VALUE-007 ----------------------------------------------------------

type boomerangRule struct{}

func (boomerangRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-007", Name: "Your money only comes back if the contract wants it to",
		Description: "The transaction sends money to a contract that hands it straight back in the simulation, and the sender gets nothing else for it. " +
			"Scam contracts do this to look harmless: they are switched over after the check, and then keep everything. One victim lost 143 ETH to a claim like this.",
		Category:           models.CategoryValueTransfer,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceMedium,
		Mitigation:         "Do not sign. A real claim or refund never needs you to send money first.",
		FalsePositiveNotes: "A purchase that comes too late and is refunded in full also matches, and so do trading bots that start with their own money. Requires simulation; amounts below 0.01 ETH are ignored.",
		References:         []string{"https://defihacklabs.substack.com/p/transaction-simulation-spoofing-a"},
	}
}

func (r boomerangRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) || ac.Tx.Value == nil || ac.Tx.Value.Cmp(tradeFloorWei) < 0 || ac.Tx.To == nil || *ac.Tx.To == ac.Tx.From {
		return nil, nil
	}
	back := new(big.Int)
	for _, t := range ac.Simulation.AssetTransfers {
		if common.HexToAddress(t.To) != ac.Tx.From {
			continue
		}
		if t.Asset.Kind != models.AssetNative {
			return nil, nil // something was bought
		}
		if n, ok := new(big.Int).SetString(string(t.Amount), 10); ok && common.HexToAddress(t.From) != ac.Tx.From {
			back.Add(back, n)
		}
	}
	// Nine tenths, so that keeping a little does not hide it.
	if new(big.Int).Mul(back, big.NewInt(10)).Cmp(new(big.Int).Mul(ac.Tx.Value, big.NewInt(9))) < 0 {
		return nil, nil
	}
	f := core.NewFinding(r.Metadata(), ac.Tx.To.Hex())
	f.Description = fmt.Sprintf("The transaction sends %s ETH to %s. In the simulation %s ETH comes back and nothing else happens, but nothing forces the contract to pay it back for real.", core.Ether(ac.Tx.Value), ac.Tx.To.Hex(), core.Ether(back))
	if ac.Tx.ChainID != 1 {
		f.Description = strings.ReplaceAll(f.Description, " ETH", " of the network's currency")
	}
	f.Subjects = []string{ac.Tx.To.Hex()}
	return []models.Finding{f}, nil
}

// --- TXS-VALUE-008 ----------------------------------------------------------

type unsellableRule struct{}

func (unsellableRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-VALUE-008", Name: "Token can be bought but not sold",
		Description:       "After the simulated purchase, TxShield tries to send the token back to the market it came from. The token's contract refuses, or keeps at least half. Tokens like this are called honeypots: the price only goes up, because nobody can sell.",
		Category:          models.CategoryValueTransfer,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Do not buy it. What you pay is lost.",
		FalsePositiveNotes: "Tokens that lock a purchase for a while, and shares that cannot be passed on by design, also match. " +
			"A token that can be sold today can still be blocked by its owner tomorrow. Needs simulation through eth_simulateV1.",
	}
}

func (r unsellableRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) {
		return nil, nil
	}
	var out []models.Finding
	for _, s := range ac.Simulation.Resales {
		amount, ok1 := new(big.Int).SetString(string(s.Amount), 10)
		arrived, ok2 := new(big.Int).SetString(string(s.Arrived), 10)
		if !ok1 || !ok2 || amount.Sign() <= 0 || !s.Refused && new(big.Int).Lsh(arrived, 1).Cmp(amount) > 0 {
			continue
		}
		f := core.NewFinding(r.Metadata(), s.Token)
		f.Description = fmt.Sprintf("Token %s can be bought, but its contract refuses to let you send it back to the market.", s.Token)
		if !s.Refused {
			f.Description = fmt.Sprintf("Token %s can be bought, but only %s of %s arrive when you sell it.", s.Token, arrived, amount)
		}
		f.Subjects = []string{s.Token}
		f.Evidence = []models.Evidence{core.Evidence("simulated_resale", "the token was sent back to where it came from", models.SourceFact,
			map[string]string{"token": s.Token, "to": s.To, "amount": string(s.Amount), "arrived": string(s.Arrived)})}
		out = append(out, f)
	}
	return out, nil
}
