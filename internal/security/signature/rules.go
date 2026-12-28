package signature

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/logging"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Rules returns the rules that judge signing requests. They stay silent when
// a transaction is analyzed.
func Rules() []interfaces.Rule {
	return []interfaces.Rule{
		rule{permitMeta, permits}, rule{transferMeta, transfers}, rule{worthlessOrderMeta, worthlessOrders},
		rule{blindMeta, blindSignature}, rule{opaqueMeta, opaqueMessage}, rule{wrongSiteMeta, wrongSite},
		rule{wrongChainMeta, wrongChain}, rule{mismatchMeta, mismatches}, rule{unrecognizedMeta, unrecognized},
		rule{unfairOrderMeta, unfairOrders}, rule{appActionMeta, appActions},
	}
}

// rule is a detector over the facts of a signing request.
type rule struct {
	meta models.RuleMetadata
	eval func(meta models.RuleMetadata, f *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding
}

func (r rule) Metadata() models.RuleMetadata { return r.meta }

func (r rule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if ac.Signature == nil {
		return nil, nil
	}
	return r.eval(r.meta, ac.Signature, ac), nil
}

func evidence(typ, detail string, data map[string]string) []models.Evidence {
	return []models.Evidence{core.Evidence(typ, detail, models.SourceFact, data)}
}

func own(ac *interfaces.AnalysisContext, transfer bool) []models.ApprovalGrant {
	var out []models.ApprovalGrant
	for _, g := range ac.Approvals {
		if g.OwnerIsSender && !g.Revocation && (g.Kind == models.ApprovalPermit2Transfer) == transfer {
			out = append(out, g)
		}
	}
	return out
}

// --- TXS-SIGN-001 -----------------------------------------------------------

var permitMeta = models.RuleMetadata{
	ID: "TXS-SIGN-001", Name: "Signature grants a token permission",
	Description:        "Signing this message gives a spender permission to move tokens. No transaction appears in the wallet and no gas is paid, which is why phishing sites ask for signatures like this.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityLow,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Sign only if you started a swap, deposit, or listing that needs this token, and the spender is the contract you expect.",
	FalsePositiveNotes: "Exchanges and lending apps use permits to save a transaction. How risky the permission is depends on the spender and amount, which the approval rules judge.",
	References:         []string{"https://eips.ethereum.org/EIPS/eip-2612"},
}

func permits(meta models.RuleMetadata, _ *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for _, g := range own(ac, false) {
		f := core.NewFinding(meta, g.Token, g.Spender)
		f.Description = fmt.Sprintf("Whoever holds this signature can let %s use %s.", g.Spender, amountOf(g))
		f.Subjects = []string{g.Token, g.Spender}
		f.Evidence = evidence("signed_message", "permission named in the message", map[string]string{"token": g.Token, "spender": g.Spender, "kind": string(g.Kind)})
		out = append(out, f)
	}
	return out
}

// --- TXS-SIGN-002 -----------------------------------------------------------

var transferMeta = models.RuleMetadata{
	ID: "TXS-SIGN-002", Name: "Signature moves tokens directly",
	Description:        "This message is a complete order to move tokens. Whoever holds the signature can take the tokens without anything further from the signer.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityMedium,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Treat it like sending the tokens now. Check the recipient or spender and the exact amount.",
	FalsePositiveNotes: "Gasless payments and intent-based exchanges work this way. Severity is low when the message carries extra terms (a Permit2 witness) and goes to a well-known contract, or to one with published source code, that is expected to enforce them.",
	References:         []string{"https://eips.ethereum.org/EIPS/eip-3009"},
}

func transfers(meta models.RuleMetadata, s *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for _, g := range own(ac, true) {
		f := core.NewFinding(meta, g.Token, g.Spender)
		f.Description = fmt.Sprintf("%s can take %s once, with only this signature.", g.Spender, amountOf(g))
		if s.Conditional {
			f.Description += " The message also carries terms that this contract is expected to enforce; TxShield cannot check that it does."
			if enforced(ac, g.Spender) {
				f.Severity = models.SeverityLow
			}
		}
		f.Subjects = []string{g.Token, g.Spender}
		out = append(out, f)
	}
	if s.Summary.Kind == models.SignatureTokenTransfer && len(s.Orders) == 0 {
		for _, t := range s.Outgoing {
			f := core.NewFinding(meta, t.Asset.Address, t.To)
			f.Description = fmt.Sprintf("Anyone who holds this signature can send %s base units of token %s to %s.", t.Amount, t.Asset.Address, t.To)
			f.Subjects = []string{t.Asset.Address, t.To}
			out = append(out, f)
		}
	}
	return out
}

// --- TXS-SIGN-003 -----------------------------------------------------------

var worthlessOrderMeta = models.RuleMetadata{
	ID: "TXS-SIGN-003", Name: "Order gives assets away for nothing",
	Description:        "The marketplace order offers assets, but nothing (or next to nothing) is paid to the account that makes the offer. Anyone can fill it and take the assets.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityCritical,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Do not sign. A real listing pays the seller; this one is a common way to steal NFTs.",
	FalsePositiveNotes: "Giving an NFT away through an order, or being paid to a second wallet, also matches.",
}

// Payments below these amounts are treated as nothing: 10^12 wei, or 1000
// base units of a token.
var (
	dustNative = big.NewInt(1_000_000_000_000)
	dustToken  = big.NewInt(1_000)
)

func worthless(a models.SignedAsset) bool {
	v, ok := new(big.Int).SetString(string(a.Amount), 10)
	if !ok || v.Sign() <= 0 {
		return true
	}
	switch a.Asset.Kind {
	case models.AssetNative:
		return v.Cmp(dustNative) < 0
	case models.AssetERC20:
		return v.Cmp(dustToken) < 0
	}
	return false
}

func worthlessOrders(meta models.RuleMetadata, s *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for i, o := range s.Orders {
		gives, gets := 0, 0
		for _, a := range o.Outgoing {
			if v, ok := new(big.Int).SetString(string(a.Amount), 10); ok && v.Sign() > 0 {
				gives++
			}
		}
		for _, a := range o.Incoming {
			if !worthless(a) {
				gets++
			}
		}
		if gives == 0 || gets > 0 {
			continue
		}
		f := core.NewFinding(meta, fmt.Sprint(i))
		f.Description = fmt.Sprintf("The order gives away %d item(s) and pays %s nothing.", gives, o.Offerer)
		if len(o.Incoming) > 0 {
			f.Description = fmt.Sprintf("The order gives away %d item(s) and pays %s next to nothing.", gives, o.Offerer)
		}
		if len(o.Others) > 0 {
			payee := common.HexToAddress(o.Others[0].To)
			f.Description += fmt.Sprintf(" The proceeds go to %s.", payee.Hex())
			if info := ac.Contracts[payee]; o.PassesOn && info != nil && info.IsContract {
				f.Severity = models.SeverityMedium
				f.Title = "TxShield cannot see who gets the money for this order"
				f.Description = fmt.Sprintf("The order pays the contract %s, which should pass the money on. The message does not say to whom.", payee.Hex())
				f.Mitigation = "Sign only if you placed this order yourself on the exchange's own site."
			}
		}
		if who := common.HexToAddress(o.Offerer); who != ac.Tx.From {
			f.Severity = models.SeverityMedium
			f.Title = "Order gives away the assets of another account"
			f.Description += fmt.Sprintf(" It is in the name of %s, not of the account that signs. If that is a smart account of yours, it loses the assets.", who.Hex())
		}
		for _, a := range o.Outgoing {
			if a.Asset.Address != "" && len(f.Subjects) < 10 {
				f.Subjects = append(f.Subjects, a.Asset.Address)
			}
		}
		out = append(out, f)
	}
	return out
}

// --- TXS-SIGN-004 -----------------------------------------------------------

var blindMeta = models.RuleMetadata{
	ID: "TXS-SIGN-004", Name: "Blind signature (eth_sign)",
	Description:        "eth_sign signs any hash as it is. The hash can be a complete transaction that empties the wallet, and nobody can tell from looking at it.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityCritical,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Do not sign. Modern applications never need eth_sign, and most wallets have removed it.",
	FalsePositiveNotes: "Some wallets add the personal_sign prefix to eth_sign requests, which makes them harmless. TxShield cannot know what your wallet does.",
}

func blindSignature(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	if s.Summary.Method != models.SignEth {
		return nil
	}
	f := core.NewFinding(meta)
	if s.Opaque == "" { // readable text is not a transaction hash
		f.Severity = models.SeverityHigh
		f.Confidence = models.ConfidenceMedium
		f.Description = "The site uses eth_sign, a method that can also sign complete transactions. This request contains readable text."
	}
	return []models.Finding{f}
}

// --- TXS-SIGN-005 -----------------------------------------------------------

var opaqueMeta = models.RuleMetadata{
	ID: "TXS-SIGN-005", Name: "Message cannot be read",
	Description:        "The message is a hash or binary data, so neither you nor TxShield can tell what signing it approves.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityMedium,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Ask the application what the hash stands for. Do not sign if it cannot show you the content.",
	FalsePositiveNotes: "Smart accounts and some marketplaces sign hashes of operations that they show elsewhere on the page.",
}

func opaqueMessage(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	if s.Opaque == "" || s.Summary.Method == models.SignEth {
		return nil
	}
	f := core.NewFinding(meta)
	f.Description = "This message cannot be read: " + s.Opaque + "."
	if s.Summary.Kind == models.SignatureRelayedTransaction {
		f.Title = "Nobody can tell what this call would do"
		f.Description = "Someone else would send a call in your name, and TxShield cannot say what it does: " + s.Opaque + "."
		f.Mitigation = "Sign only if you know exactly what this application is about to do for you."
	}
	return []models.Finding{f}
}

// --- TXS-SIGN-006 -----------------------------------------------------------

var wrongSiteMeta = models.RuleMetadata{
	ID: "TXS-SIGN-006", Name: "Sign-in message is for a different site",
	Description:        "The message signs you in to one site, but another site is asking for it. That site could then use your account there.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityHigh,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Do not sign. Open the real site yourself and sign in there.",
	FalsePositiveNotes: "Test deployments, embedded pages, and sites that moved to a new address sometimes keep the old domain in their sign-in message.",
	References:         []string{"https://eips.ethereum.org/EIPS/eip-4361"},
}

func wrongSite(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	d := s.Summary.SignIn
	if len(s.Sites) > 0 && s.OriginHost != "" && !atHome(s.OriginHost, s.Sites) {
		f := core.NewFinding(meta)
		sites := logging.Sanitize(strings.Join(s.Sites, ", "), 200)
		f.Description = fmt.Sprintf("The message signs in to %s, but %s is asking for it.", sites, logging.Sanitize(s.OriginHost, 100))
		if d == nil { // only the text says so, and it may just mention another site
			f.Severity = models.SeverityMedium
			f.Description = fmt.Sprintf("The message looks like a sign-in and names %s, but %s is asking for it.", sites, logging.Sanitize(s.OriginHost, 100))
		}
		return []models.Finding{f}
	}
	if d == nil || len(s.Sites) > 0 || s.OriginHost == "" || sameSite(d.Domain, s.OriginHost) {
		return nil
	}
	f := core.NewFinding(meta)
	f.Description = fmt.Sprintf("The message signs in to %s, but %s is asking for it.", logging.Sanitize(d.Domain, 100), logging.Sanitize(s.OriginHost, 100))
	f.Evidence = evidence("signed_message", "domain in the message and origin of the request", map[string]string{
		"domain": logging.Sanitize(d.Domain, 253), "origin": logging.Sanitize(s.OriginHost, 253)})
	return []models.Finding{f}
}

// sameSite compares the domain in a sign-in message with the page's host.
// The port counts only when the message names one.
func sameSite(domain, originHost string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "/"))
	if i := strings.LastIndexByte(domain, '@'); i >= 0 { // user info is not part of the host
		domain = domain[i+1:]
	}
	if domain == originHost {
		return true
	}
	host := originHost
	if h, _, err := net.SplitHostPort(originHost); err == nil {
		host = h
	}
	return domain == host
}

// --- TXS-SIGN-007 -----------------------------------------------------------

var wrongChainMeta = models.RuleMetadata{
	ID: "TXS-SIGN-007", Name: "Signature is for another network",
	Description:        "The message is valid on a different network than the one the wallet is connected to, so its effect happens somewhere you are not looking.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityMedium,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Check which network the application uses before signing.",
	FalsePositiveNotes: "Some applications settle on one fixed network and never ask the wallet to switch.",
}

func wrongChain(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	if s.Summary.Domain == nil || s.Summary.Domain.ChainID == "" || string(s.Summary.Domain.ChainID) == fmt.Sprint(s.WalletChainID) {
		return nil
	}
	f := core.NewFinding(meta)
	f.Description = fmt.Sprintf("The message is for network %s, but the wallet is connected to network %d.", s.Summary.Domain.ChainID, s.WalletChainID)
	return []models.Finding{f}
}

// --- TXS-SIGN-008 -----------------------------------------------------------

var mismatchMeta = models.RuleMetadata{
	ID: "TXS-SIGN-008", Name: "Message can be shown differently than it is signed",
	Description:        "Values in the message do not fit the types it declares, or it hides characters. A wallet may then display something other than what is signed.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityHigh,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Do not sign unless the application can explain the malformed values.",
	FalsePositiveNotes: "Careless applications also produce slightly malformed messages. Harmless mismatches are reported as medium.",
	References:         []string{"https://eips.ethereum.org/EIPS/eip-712"},
}

func mismatches(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	if len(s.Problems) == 0 {
		return nil
	}
	f := core.NewFinding(meta)
	f.Severity, f.Confidence = models.SeverityMedium, models.ConfidenceMedium
	var parts []string
	for _, p := range s.Problems {
		if p.Misleading {
			f.Severity, f.Confidence = meta.DefaultSeverity, meta.DefaultConfidence
		}
		line := logging.Sanitize(p.Path+" "+p.Message, 300)
		f.Evidence = append(f.Evidence, core.Evidence("signed_message", line, models.SourceFact, nil))
		if len(parts) < 3 {
			parts = append(parts, line)
		}
	}
	f.Description = strings.Join(parts, "; ")
	if n := len(s.Problems) - len(parts); n > 0 {
		f.Description += fmt.Sprintf("; and %d more", n)
	}
	f.Description += "."
	return []models.Finding{f}
}

// --- TXS-SIGN-009 -----------------------------------------------------------

var unrecognizedMeta = models.RuleMetadata{
	ID: "TXS-SIGN-009", Name: "Unrecognized message that may move assets",
	Description:        "TxShield does not know this message type, and the names in it suggest that it can move assets or grant a permission.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityMedium,
	DefaultConfidence:  models.ConfidenceMedium,
	Mitigation:         "Read every field in the wallet. Sign only if you know the application and expect this exact request.",
	FalsePositiveNotes: "Many exchanges and games define their own message types. The names are only a hint.",
}

func unrecognized(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	if s.Summary.Kind != models.SignatureUnknownTyped || len(s.Hints) == 0 {
		return nil
	}
	f := core.NewFinding(meta)
	f.Source = models.SourceHeuristic
	f.Description = "TxShield does not know this message type. Names that suggest it can move assets: " + strings.Join(s.Hints, ", ") + "."
	return []models.Finding{f}
}

// --- TXS-SIGN-010 -----------------------------------------------------------

var unfairOrderMeta = models.RuleMetadata{
	ID: "TXS-SIGN-010", Name: "Order pays you far less than it should",
	Description:       "The marketplace order pays the account that makes it, but far too little: most of the price goes to someone else, the price is tiny, or the assets are worth much more at current market prices.",
	Category:          models.CategorySignature,
	DefaultSeverity:   models.SeverityHigh,
	DefaultConfidence: models.ConfidenceHigh,
	Mitigation:        "Do not sign. Compare the price in the order with the price you agreed to on the marketplace.",
	FalsePositiveNotes: "Splitting a sale with a partner through the order also matches. NFTs that really are worth less than 0.00001 ETH, and bids of nearly a whole token balance, are reported as medium. " +
		"Market prices are compared only on Ethereum, for tokens with a market on Uniswap V2 or V3.",
}

var (
	// tinyPriceWei is 0.00001 ETH. Fewer than 1 in 100 NFT sales on OpenSea
	// are below it (3,792 sales in December 2026), while 1 in 4 are below
	// 0.0005 ETH: many NFTs really are worth that little.
	tinyPriceWei = big.NewInt(10_000_000_000_000)
	// tradeFloorWei is the smallest trade worth comparing (0.01 ETH).
	tradeFloorWei = big.NewInt(10_000_000_000_000_000)
)

// bidPercent is how much of a token balance a bid may take before it counts as
// all of it.
const bidPercent = 90

func isNFT(a models.SignedAsset) bool {
	return a.Asset.Kind == models.AssetERC721 || a.Asset.Kind == models.AssetERC1155
}

func amountIn(assets []models.SignedAsset, of models.AssetRef) *big.Int {
	sum := new(big.Int)
	for _, a := range assets {
		if v, ok := new(big.Int).SetString(string(a.Amount), 10); ok && a.Asset.Kind == of.Kind && strings.EqualFold(a.Asset.Address, of.Address) {
			sum.Add(sum, v)
		}
	}
	return sum
}

func unfairOrders(meta models.RuleMetadata, s *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for i, o := range s.Orders {
		if common.HexToAddress(o.Offerer) != ac.Tx.From || !slices.ContainsFunc(o.Incoming, func(a models.SignedAsset) bool { return !worthless(a) }) {
			continue // an order that pays nothing is TXS-SIGN-003
		}
		f := core.NewFinding(meta, fmt.Sprint(i))
		if why, severity := unfair(o, ac); why != "" {
			f.Description, f.Severity = why, severity
			if severity == models.SeverityMedium {
				f.Title = "Check the price in this order"
			}
			for _, a := range o.Outgoing {
				if a.Asset.Address != "" && len(f.Subjects) < 10 {
					f.Subjects = append(f.Subjects, a.Asset.Address)
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// unfair says what is wrong with an order's price, "" when nothing is.
func unfair(o interfaces.SignedOrder, ac *interfaces.AnalysisContext) (string, models.Severity) {
	if slices.ContainsFunc(o.Incoming, isNFT) { // a bid: nobody but the bidder knows what the NFT is worth
		for _, a := range o.Outgoing {
			held := ac.TokenBalance[interfaces.Holding{Owner: ac.Tx.From, Token: common.HexToAddress(a.Asset.Address)}]
			if a.Asset.Kind != models.AssetERC20 || held == nil || held.Sign() <= 0 {
				continue
			}
			if spent := amountIn(o.Outgoing, a.Asset); new(big.Int).Mul(spent, big.NewInt(100)).Cmp(new(big.Int).Mul(held, big.NewInt(bidPercent))) >= 0 {
				return fmt.Sprintf("The order can take %s of the %s that the account has of token %s, in exchange for an NFT that TxShield cannot put a price on.", spent, held, a.Asset.Address), models.SeverityMedium
			}
		}
		return "", 0
	}
	for _, a := range o.Others {
		theirs, mine := amountIn(o.Others, a.Asset), amountIn(o.Incoming, a.Asset)
		if !isNFT(a) && theirs.Cmp(mine) > 0 && mine.Sign() > 0 {
			return fmt.Sprintf("Most of the price goes to someone else: %s of %s, and only %s to the account that makes the order.", theirs, currencyName(a.Asset), mine), models.SeverityHigh
		}
	}
	gets, priced := core.Worth(ac.Prices, o.Incoming, false)
	if !priced {
		return "", 0
	}
	if others, _ := core.Worth(ac.Prices, o.Others, true); others.Cmp(gets) > 0 {
		return fmt.Sprintf("Most of the price goes to someone else: %s ETH worth, and only %s ETH worth to the account that makes the order.", core.Ether(others), core.Ether(gets)), models.SeverityHigh
	}
	if slices.ContainsFunc(o.Outgoing, isNFT) {
		if gets.Cmp(tinyPriceWei) < 0 {
			return fmt.Sprintf("The order sells an NFT for %s wei, which is less than 0.00001 of the network's currency.", gets), models.SeverityMedium
		}
		// Thieves name themselves as the only buyer, so that nobody else is
		// faster.
		if o.OnlyFor != "" && gets.Cmp(tradeFloorWei) < 0 {
			return fmt.Sprintf("Only %s can accept this order, and pays %s ETH for the NFT.", o.OnlyFor, core.Ether(gets)), models.SeverityMedium
		}
		return "", 0
	}
	if gives, _ := core.Worth(ac.Prices, o.Outgoing, true); gives.Cmp(tradeFloorWei) >= 0 && new(big.Int).Lsh(gets, 1).Cmp(gives) < 0 {
		return fmt.Sprintf("At market prices, the order gives away %s ETH worth of tokens for %s ETH worth.", core.Ether(gives), core.Ether(gets)), models.SeverityHigh
	}
	return "", 0
}

func currencyName(a models.AssetRef) string {
	if a.Kind == models.AssetNative {
		return "the network's currency"
	}
	return "token " + a.Address
}
