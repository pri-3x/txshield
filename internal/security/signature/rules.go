package signature

import (
	"context"
	"fmt"
	"math/big"
	"net"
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
	FalsePositiveNotes: "Gasless payments and intent-based exchanges work this way. Severity is low when the message carries extra terms (a Permit2 witness) that the receiving contract is expected to enforce.",
	References:         []string{"https://eips.ethereum.org/EIPS/eip-3009"},
}

func transfers(meta models.RuleMetadata, s *interfaces.SignatureFacts, ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for _, g := range own(ac, true) {
		f := core.NewFinding(meta, g.Token, g.Spender)
		f.Description = fmt.Sprintf("%s can take %s once, with only this signature.", g.Spender, amountOf(g))
		if s.Conditional {
			f.Severity = models.SeverityLow
			f.Description += " The message also carries terms that this contract is expected to enforce; TxShield cannot check that it does."
		}
		f.Subjects = []string{g.Token, g.Spender}
		out = append(out, f)
	}
	if s.Summary.Kind == models.SignatureTokenTransfer {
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
		if common.HexToAddress(o.Offerer) != ac.Tx.From {
			continue
		}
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
	if d == nil || s.OriginHost == "" || sameSite(d.Domain, s.OriginHost) {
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
