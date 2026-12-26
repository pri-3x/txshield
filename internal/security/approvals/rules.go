package approvals

import (
	"context"
	"fmt"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/internal/security/reputation"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Config tunes approval heuristics.
type Config struct {
	// LargeAllowance is the threshold above which a non-unlimited allowance is
	// reported as "very large". Default 2^128: far above any realistic
	// balance for 18-decimal tokens, but below the sentinel values.
	LargeAllowance *big.Int
	// LongExpiry is how far in the future a Permit2 allowance expiry must be
	// to be reported as long-lived. Default 90 days.
	LongExpiry time.Duration
}

// DefaultConfig returns the defaults documented on Config.
func DefaultConfig() Config {
	return Config{LargeAllowance: new(big.Int).Lsh(big.NewInt(1), 128), LongExpiry: 90 * 24 * time.Hour}
}

// Rules returns the approval rules.
func Rules(cfg Config) []interfaces.Rule {
	d := DefaultConfig()
	if cfg.LargeAllowance == nil {
		cfg.LargeAllowance = d.LargeAllowance
	}
	if cfg.LongExpiry <= 0 {
		cfg.LongExpiry = d.LongExpiry
	}
	return []interfaces.Rule{
		unlimitedRule{}, largeRule{cfg.LargeAllowance}, operatorRule{}, eoaSpenderRule{},
		flaggedSpenderRule{}, unknownSpenderRule{}, longExpiryRule{cfg.LongExpiry},
		wholeBalanceRule{cfg.LargeAllowance}, controlRule{}, publicSpenderRule{}, delegationRule{},
	}
}

// affectsSender reports whether a grant takes effect on assets the signer
// controls:
// their own address, or the Safe they are executing through. Grants made by
// intermediary contracts (Multicall3, routers) on their own balances are
// listed in reports but not scored.
func affectsSender(ac *interfaces.AnalysisContext, g models.ApprovalGrant) bool {
	if g.Revocation {
		return false
	}
	// An approval executed now on an address without code grants nothing
	// (TXS-INTERACT-005 reports the misdirected call instead). A signed one
	// stays usable, and counts once a contract is deployed there.
	if info := ac.Contracts[common.HexToAddress(g.Contract)]; !ac.Deferred && ac.ContractsKnown && info != nil && !info.IsContract {
		return false
	}
	if g.OwnerIsSender {
		return true
	}
	return ac.Tx.To != nil && ac.Decoded != nil && ac.Decoded.Standard == "gnosis-safe" &&
		common.HexToAddress(g.Owner) == *ac.Tx.To
}

func grantEvidence(g models.ApprovalGrant) models.Evidence {
	data := map[string]string{
		"kind": string(g.Kind), "token": g.Token, "owner": g.Owner, "spender": g.Spender, "via": g.Via,
	}
	if g.Amount != "" {
		data["amount"] = string(g.Amount)
	}
	if g.Contract != "" && g.Contract != g.Token {
		data["contract"] = g.Contract
	}
	if g.Expiration != nil {
		data["expiration"] = fmt.Sprint(*g.Expiration)
	}
	detail := fmt.Sprintf("%s grants %s permission over token %s", g.Owner, g.Spender, tokenLabel(g))
	return core.Evidence("calldata_approval", detail, models.SourceFact, data)
}

func tokenLabel(g models.ApprovalGrant) string {
	if g.Token == "" || g.Token == (common.Address{}).Hex() {
		return "(unknown)"
	}
	return g.Token
}

func isOperator(g models.ApprovalGrant) bool {
	return g.Kind == models.ApprovalOperator || g.Kind == models.ApprovalOperatorPermit
}

func grantSubjects(g models.ApprovalGrant) []string { return []string{g.Token, g.Spender} }

// knownSpender returns the well-known application that a grant is for. A
// Permit2 transfer never counts: there the signature alone moves the tokens,
// under terms that are not read here.
func knownSpender(ac *interfaces.AnalysisContext, g models.ApprovalGrant) (string, bool) {
	c, ok := known.Lookup(ac, common.HexToAddress(g.Spender))
	return c.Name, ok && c.Spender && g.Kind != models.ApprovalPermit2Transfer
}

// lowerForKnown lowers a finding about how much a spender may take when the
// spender is a well-known application, for which this is ordinary.
func lowerForKnown(ac *interfaces.AnalysisContext, g models.ApprovalGrant, f *models.Finding) {
	if expiresLate(ac, g, DefaultConfig().LongExpiry) {
		return // the applications themselves ask for weeks, not for years
	}
	if name, ok := knownSpender(ac, g); ok {
		f.Severity = models.SeverityLow
		f.Description += fmt.Sprintf(" The spender is %s, a well-known application that commonly asks for this.", name)
	}
}

// --- TXS-APPROVAL-001 -------------------------------------------------------

type unlimitedRule struct{}

func (unlimitedRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-001", Name: "Unlimited token allowance",
		Description:       "The transaction grants a spender an unlimited allowance (type(uint256).max, or type(uint160).max on Permit2) over the sender's tokens. The spender can move the entire current and future balance of that token until the allowance is revoked.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Approve only the amount needed for this transaction, and revoke unused allowances afterwards.",
		FalsePositiveNotes: "Unlimited approvals to well-known routers and protocols are common and often intended to save gas. " +
			"Severity is low for the well-known applications on TxShield's built-in list. " +
			"This finding is about exposure if the spender is or becomes malicious, not proof of malice.",
	}
}

func (r unlimitedRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) || !g.Unlimited || isOperator(g) {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("Unlimited allowance on token %s to spender %s (%s).", tokenLabel(g), g.Spender, g.Kind)
		if g.Kind == models.ApprovalAmbiguous {
			f.Confidence = models.ConfidenceMedium
			f.Description += " The token standard could not be confirmed (ERC-20 vs ERC-721)."
		}
		lowerForKnown(ac, g, &f)
		f.Evidence = []models.Evidence{grantEvidence(g)}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-002 -------------------------------------------------------

type largeRule struct{ threshold *big.Int }

func (largeRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-002", Name: "Very large token allowance",
		Description:       "The allowance is not the unlimited sentinel, but it covers at least every token that exists, or a very large amount (default 2^128 base units) when the supply is not known. It is effectively unlimited.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Approve only the amount needed for this transaction.",
		FalsePositiveNotes: "Tokens with very small unit values or unusual decimals can legitimately need large raw amounts. " +
			"When the token standard is unresolved, the value may be an ERC-721 token ID (e.g. ENS IDs are 256-bit hashes); confidence is lowered then.",
	}
}

func (r largeRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) || g.Unlimited || g.Amount == "" {
			continue
		}
		amt, ok := new(big.Int).SetString(string(g.Amount), 10)
		if !ok {
			continue
		}
		// An unresolved approve() may carry an NFT's ID, which says nothing
		// next to a supply.
		supply := ac.TokenSupply[common.HexToAddress(g.Token)]
		coversAll := g.Kind != models.ApprovalAmbiguous && supply != nil && supply.Sign() > 0 && amt.Cmp(supply) >= 0
		if !coversAll && amt.Cmp(r.threshold) < 0 {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("Allowance of %s base units on token %s to %s.", g.Amount, tokenLabel(g), g.Spender)
		f.Evidence = []models.Evidence{grantEvidence(g)}
		switch {
		case coversAll:
			f.Confidence = models.ConfidenceHigh
			f.Description += fmt.Sprintf(" Only %s exist, so this has the effect of an unlimited allowance.", supply)
			f.Evidence = append(f.Evidence, core.Evidence("token_supply", fmt.Sprintf("total supply of token %s", tokenLabel(g)), models.SourceFact, map[string]string{"token": g.Token, "totalSupply": supply.String()}))
		case g.Kind == models.ApprovalAmbiguous:
			f.Source, f.Confidence = models.SourceHeuristic, models.ConfidenceLow
		default:
			f.Source = models.SourceHeuristic
		}
		lowerForKnown(ac, g, &f)
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-003 -------------------------------------------------------

type operatorRule struct{}

func (operatorRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-003", Name: "Collection-wide NFT operator approval",
		Description:       "setApprovalForAll(operator, true) lets the operator transfer every token the sender holds in this ERC-721/ERC-1155 collection, including tokens acquired later.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Grant operator approval only to marketplace contracts you have verified, and revoke it when no longer needed.",
		FalsePositiveNotes: "NFT marketplaces legitimately require operator approval to list items. " +
			"This is also the most common permission requested by NFT drainers, which is why severity is high. It is low for OpenSea's own contract.",
	}
}

func (r operatorRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) || !isOperator(g) {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("Operator %s would control all of the sender's tokens in collection %s.", g.Spender, tokenLabel(g))
		lowerForKnown(ac, g, &f)
		f.Evidence = []models.Evidence{grantEvidence(g)}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-004 -------------------------------------------------------

type eoaSpenderRule struct{}

func (eoaSpenderRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-004", Name: "Approval to an externally owned account",
		Description:       "The spender has no contract code. Protocols receive approvals through contracts; approvals to plain accounts are a common pattern in phishing.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Confirm you intend to let this specific account spend your tokens. If a website asked for this approval, treat it as phishing.",
		FalsePositiveNotes: "Approving your own second wallet, or a counterfactual smart account that is not deployed yet, also matches. " +
			"Requires on-chain code lookups; silent when chain access is unavailable.",
	}
}

func (r eoaSpenderRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !ac.ContractsKnown {
		return nil, nil
	}
	var out []models.Finding
	for _, g := range ac.Approvals {
		spender := common.HexToAddress(g.Spender)
		info := ac.Contracts[spender]
		if !affectsSender(ac, g) || info == nil || info.IsContract || spender == ac.Tx.From {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("Spender %s has no contract code at block %d.", g.Spender, info.AtBlock)
		if ac.Signature != nil {
			// Applications ask for signed permissions on behalf of their own
			// contracts; a plain account collecting one is how wallets get drained.
			f.Confidence = models.ConfidenceHigh
			f.Description += " Real applications collect signed permissions for a contract, not for a personal account."
		}
		f.Evidence = []models.Evidence{grantEvidence(g), core.Evidence("chain_state", "eth_getCode returned empty code", models.SourceFact, map[string]string{"address": g.Spender})}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-005 -------------------------------------------------------

type flaggedSpenderRule struct{}

func (flaggedSpenderRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-005", Name: "Approval to a flagged spender",
		Description:       "The spender is blocklisted or marked suspicious by a configured reputation source.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityCritical,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Do not sign. If you already granted this approval, revoke it immediately.",
		FalsePositiveNotes: "Reputation data can be wrong or stale. The report names the source of each record; " +
			"operator allowlists override external opinions.",
	}
}

func (r flaggedSpenderRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) {
			continue
		}
		recs := ac.Reputation[common.HexToAddress(g.Spender)]
		status := reputation.Effective(recs)
		if status != models.ReputationBlocked && status != models.ReputationSuspicious {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Source, f.Confidence = ReputationSource(recs, status)
		if status == models.ReputationSuspicious {
			f.Severity = models.SeverityHigh
		}
		f.Description = fmt.Sprintf("Spender %s is %s according to %s.", g.Spender, status, SourcesOf(recs, status))
		f.Evidence = append([]models.Evidence{grantEvidence(g)}, ReputationEvidence(recs)...)
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-006 -------------------------------------------------------

type unknownSpenderRule struct{}

func (unknownSpenderRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-006", Name: "Approval to a spender with no reputation record",
		Description:        "None of the configured reputation sources has a record for the spender. This requires investigation; it is not evidence of malice.",
		Category:           models.CategoryApproval,
		DefaultSeverity:    models.SeverityLow,
		DefaultConfidence:  models.ConfidenceLow,
		Mitigation:         "Verify the spender address against the protocol's official documentation before approving.",
		FalsePositiveNotes: "Most legitimate contracts are absent from any given list. Only reported when at least one reputation source is configured.",
	}
}

func (r unknownSpenderRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if len(ac.ReputationSources) == 0 {
		return nil, nil
	}
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) || len(ac.Reputation[common.HexToAddress(g.Spender)]) > 0 {
			continue
		}
		if known.Name(ac.Tx.ChainID, common.HexToAddress(g.Spender)) != "" {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Source = models.SourceHeuristic
		f.Description = fmt.Sprintf("No reputation record for spender %s in %d configured source(s).", g.Spender, len(ac.ReputationSources))
		f.Evidence = []models.Evidence{grantEvidence(g)}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-007 -------------------------------------------------------

type longExpiryRule struct{ window time.Duration }

func (longExpiryRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-007", Name: "Long-lived Permit2 allowance",
		Description:        "A Permit2 allowance expires far in the future, so the spender's permission persists long after this transaction.",
		Category:           models.CategoryApproval,
		DefaultSeverity:    models.SeverityLow,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Prefer short expirations for Permit2 allowances, or revoke via Permit2 lockdown when done.",
		FalsePositiveNotes: "Some applications set long expirations by design to avoid repeated signatures.",
	}
}

// expiresLate reports whether g is a Permit2 allowance that lasts longer than
// window from now.
func expiresLate(ac *interfaces.AnalysisContext, g models.ApprovalGrant, window time.Duration) bool {
	if (g.Kind != models.ApprovalPermit2 && g.Kind != models.ApprovalPermit2Signed) || g.Expiration == nil {
		return false
	}
	now := ac.Now
	if now.IsZero() {
		now = time.Now()
	}
	return *g.Expiration > uint64(now.Add(window).Unix()) //nolint:gosec // a positive unix time
}

func (r longExpiryRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !affectsSender(ac, g) || !expiresLate(ac, g, r.window) {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("Permit2 allowance for %s on token %s expires at unix time %d (more than %d days away).", g.Spender, tokenLabel(g), *g.Expiration, int(r.window.Hours()/24))
		f.Evidence = []models.Evidence{grantEvidence(g)}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-008 -------------------------------------------------------

// wholeBalancePercent is how much of the balance counts as all of it. A
// little less than everything empties a wallet just as well.
const wholeBalancePercent = 90

type wholeBalanceRule struct{ threshold *big.Int }

func (wholeBalanceRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-008", Name: "Permission covers everything you hold of this token",
		Description:       "The amount looks limited, but it is at least 90 % of what the wallet holds of the token, or a whole NFT. Phishing pages read the balance and ask for exactly that, because an unlimited amount looks suspicious.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Continue only if you want to use your whole balance in this application right now, and you opened its site yourself.",
		FalsePositiveNotes: "Selling or depositing a whole position through an application that TxShield does not know also matches. " +
			"Silent for the well-known applications on the built-in list, and when the balance cannot be read.",
	}
}

func (r wholeBalanceRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if _, ok := knownSpender(ac, g); g.TokenID != "" && affectsSender(ac, g) && !ok {
			f := core.NewFinding(r.Metadata(), g.Token, g.Spender, string(g.TokenID))
			f.Title = "Permission to take an NFT"
			f.Description = fmt.Sprintf("%s may take NFT #%s of collection %s.", g.Spender, g.TokenID, tokenLabel(g))
			f.Mitigation = "Continue only if you want to sell or deposit this NFT in this application right now, and you opened its site yourself."
			f.Evidence = []models.Evidence{grantEvidence(g)}
			f.Subjects = grantSubjects(g)
			out = append(out, f)
			continue
		}
		// An unresolved approve() may carry an NFT's ID instead of an amount.
		if !affectsSender(ac, g) || g.Unlimited || g.Amount == "" || g.Kind == models.ApprovalAmbiguous {
			continue
		}
		token := common.HexToAddress(g.Token)
		amt, ok := new(big.Int).SetString(string(g.Amount), 10)
		bal := ac.TokenBalance[interfaces.Holding{Owner: common.HexToAddress(g.Owner), Token: token}]
		if !ok || bal == nil || bal.Sign() <= 0 {
			continue
		}
		if new(big.Int).Mul(amt, big.NewInt(100)).Cmp(new(big.Int).Mul(bal, big.NewInt(wholeBalancePercent))) < 0 {
			continue
		}
		if supply := ac.TokenSupply[token]; amt.Cmp(r.threshold) >= 0 || (supply != nil && supply.Sign() > 0 && amt.Cmp(supply) >= 0) {
			continue // TXS-APPROVAL-002 covers it
		}
		if _, ok := knownSpender(ac, g); ok {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("%s may take %s base units of token %s; the wallet holds %s.", g.Spender, g.Amount, tokenLabel(g), bal)
		f.Evidence = []models.Evidence{grantEvidence(g), core.Evidence("token_balance", fmt.Sprintf("balance of token %s", tokenLabel(g)), models.SourceFact,
			map[string]string{"token": g.Token, "owner": g.Owner, "balance": bal.String()})}
		f.Subjects = grantSubjects(g)
		out = append(out, f)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Reputation helpers shared with interaction rules.

// ReputationEvidence converts records into evidence, labelled by source kind.
func ReputationEvidence(recs []models.ReputationRecord) []models.Evidence {
	out := make([]models.Evidence, 0, len(recs))
	for _, r := range recs {
		src := models.SourceFact // operator list/local: a fact that the operator flagged it
		if r.SourceKind == models.ReputationSourceExternal {
			src = models.SourceExternal
		}
		out = append(out, core.Evidence("reputation_record",
			fmt.Sprintf("%s: %s (%s)", r.Source, r.Status, r.Reason), src,
			map[string]string{"source": r.Source, "sourceKind": string(r.SourceKind), "status": string(r.Status), "confidence": r.Confidence.String()}))
	}
	return out
}

// ReputationSource picks the evidence source and confidence of the records
// that produced status.
func ReputationSource(recs []models.ReputationRecord, status models.ReputationStatus) (models.EvidenceSource, models.Confidence) {
	src, conf := models.SourceExternal, models.ConfidenceLow
	for _, r := range recs {
		if r.Status != status {
			continue
		}
		if r.SourceKind != models.ReputationSourceExternal {
			src = models.SourceFact
		}
		if r.Confidence > conf {
			conf = r.Confidence
		}
	}
	return src, conf
}

// SourcesOf names the sources whose records have the given status.
func SourcesOf(recs []models.ReputationRecord, status models.ReputationStatus) string {
	var names []string
	for _, r := range recs {
		if r.Status == status {
			names = append(names, r.Source)
		}
	}
	if len(names) == 0 {
		return "configured sources"
	}
	return fmt.Sprint(names)
}
