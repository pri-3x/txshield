package analyzer

import (
	"cmp"
	"context"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/decoder"
	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/scoring"
	"github.com/pri-3x/txshield/internal/security/signature"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/pkg/txerrors"
)

// SignatureRequest is one signing request to analyze. Message is the result
// of signature.Interpret, which the caller runs first because it says which
// network the analysis needs.
type SignatureRequest struct {
	Message   *signature.Interpretation
	RequestID string
}

// AnalyzeSignature reports what a signature would authorize. Like Analyze it
// fails only on invalid input or cancellation; missing dependencies degrade
// the report.
func (a *Analyzer) AnalyzeSignature(ctx context.Context, req SignatureRequest) (*models.SignatureReport, error) {
	m := req.Message
	if m == nil {
		return nil, txerrors.New(txerrors.KindInvalidInput, "missing_message", "a message is required")
	}
	if a.d.SignatureRules == nil {
		return nil, txerrors.New(txerrors.KindUnsupported, "signatures_unsupported", "signature analysis is not configured")
	}
	warnings := append([]string{}, m.Warnings...)
	tx := &models.Transaction{ChainID: m.ChainID, From: m.From, To: m.VerifyingContract, Value: new(big.Int), Block: models.BlockRef{Tag: models.BlockLatest}}
	ac := &interfaces.AnalysisContext{Tx: tx, Decoded: m.Decoded, Now: a.d.Now(), Approvals: m.Approvals, Signature: &m.Facts, Deferred: true}

	roles := core.CollectAddresses(tx, m.Decoded, m.Approvals, nil)
	delete(roles, m.From)
	needsChain := len(roles) > 0 // plain text names no addresses to look up
	var source sourceLookups
	if needsChain {
		block, warning, err := a.latestBlock(ctx, m.ChainID)
		if err != nil {
			return nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
		ac.BlockNumber = block
		addrs := a.limitAddresses(roles)
		if len(roles) > len(addrs) {
			warnings = append(warnings, fmt.Sprintf("%d addresses involved; only the first %d were checked for reputation and contract facts", len(roles), len(addrs)))
		}
		g := a.gather(ctx, m.ChainID, addrs, block, orderFacts(m, wanted{source: sourceCandidates(tx, m.Decoded, m.Approvals), grants: m.Approvals}))
		source = g.source
		ac.Contracts, ac.Reputation, ac.TokenSupply, ac.TokenBalance, ac.Prices = g.contracts, g.reputation, g.grants.supply, g.grants.balance, g.prices
		ac.ContractsKnown = a.d.Inspector != nil && g.inspectFailures == 0
		warnings = append(warnings, g.warnings()...)
		if a.d.Inspector == nil {
			warnings = append(warnings, "contract facts (code presence, proxies, token standards) were not checked: no chain access configured")
		}
		if c := m.VerifyingContract; c != nil && ac.ContractsKnown && ac.Contracts[*c] != nil && !ac.Contracts[*c].IsContract {
			warnings = append(warnings, fmt.Sprintf("the contract this message is for (%s) does not exist on this network; the signature would work if it is created later, so it was judged as if it exists", c.Hex()))
		}
	}
	if a.d.Reputation != nil {
		ac.ReputationSources = a.d.Reputation.Sources()
	}

	ac.TokenSymbol = a.symbolsOf(ctx, m, ac.BlockNumber)

	inner, err := a.safeTransaction(ctx, m, req.RequestID, &warnings)
	if err != nil {
		return nil, err
	}

	relayed, err := a.relayedTransaction(ctx, m, req.RequestID)
	if err != nil {
		return nil, err
	}

	var findings []models.Finding
	failed := 0
	for _, r := range a.d.SignatureRules.Run(ctx, ac) {
		if r.Err != nil {
			failed++
			warnings = append(warnings, fmt.Sprintf("rule %s did not complete (%v); its checks are missing from this report", r.RuleID, r.Err))
			continue
		}
		findings = append(findings, r.Findings...)
	}
	if err := ctx.Err(); err != nil {
		return nil, txerrors.Wrap(err, txerrors.KindTimeout, "analysis_timeout", "analysis exceeded its deadline")
	}
	if inner != nil {
		findings = append(findings, inner.Findings...)
	}
	if relayed != nil {
		findings = append(findings, relayed.Findings...)
		warnings = append(warnings, relayed.Warnings...)
	}

	meta := a.d.SignatureRules.Rules()
	risk := a.d.Scorer.Score(interfaces.ScoringInput{Findings: findings, FailedRules: failed, EnabledChecks: len(meta)})
	if relayed != nil {
		m.Approvals = append(m.Approvals, relayed.Approvals...)
		m.Facts.Outgoing, m.Facts.Incoming = movements(m.Relayed.From, relayed.BalanceChanges)
	}
	risk.Confidence = signatureConfidence(m, ac, cmp.Or(inner, relayed), failed, needsChain)
	findings = scoring.Deduplicate(findings)

	report := &models.SignatureReport{
		ID: newID(), RequestID: req.RequestID, EngineVersion: a.d.EngineVersion, AnalyzedAt: a.d.Now().UTC(),
		Signature: m.Facts.Summary, Risk: risk, Findings: findings, Approvals: nonNil(m.Approvals),
		Outgoing: nonNil(m.Facts.Outgoing), Incoming: nonNil(m.Facts.Incoming), Transaction: inner,
		Recommendations: recommendSignature(findings, m), EnabledChecks: a.enabledChecks(meta, nil, source),
		Warnings: warnings, Disclaimer: models.SignatureDisclaimer,
	}
	if ch, ok := evm.ChainByID(m.ChainID); ok {
		report.Signature.ChainName = ch.DisplayName
	}
	a.describeAssets(ctx, m.ChainID, ac.BlockNumber, report.Outgoing, report.Incoming)
	a.describeGrants(ctx, m.ChainID, ac.BlockNumber, report.Approvals, ac.TokenBalance)
	report.Verdict = signatureVerdict(m, risk, findings)
	return report, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// latestBlock resolves the block that chain facts are read at (0 when there
// is no chain access).
func (a *Analyzer) latestBlock(ctx context.Context, chainID uint64) (uint64, string, error) {
	const unresolved = "could not resolve the block to analyze against; chain-dependent checks may be missing"
	if a.d.Chains == nil {
		return 0, "", nil
	}
	r, err := a.d.Chains.Reader(chainID)
	if err != nil {
		if txerrors.KindOf(err) == txerrors.KindUnsupported {
			return 0, "", err
		}
		return 0, unresolved, nil
	}
	info, err := r.ResolveBlock(ctx, models.BlockRef{Tag: models.BlockLatest})
	if err != nil {
		return 0, unresolved, nil
	}
	return info.Number, "", nil
}

const execTransaction = "execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)"

// safeTransaction analyzes the transaction that a Safe owner approves by
// signing. A plain call is analyzed as sent by the Safe, so the simulation
// shows what leaves it. A delegatecall cannot be simulated from outside the
// Safe, so its execTransaction call is analyzed from the calldata alone.
func (a *Analyzer) safeTransaction(ctx context.Context, m *signature.Interpretation, requestID string, warnings *[]string) (*models.RiskReport, error) {
	s := m.SafeTx
	if s == nil {
		return nil, nil
	}
	req := Request{RequestID: requestID, Simulate: true, deferred: true, Tx: &models.Transaction{ChainID: m.ChainID, From: s.Safe, To: &s.To, Value: s.Value, Data: s.Data, Block: models.BlockRef{Tag: models.BlockLatest}}}
	if s.Operation == 1 {
		method, err := decoder.ParseSignature(execTransaction)
		if err != nil {
			return nil, err
		}
		zero, none := new(big.Int), common.Address{}
		args, err := method.Inputs.Pack(s.To, s.Value, s.Data, s.Operation, zero, zero, zero, none, none, []byte{})
		if err != nil {
			return nil, txerrors.Wrap(err, txerrors.KindInternal, "safe_encoding", "the Safe transaction could not be encoded")
		}
		req.Tx = &models.Transaction{ChainID: m.ChainID, From: m.From, To: &s.Safe, Value: zero, Data: append(method.ID, args...), Block: models.BlockRef{Tag: models.BlockLatest}}
		req.Simulate = false
		*warnings = append(*warnings, "the Safe would run another contract's code as its own (delegatecall); this cannot be simulated from outside the Safe")
	}
	if s.RefundsGas {
		*warnings = append(*warnings, "the Safe also pays a gas refund to whoever executes the transaction; the amount is not part of this analysis")
	}
	return a.Analyze(ctx, req)
}

// relayedTransaction analyzes the call that someone else sends for the signer,
// as if the signer sent it. When the simulation could not show what it does,
// the message counts as one that cannot be read: a score made of nothing found
// would look like nothing wrong.
func (a *Analyzer) relayedTransaction(ctx context.Context, m *signature.Interpretation, requestID string) (*models.RiskReport, error) {
	if m.Relayed == nil {
		return nil, nil
	}
	r, err := a.Analyze(ctx, Request{RequestID: requestID, Simulate: true, deferred: true, Tx: m.Relayed})
	if err != nil {
		return nil, err
	}
	switch sim := r.Simulation; {
	case sim != nil && sim.Status == models.SimReverted:
		m.Facts.Opaque = "it would fail right now, so what it does later is unknown"
	case sim == nil || sim.Status != models.SimSuccess || sim.Completeness == models.CompletenessNone:
		m.Facts.Opaque = "it could not be simulated"
	}
	return r, nil
}

// movements splits the simulated balance changes of owner into what is given
// and what is received.
func movements(owner common.Address, changes []models.BalanceChange) (out, in []models.SignedAsset) {
	for _, b := range changes {
		d, ok := new(big.Int).SetString(string(b.Delta), 10)
		if !ok || d.Sign() == 0 || common.HexToAddress(b.Owner) != owner {
			continue
		}
		a := models.SignedAsset{Asset: b.Asset, Amount: models.QuantityFromBig(new(big.Int).Abs(d))}
		if d.Sign() < 0 {
			a.From = b.Owner
			out = append(out, a)
		} else {
			a.To = b.Owner
			in = append(in, a)
		}
	}
	return out, in
}

// orderFacts adds what is needed to judge the price of the signer's orders.
func orderFacts(m *signature.Interpretation, want wanted) wanted {
	token := func(a models.SignedAsset) (common.Address, bool) {
		return common.HexToAddress(a.Asset.Address), a.Asset.Kind == models.AssetERC20 && common.HexToAddress(a.Asset.Address) != (common.Address{})
	}
	for _, o := range m.Facts.Orders {
		for _, a := range slices.Concat(o.Outgoing, o.Incoming, o.Others) {
			if t, ok := token(a); ok && !slices.Contains(want.priced, t) {
				want.priced = append(want.priced, t)
			}
		}
		for _, a := range o.Outgoing {
			if t, ok := token(a); ok && common.HexToAddress(o.Offerer) == m.From && !slices.Contains(want.holdings, interfaces.Holding{Owner: m.From, Token: t}) {
				want.holdings = append(want.holdings, interfaces.Holding{Owner: m.From, Token: t})
			}
		}
	}
	return want
}

func signatureConfidence(m *signature.Interpretation, ac *interfaces.AnalysisContext, inner *models.RiskReport, failed int, needsChain bool) models.Confidence {
	c := models.ConfidenceHigh
	switch {
	case m.Facts.Opaque != "" || m.Facts.Summary.Kind == models.SignatureUnknownTyped:
		return models.ConfidenceLow
	case inner != nil:
		c = inner.Risk.Confidence
	case needsChain && !ac.ContractsKnown:
		c = models.ConfidenceMedium
	}
	if failed > 0 && c > models.ConfidenceLow {
		c--
	}
	return c
}

func signatureVerdict(m *signature.Interpretation, risk models.RiskAssessment, findings []models.Finding) string {
	if risk.Score < 20 {
		switch {
		case m.Facts.Opaque != "":
			return "TxShield cannot read this message, so it cannot say what signing it approves."
		case m.Facts.Summary.Kind == models.SignatureUnknownTyped:
			return "TxShield does not recognize this message, so it cannot say what signing it approves."
		}
	}
	return verdict(risk, findings)
}

func recommendSignature(findings []models.Finding, m *signature.Interpretation) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] && len(out) < maxRecommendations {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, f := range findings {
		if f.Severity >= models.SeverityLow {
			add(f.Mitigation)
		}
	}
	switch m.Facts.Summary.Kind {
	case models.SignatureTokenPermission, models.SignatureTokenTransfer, models.SignatureMarketplaceOrder:
		add("A signature cannot be taken back by closing the page. If you already signed this and did not mean to, move the tokens or cancel it on-chain right away.")
	}
	add("Check that you started this request yourself, and that the address in your browser is the site you meant to visit.")
	return out
}

// describeAssets fills in token symbols and decimals (unverified display
// hints) for the assets named in a signature.
func (a *Analyzer) describeAssets(ctx context.Context, chainID, block uint64, lists ...[]models.SignedAsset) {
	var refs []*models.AssetRef
	for _, l := range lists {
		for i := range l {
			refs = append(refs, &l[i].Asset)
		}
	}
	if len(refs) == 0 {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, tokenMetadataTimeout+time.Second)
	defer cancel()
	meta := a.tokenMetaFor(tctx, chainID, block, refs)
	for _, ref := range refs {
		applyMeta(ref, meta)
	}
}

// symbolsOf reads what the tokens that an order pays with call themselves.
func (a *Analyzer) symbolsOf(ctx context.Context, m *signature.Interpretation, block uint64) map[common.Address]string {
	var refs []*models.AssetRef
	for i := range m.Facts.Incoming {
		refs = append(refs, &m.Facts.Incoming[i].Asset)
	}
	if len(refs) == 0 || block == 0 {
		return nil
	}
	return symbols(a.tokenMetaFor(ctx, m.ChainID, block, refs))
}
