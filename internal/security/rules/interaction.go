package rules

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/approvals"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/internal/security/reputation"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// sortedAddrs returns the keys of roles in a stable order.
func sortedAddrs(roles core.AddressRoles) []common.Address {
	out := make([]common.Address, 0, len(roles))
	for a := range roles {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hex() < out[j].Hex() })
	return out
}

// onlySpenderOrSender reports whether an address appears solely as an
// approval spender (covered by TXS-APPROVAL-005) or as the sender.
func onlySpenderOrSender(roles core.AddressRoles, a common.Address) bool {
	for r := range roles[a] {
		if r != core.RoleSpender && r != core.RoleSender {
			return false
		}
	}
	return true
}

func reputationFinding(meta models.RuleMetadata, ac *interfaces.AnalysisContext, status models.ReputationStatus) []models.Finding {
	roles := core.CollectAddresses(ac.Tx, ac.Decoded, ac.Approvals, ac.Simulation)
	var out []models.Finding
	for _, a := range sortedAddrs(roles) {
		recs := ac.Reputation[a]
		if reputation.Effective(recs) != status || onlySpenderOrSender(roles, a) {
			continue
		}
		f := core.NewFinding(meta, a.Hex())
		f.Source, f.Confidence = approvals.ReputationSource(recs, status)
		f.Description = fmt.Sprintf("%s (%s) is %s according to %s.", a.Hex(), roles.Roles(a), status, approvals.SourcesOf(recs, status))
		f.Evidence = approvals.ReputationEvidence(recs)
		f.Subjects = []string{a.Hex()}
		out = append(out, f)
	}
	return out
}

// --- TXS-INTERACT-001 -------------------------------------------------------

type blocklistedRule struct{}

func (blocklistedRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-001", Name: "Interaction with a blocklisted address",
		Description:        "The transaction calls, pays, or references an address that a configured reputation source blocklists.",
		Category:           models.CategoryReputation,
		DefaultSeverity:    models.SeverityCritical,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not sign. Verify the site or application that produced this transaction.",
		FalsePositiveNotes: "Reputation lists can be stale or wrong. The finding names the list and reason; operator allowlists override external opinions.",
	}
}

func (r blocklistedRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	return reputationFinding(r.Metadata(), ac, models.ReputationBlocked), nil
}

// --- TXS-INTERACT-002 -------------------------------------------------------

type suspiciousRule struct{}

func (suspiciousRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-002", Name: "Interaction with a suspicious address",
		Description:        "The transaction involves an address that a configured reputation source marks as suspicious.",
		Category:           models.CategoryReputation,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceMedium,
		Mitigation:         "Investigate the address and the reason given before signing.",
		FalsePositiveNotes: "Suspicious is weaker than blocked and often reflects heuristics by the source.",
	}
}

func (r suspiciousRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	return reputationFinding(r.Metadata(), ac, models.ReputationSuspicious), nil
}

// --- TXS-INTERACT-003 -------------------------------------------------------

type unknownTargetRule struct{}

func (unknownTargetRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-003", Name: "Target contract has no reputation record",
		Description:        "None of the configured reputation sources knows the contract being called. This requires investigation, not alarm.",
		Category:           models.CategoryInteraction,
		DefaultSeverity:    models.SeverityLow,
		DefaultConfidence:  models.ConfidenceLow,
		Mitigation:         "Confirm the contract address through the project's official channels.",
		FalsePositiveNotes: "Most legitimate contracts are not on any list. Only reported when reputation sources are configured; plain transfers to accounts are not reported.",
	}
}

func (r unknownTargetRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if len(ac.ReputationSources) == 0 {
		return nil, nil
	}
	var out []models.Finding
	seen := map[common.Address]bool{}
	for _, c := range core.TopCalls(ac.Tx, ac.Decoded) {
		if seen[c.To] || c.Call.Kind == models.CallNativeTransfer || len(ac.Reputation[c.To]) > 0 {
			continue
		}
		if info := ac.Contracts[c.To]; ac.ContractsKnown && info != nil && !info.IsContract && info.Implementation == "" {
			continue // TXS-INTERACT-005 covers calldata to accounts
		}
		if known.Name(ac.Tx.ChainID, c.To) != "" {
			continue
		}
		seen[c.To] = true
		f := core.NewFinding(r.Metadata(), c.To.Hex())
		f.Source = models.SourceHeuristic
		f.Description = fmt.Sprintf("No reputation record for target %s in %d source(s).", c.To.Hex(), len(ac.ReputationSources))
		f.Subjects = []string{c.To.Hex()}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-INTERACT-004 -------------------------------------------------------

type unverifiedRule struct{}

func (unverifiedRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-004", Name: "Unverified contract",
		Description:       "A called contract, or one that gets a token permission, has no verified source code according to the configured verification source, so its behavior cannot be reviewed.",
		Category:          models.CategoryInteraction,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Prefer contracts with verified source code; review the simulation results carefully.",
		FalsePositiveNotes: "New deployments, some MEV and account-abstraction contracts are legitimately unverified. " +
			"Severity is low when the simulation shows that the call takes nothing: no payment beyond a tiny fee, nothing else leaves the wallet, and nobody gets a permission. Silent when no verification source is configured.",
	}
}

func (r unverifiedRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	seen := map[common.Address]bool{}
	harmless := takesNothing(ac)
	check := func(a common.Address) {
		info := ac.Contracts[a]
		if seen[a] || info == nil || !info.IsContract || info.Verified == nil || *info.Verified {
			return
		}
		seen[a] = true
		f := core.NewFinding(r.Metadata(), a.Hex())
		f.Description = fmt.Sprintf("Contract %s has no verified source code.", a.Hex())
		if info.Implementation != "" {
			f.Description = fmt.Sprintf("Contract %s forwards to %s, which has no verified source code.", a.Hex(), info.Implementation)
		}
		if harmless {
			f.Severity = models.SeverityLow
			f.Description += " In the simulation, it takes nothing from the wallet beyond a possible tiny fee, and nobody gets a permission."
		}
		f.Subjects = []string{a.Hex()}
		out = append(out, f)
	}
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		if fr.Call.CallType == models.CallTypeCall && fr.Call.Target != "" {
			check(common.HexToAddress(fr.Call.Target))
		}
	})
	for _, g := range ac.Approvals {
		if g.OwnerIsSender && !g.Revocation {
			check(common.HexToAddress(g.Spender))
		}
	}
	return out, nil
}

// takesNothing reports whether the call leaves a contract nothing to take, even
// if it behaves differently on the chain than in the simulation: it is not
// paid more than a tiny fee, moves nothing of the sender's, and gets no permission.
func takesNothing(ac *interfaces.AnalysisContext) bool {
	tx := ac.Tx
	ownAccount := tx.To == nil || *tx.To == tx.From && len(tx.Calls) == 0 // new code, or a call that can change who controls the account
	if !simUsable(ac) || ownAccount || len(tx.Authorizations) > 0 {
		return false
	}
	return nextToNothing(ac, outflows(ac)) && !slices.ContainsFunc(ac.Approvals, func(g models.ApprovalGrant) bool { return !g.Revocation })
}

// --- TXS-INTERACT-005 -------------------------------------------------------

type calldataToEOARule struct{}

func (calldataToEOARule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-005", Name: "Function call sent to an account without code",
		Description:        "The transaction carries calldata but the target has no contract code. The data will be ignored and any value goes to the account. This often means the wrong address was used.",
		Category:           models.CategoryInteraction,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Check the target address. If you meant to interact with a contract, it is not deployed at this address on this chain.",
		FalsePositiveNotes: "Some users attach notes as calldata to plain transfers, and counterfactual smart accounts have no code until deployed.",
	}
}

func (r calldataToEOARule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !ac.ContractsKnown {
		return nil, nil
	}
	var out []models.Finding
	seen := map[common.Address]bool{}
	for _, c := range core.TopCalls(ac.Tx, ac.Decoded) {
		info := ac.Contracts[c.To]
		if seen[c.To] || len(c.Data) == 0 || info == nil || info.IsContract {
			continue
		}
		if info.Implementation != "" {
			continue // a smart account (EIP-7702) runs the code it points to
		}
		seen[c.To] = true
		f := core.NewFinding(r.Metadata(), c.To.Hex())
		f.Description = fmt.Sprintf("%s has no code at block %d, but %d bytes of calldata are attached.", c.To.Hex(), info.AtBlock, len(c.Data))
		f.Subjects = []string{c.To.Hex()}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-INTERACT-006 -------------------------------------------------------

type unexpectedCallsRule struct{}

func (unexpectedCallsRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-006", Name: "Execution reaches contracts not named in the calldata",
		Description:        "The simulated call trace shows state-changing calls to contracts that do not appear anywhere in the transaction's calldata.",
		Category:           models.CategoryInteraction,
		DefaultSeverity:    models.SeverityInfo,
		DefaultConfidence:  models.ConfidenceLow,
		Mitigation:         "Review the listed contracts in the trace; they are where your transaction's effects actually happen.",
		FalsePositiveNotes: "Routers routinely call pools and pairs that are derived on-chain rather than passed in calldata. Informational only.",
	}
}

func (r unexpectedCallsRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if ac.Simulation == nil || ac.Simulation.Trace == nil {
		return nil, nil
	}
	referenced := core.CollectAddresses(ac.Tx, ac.Decoded, ac.Approvals, nil)
	for a := range referenced {
		if info := ac.Contracts[a]; info != nil && info.Implementation != "" {
			referenced[common.HexToAddress(info.Implementation)] = map[core.Role]bool{core.RoleTarget: true}
		}
	}
	var unexpected []string
	seen := map[string]bool{}
	core.WalkTrace(ac.Simulation.Trace, func(fr *models.CallFrame, _ []*models.CallFrame) {
		if fr.Type != "CALL" && fr.Type != "DELEGATECALL" && fr.Type != "CALLCODE" {
			return
		}
		if !common.IsHexAddress(fr.To) {
			return
		}
		a := common.HexToAddress(fr.To)
		if referenced[a] != nil || seen[a.Hex()] || isPrecompile(a) {
			return
		}
		seen[a.Hex()] = true
		unexpected = append(unexpected, a.Hex())
	})
	if len(unexpected) == 0 {
		return nil, nil
	}
	sort.Strings(unexpected)
	f := core.NewFinding(r.Metadata())
	f.Source = models.SourceHeuristic
	shown := unexpected
	if len(shown) > 10 {
		shown = shown[:10]
	}
	f.Description = fmt.Sprintf("%d contract(s) called during execution are not referenced in calldata: %s", len(unexpected), strings.Join(shown, ", "))
	f.Subjects = shown
	f.Evidence = []models.Evidence{core.Evidence("simulation_trace", "calls observed in simulated trace", models.SourceFact, map[string]string{"count": fmt.Sprint(len(unexpected))})}
	return []models.Finding{f}, nil
}

func isPrecompile(a common.Address) bool {
	b := a.Bytes()
	for _, x := range b[:18] {
		if x != 0 {
			return false
		}
	}
	return b[18] == 0 && b[19] <= 0x11
}
