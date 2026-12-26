package approvals

import (
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// --- TXS-APPROVAL-010 -------------------------------------------------------

type publicSpenderRule struct{}

func (publicSpenderRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-010", Name: "Permission that anyone can use",
		Description:        "The permission goes to a public helper contract that carries out any call for anyone. As soon as it exists, any stranger can use it to take the tokens.",
		Category:           models.CategoryApproval,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not sign. No application needs a token permission for this contract.",
		FalsePositiveNotes: "None known. The rule knows Multicall, Multicall2, and Multicall3; other contracts of this kind are not recognized.",
	}
}

func (r publicSpenderRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		name := known.Forwarder(common.HexToAddress(g.Spender))
		if name == "" || !affectsSender(ac, g) {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Token, g.Spender)
		f.Description = fmt.Sprintf("The permission for token %s goes to %s (%s), which does whatever anyone tells it to. Bots take such tokens within seconds.", tokenLabel(g), name, g.Spender)
		f.Subjects = grantSubjects(g)
		f.Evidence = []models.Evidence{grantEvidence(g)}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-APPROVAL-011 -------------------------------------------------------

type delegationRule struct{}

func (delegationRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-011", Name: "Hands your account to a contract",
		Description:       "The transaction makes the sender's account run another contract's code from now on (EIP-7702). That code can move everything the account holds, now and later, without asking again. It takes effect even if the transaction itself fails. Thieves use it to empty accounts and to take whatever arrives afterwards.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Do not sign if a website asks for this. Only your wallet itself should offer to upgrade your account.",
		FalsePositiveNotes: "Wallets use this for their smart accounts. Severity is low for the account contracts of well-known wallets on TxShield's built-in list. " +
			"Ending an earlier authorization is not reported.",
		References: []string{"https://eips.ethereum.org/EIPS/eip-7702", "https://arxiv.org/abs/2512.12174"},
	}
}

func (r delegationRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, a := range ac.Tx.Authorizations {
		if a.Delegate == (common.Address{}) {
			continue
		}
		f := core.NewFinding(r.Metadata(), a.Delegate.Hex())
		f.Description = fmt.Sprintf("Your account would run the code of %s from now on.", a.Delegate.Hex())
		switch name := known.Delegate(a.Delegate); {
		case known.Sweeper(a.Delegate):
			f.Severity = models.SeverityCritical
			f.Description += " Thieves are known to use this contract: it sends everything that arrives in the account to them."
		case name != "":
			f.Severity = models.SeverityLow
			f.Description += fmt.Sprintf(" It is the account contract of %s.", name)
			f.Mitigation = "Make sure that your wallet asks for this, not a website."
		}
		if a.ChainID.Sign() == 0 {
			f.Description += " This holds on every network, not only this one."
		} else if !a.Applies(ac.Tx.ChainID) {
			f.Description += fmt.Sprintf(" This holds on network %s, not on the one the transaction is for.", a.ChainID)
		}
		if ac.Simulation != nil && ac.Simulation.Status == models.SimReverted {
			f.Description += " It takes effect even though the transaction itself would fail."
		}
		f.Subjects = []string{a.Delegate.Hex()}
		f.Evidence = []models.Evidence{core.Evidence("authorization", "EIP-7702 authorization of the sender", models.SourceFact,
			map[string]string{"delegate": a.Delegate.Hex(), "chainId": a.ChainID.String()})}
		out = append(out, f)
	}
	return out, nil
}
