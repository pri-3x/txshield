package approvals

import (
	"context"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// What a delegate may do, completing "lets the delegate ...".
const (
	PowerAccount = "use everything the account has in this application, including taking it out"
	PowerBorrow  = "borrow in the account's name, which has to pay it back"
	PowerAct     = "act as the account"
)

// controls returns the permissions to act for the sender that a request hands
// out.
func controls(ac *interfaces.AnalysisContext) []interfaces.Control {
	if s := ac.Signature; s != nil {
		if s.Control != nil && s.Control.Owner == ac.Tx.From {
			return []interfaces.Control{*s.Control}
		}
		return nil
	}
	var out []interfaces.Control
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if c.Standard != "account-control" || fr.Sender != ac.Tx.From || len(c.Params) != 2 {
			return
		}
		// Every one of these functions takes the delegate and then an on/off
		// switch or an amount; off and zero take the permission back.
		on, _ := core.AsBool(c.Params[1].Value)
		if n, ok := core.AsBig(c.Params[1].Value); ok {
			on = n.Sign() > 0
		}
		delegate, ok := core.AsAddress(c.Params[0].Value)
		if !on || !ok {
			return
		}
		power := PowerAccount
		if c.Method == "approveDelegation" {
			power = PowerBorrow
		}
		out = append(out, interfaces.Control{Contract: fr.Self, Owner: fr.Sender, Delegate: delegate, Power: power})
	})
	return out
}

// --- TXS-APPROVAL-009 -------------------------------------------------------

type controlRule struct{}

func (controlRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-APPROVAL-009", Name: "Lets someone else act for your account",
		Description:       "The request lets another address act for the sender inside an application: take out what is deposited there, borrow in the sender's name, or buy an NFT for next to nothing. No token approval shows up for this.",
		Category:          models.CategoryApproval,
		DefaultSeverity:   models.SeverityMedium,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Sign only if you know whose address this is and why the application needs it. Take the permission back when you no longer use it.",
		FalsePositiveNotes: "Lending apps ask for this for their own helper contracts, and so do tools that manage positions. " +
			"Severity is low for the well-known helpers on TxShield's built-in list, and high when the permission goes to a personal account.",
	}
}

func (r controlRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, c := range controls(ac) {
		if c.Delegate == ac.Tx.From || c.Delegate == (common.Address{}) {
			continue
		}
		f := core.NewFinding(r.Metadata(), c.Contract.Hex(), c.Delegate.Hex())
		f.Description = fmt.Sprintf("Lets %s %s (contract %s).", c.Delegate.Hex(), c.Power, c.Contract.Hex())
		info := ac.Contracts[c.Delegate]
		if app, ok := known.Lookup(ac, c.Delegate); ok && app.Spender {
			f.Severity = models.SeverityLow
			f.Description += fmt.Sprintf(" The address belongs to %s, a well-known application.", app.Name)
		} else if ac.ContractsKnown && info != nil && !info.IsContract && !c.Limited {
			f.Severity = models.SeverityHigh
			f.Description += " It is a personal account, not an application."
		}
		if c.Limited {
			f.Description += " The message carries limits, which TxShield does not check."
		}
		f.Subjects = []string{c.Contract.Hex(), c.Delegate.Hex()}
		f.Evidence = []models.Evidence{core.Evidence("account_permission", "permission to act for the account", models.SourceFact,
			map[string]string{"contract": c.Contract.Hex(), "delegate": c.Delegate.Hex()})}
		out = append(out, f)
	}
	return append(out, r.cheapOffers(ac)...), nil
}

// cheapOfferWei is a price that nobody asks for a CryptoPunk (0.01 ETH).
var cheapOfferWei = big.NewInt(10_000_000_000_000_000)

// cheapOffers reports CryptoPunks offered for next to nothing. The punk's own
// contract is its market, so an offer is all it takes to lose one.
func (r controlRule) cheapOffers(ac *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if c.Standard != "cryptopunks" || fr.Sender != ac.Tx.From {
			return
		}
		v, _ := core.Param(c, "minSalePriceInWei")
		price, ok := core.AsBig(v)
		if !ok || price.Cmp(cheapOfferWei) >= 0 {
			return
		}
		id, _ := core.Param(c, "punkIndex")
		f := core.NewFinding(r.Metadata(), fr.Self.Hex(), fmt.Sprint(id))
		f.Title = "NFT is offered for next to nothing"
		f.Severity = models.SeverityHigh
		buyer := "anyone"
		if v, ok := core.Param(c, "toAddress"); ok {
			to, _ := core.AsAddress(v)
			buyer = to.Hex()
			f.Subjects = append(f.Subjects, buyer)
			if info := ac.Contracts[to]; info != nil && info.IsContract {
				f.Severity = models.SeverityMedium // how a punk is wrapped or put in a vault
			}
		}
		f.Description = fmt.Sprintf("Lets %s take punk #%v for %s wei.", buyer, id, price)
		f.Mitigation = "Do not sign unless you are wrapping the punk in an application you know."
		f.Subjects = append(f.Subjects, fr.Self.Hex())
		out = append(out, f)
	})
	return out
}
