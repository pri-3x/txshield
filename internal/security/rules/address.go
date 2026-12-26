package rules

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"unicode"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// --- TXS-INTERACT-007 -------------------------------------------------------

type lookAlikeRule struct{}

func (lookAlikeRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-007", Name: "Address imitates one you know",
		Description: "The address begins and ends like another one: your own, one you paid in the last days, or that of a well-known application. " +
			"Wallets shorten addresses, so the two look the same. Thieves make such addresses and send tiny or fake payments from them, hoping that you copy the wrong one from your history (address poisoning).",
		Category:          models.CategoryReputation,
		DefaultSeverity:   models.SeverityCritical,
		DefaultConfidence: models.ConfidenceHigh,
		Mitigation:        "Do not sign. Compare every character of the address with the one you were given, not with your transaction history.",
		FalsePositiveNotes: "Two unrelated addresses match by chance about once in 17 million. " +
			"Earlier payments are looked up only for plain payments, only in the token being sent and the two largest stablecoins, and only as far back as the network's endpoint allows (from about a day to a week). Payments in the network's own currency leave no trace that can be looked up.",
		References: []string{"https://bitquery.io/investigations/address-poisoning-ethereum"},
	}
}

// imitates reports whether a and b differ but look the same when shortened:
// at least three characters agree at both ends.
func imitates(a, b common.Address) bool {
	if a == b {
		return false
	}
	x, y := strings.ToLower(a.Hex()[2:]), strings.ToLower(b.Hex()[2:])
	return x[:3] == y[:3] && x[37:] == y[37:]
}

// chance reports whether two addresses that look the same may do so by
// accident. Many contracts have addresses that begin with zeros, so for those
// the end has to agree in more places.
func chance(a, b common.Address) bool {
	x, y := strings.ToLower(a.Hex()[2:]), strings.ToLower(b.Hex()[2:])
	return x[:3] == "000" && x[35:] != y[35:] || x[37:] == "000"
}

func (r lookAlikeRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	roles := core.CollectAddresses(ac.Tx, ac.Decoded, ac.Approvals, nil)
	var out []models.Finding
	report := func(a, real common.Address, whose string) {
		f := core.NewFinding(r.Metadata(), a.Hex())
		f.Description = fmt.Sprintf("%s looks like %s, %s, but is a different address.", a.Hex(), real.Hex(), whose)
		f.Subjects = []string{a.Hex(), real.Hex()}
		f.Evidence = []models.Evidence{core.Evidence("look_alike", "the first and last characters agree", models.SourceFact, map[string]string{"address": a.Hex(), "imitates": real.Hex()})}
		out = append(out, f)
	}
	var paid []common.Address
	for p := range ac.Paid {
		paid = append(paid, p)
	}
	sort.Slice(paid, func(i, j int) bool { return paid[i].Cmp(paid[j]) < 0 })
next:
	for _, a := range sortedAddrs(roles) {
		as := roles[a]
		if a == ac.Tx.From || (!as[core.RoleTarget] && !as[core.RoleRecipient] && !as[core.RoleSpender] && !as[core.RoleToken]) {
			continue
		}
		if known.Name(ac.Tx.ChainID, a) != "" || known.IsToken(ac.Tx.ChainID, a) || ac.Paid[a] {
			continue // the real one, or one that was paid before
		}
		if imitates(a, ac.Tx.From) {
			report(a, ac.Tx.From, "your own address")
			continue
		}
		for _, p := range paid {
			if imitates(a, p) {
				report(a, p, "which you paid before")
				continue next
			}
		}
		var real common.Address
		var name string
		known.Each(ac.Tx.ChainID, func(k common.Address, n string) {
			if imitates(a, k) && !chance(a, k) {
				real, name = k, n
			}
		})
		if name != "" {
			report(a, real, "the address of "+name)
		}
	}
	return out, nil
}

// --- TXS-INTERACT-008 -------------------------------------------------------

type sweptRule struct{}

func (sweptRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-008", Name: "Account passes on whatever arrives",
		Description:       "The receiving account runs code that sends money on to someone else as soon as it arrives. Thieves set up stolen accounts like this (EIP-7702), so the person you mean to pay never gets it. The rule also reports when your own account runs such code.",
		Category:          models.CategoryInteraction,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Do not send anything there. Ask the owner for another address, and tell them that their account may be stolen.",
		FalsePositiveNotes: "Some exchanges and payment services collect deposits this way. If the address is your own deposit address there, the money is not lost. " +
			"Contracts that forward payments are not reported.",
		References: []string{"https://arxiv.org/abs/2512.12174"},
	}
}

func (r sweptRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	// runs returns the code that an account points to.
	runs := func(a common.Address) (common.Address, bool) {
		info := ac.Contracts[a]
		if info == nil || info.IsContract || info.Implementation == "" {
			return common.Address{}, false
		}
		return common.HexToAddress(info.Implementation), true
	}
	if code, ok := runs(ac.Tx.From); ok && known.Sweeper(code) {
		f := core.NewFinding(r.Metadata(), "own")
		f.Title = "Your own account has been taken over"
		f.Severity, f.Confidence = models.SeverityCritical, models.ConfidenceHigh
		f.Description = fmt.Sprintf("Your account runs the code of %s, which thieves use: it sends them everything that arrives.", code.Hex())
		f.Mitigation = "Send nothing to this account any more. Make a new wallet with a new recovery phrase, and use that."
		f.Subjects = []string{code.Hex()}
		out = append(out, f)
	}
	sent := plainTransfers(ac)
	for _, to := range sent.recipients() {
		code, ok := runs(to)
		if !ok {
			continue
		}
		next, passes := passedOn(ac, to)
		if !passes && !known.Sweeper(code) {
			continue
		}
		f := core.NewFinding(r.Metadata(), to.Hex())
		f.Description = fmt.Sprintf("%s runs the code of another contract (%s).", to.Hex(), code.Hex())
		if passes {
			f.Description += fmt.Sprintf(" In the simulation, what you send goes straight on to %s.", next.Hex())
		}
		if known.Sweeper(code) {
			f.Confidence = models.ConfidenceHigh
			f.Description += " Thieves are known to use this code."
		}
		f.Subjects = []string{to.Hex(), code.Hex()}
		out = append(out, f)
	}
	return out, nil
}

// passedOn returns where an account sends the money that it gets in the
// simulation.
func passedOn(ac *interfaces.AnalysisContext, account common.Address) (common.Address, bool) {
	if !simUsable(ac) {
		return common.Address{}, false
	}
	in := new(big.Int)
	for _, t := range ac.Simulation.AssetTransfers {
		n, ok := new(big.Int).SetString(string(t.Amount), 10)
		if !ok || t.Asset.Kind != models.AssetNative {
			continue
		}
		if common.HexToAddress(t.To) == account {
			in.Add(in, n)
		}
		if common.HexToAddress(t.From) == account && common.HexToAddress(t.To) != ac.Tx.From && in.Sign() > 0 && new(big.Int).Lsh(n, 1).Cmp(in) >= 0 {
			return common.HexToAddress(t.To), true
		}
	}
	return common.Address{}, false
}

// recipients returns who gets what plain transfers send, in a stable order.
func (s sent) recipients() []common.Address {
	set := core.AddressRoles{}
	for _, a := range s.to {
		set[a] = nil
	}
	for _, n := range s.nfts {
		set[n.to] = nil
	}
	return sortedAddrs(set)
}

// --- TXS-INTERACT-009 -------------------------------------------------------

type counterfeitRule struct{}

func (counterfeitRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-INTERACT-009", Name: "Token pretends to be another one",
		Description:        "A token that you would receive has the name of a well-known one, but is not that token. Anyone can make a token called USDT. It is worth nothing, and is used to pay for real assets.",
		Category:           models.CategoryInteraction,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not sign. Compare the token's address with the one on its maker's own site.",
		FalsePositiveNotes: "A few honest tokens share a name with a famous one. Only on Ethereum, and only for the most imitated names.",
	}
}

// lookalikes maps letters of other alphabets to the Latin ones they resemble.
var lookalikes = strings.NewReplacer(
	"А", "A", "В", "B", "С", "C", "Е", "E", "Н", "H", "І", "I", "К", "K", "М", "M", "О", "O", "Р", "P", "Ѕ", "S", "Т", "T", "Х", "X", "Ԁ", "D", "Ԝ", "W",
	"Α", "A", "Β", "B", "Ε", "E", "Η", "H", "Ι", "I", "Κ", "K", "Μ", "M", "Ν", "N", "Ο", "O", "Ρ", "P", "Τ", "T", "Χ", "X", "Ϲ", "C",
	"₮", "T", "Ŧ", "T", "Ð", "D", "Đ", "D", "Ɖ", "D", "Ł", "L", "$", "",
)

// plainName reduces a token's name to the Latin letters and digits it seems to
// consist of. Accents are kept off by dropping combining marks.
func plainName(s string) string {
	var b strings.Builder
	for _, c := range lookalikes.Replace(strings.ToUpper(s)) {
		if c >= 0xFF01 && c <= 0xFF5E { // full-width forms
			c -= 0xFEE0
		}
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		} else if unicode.IsLetter(c) {
			return "" // a letter that imitates nothing: a different name
		}
	}
	return b.String()
}

func (r counterfeitRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var received []common.Address
	if simUsable(ac) {
		for _, t := range ac.Simulation.AssetTransfers {
			if t.Asset.Kind == models.AssetERC20 && common.HexToAddress(t.To) == ac.Tx.From {
				received = append(received, common.HexToAddress(t.Asset.Address))
			}
		}
	}
	if ac.Signature != nil {
		for _, a := range ac.Signature.Incoming {
			if a.Asset.Kind == models.AssetERC20 {
				received = append(received, common.HexToAddress(a.Asset.Address))
			}
		}
	}
	var out []models.Finding
	seen := map[common.Address]bool{}
	for _, token := range received {
		name := plainName(ac.TokenSymbol[token])
		real, ok := known.Token(ac.Tx.ChainID, name)
		if !ok || real == token || seen[token] {
			continue
		}
		seen[token] = true
		f := core.NewFinding(r.Metadata(), token.Hex())
		f.Description = fmt.Sprintf("You would receive token %s, which calls itself %s. The real %s is %s.", token.Hex(), name, name, real.Hex())
		if real == (common.Address{}) {
			f.Description = fmt.Sprintf("You would receive token %s, which calls itself %s. The network's own currency is not a token.", token.Hex(), name)
		}
		f.Subjects = []string{token.Hex()}
		out = append(out, f)
	}
	return out, nil
}
