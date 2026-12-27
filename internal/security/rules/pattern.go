package rules

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/logging"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// --- TXS-PATTERN-001 --------------------------------------------------------

type delegatecallRule struct{}

func (delegatecallRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-001", Name: "Delegatecall execution",
		Description:        "Code from another contract runs with the calling contract's storage and balance (DELEGATECALL). Malicious delegatecalls can take over a wallet or contract completely.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Only approve delegatecalls to audited, well-known libraries (e.g. official Safe MultiSend). Verify the target address.",
		FalsePositiveNotes: "Safe MultiSend batches, proxy initialization, and module libraries use delegatecall legitimately. Proxy-to-implementation delegatecalls in traces are not reported.",
	}
}

func (r delegatecallRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		if fr.Call.CallType != models.CallTypeDelegateCall {
			return
		}
		f := core.NewFinding(r.Metadata(), "decoded", fr.Path)
		f.Description = fmt.Sprintf("The calldata requests a DELEGATECALL (%s) executing in the context of %s.", fr.Path, fr.Self.Hex())
		f.Subjects = []string{fr.Call.Target, fr.Self.Hex()}
		f.Evidence = []models.Evidence{core.Evidence("calldata_call", "decoded call type delegatecall", models.SourceFact, map[string]string{"via": fr.Path, "context": fr.Self.Hex()})}
		out = append(out, f)
	})

	if ac.Simulation != nil && ac.Simulation.Trace != nil && ac.ContractsKnown {
		fromCalldata := map[common.Address]bool{}
		if len(ac.Tx.Data) > 4 && ac.Tx.To != nil {
			for _, a := range core.AddressWords(ac.Tx.Data[4:]) {
				fromCalldata[a] = true
			}
		}
		core.WalkTrace(ac.Simulation.Trace, func(fr *models.CallFrame, _ []*models.CallFrame) {
			if fr.Type != "DELEGATECALL" || !common.IsHexAddress(fr.From) || !common.IsHexAddress(fr.To) {
				return
			}
			caller := ac.Contracts[common.HexToAddress(fr.From)]
			if caller == nil || strings.EqualFold(caller.Implementation, fr.To) {
				return // unknown caller, or the expected proxy -> implementation hop
			}
			f := core.NewFinding(r.Metadata(), "trace", fr.From, fr.To)
			f.Source = models.SourceHeuristic
			if fromCalldata[common.HexToAddress(fr.To)] {
				// The delegatecall target was supplied by the caller: arbitrary
				// code runs with the contract's storage and funds.
				f.Severity, f.Confidence = models.SeverityHigh, models.ConfidenceMedium
				f.Description = fmt.Sprintf("%s delegatecalls into %s, an address taken from this transaction's calldata (arbitrary delegatecall).", fr.From, fr.To)
			} else {
				f.Severity, f.Confidence = models.SeverityLow, models.ConfidenceLow
				f.Description = fmt.Sprintf("Execution delegatecalls from %s into %s, which is not %s's known implementation.", fr.From, fr.To, fr.From)
			}
			f.Subjects = []string{fr.From, fr.To}
			out = append(out, f)
		})
	}
	return out, nil
}

// --- TXS-PATTERN-002 --------------------------------------------------------

type signedPermitRule struct{}

func (signedPermitRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-002", Name: "Off-chain signature permit used",
		Description:        "The transaction submits a permit signature (EIP-2612, DAI, or Permit2). The permission it grants was authorized off-chain by the owner's signature.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityInfo,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Permit signatures are as powerful as approvals. Never sign permit messages for sites you do not trust.",
		FalsePositiveNotes: "Routers routinely bundle Permit2 signatures with swaps. Informational; the amount and spender are judged by approval rules.",
	}
}

func (r signedPermitRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	for _, g := range ac.Approvals {
		if !g.Signed {
			continue
		}
		f := core.NewFinding(r.Metadata(), g.Owner, g.Token, g.Spender)
		f.Description = fmt.Sprintf("%s permit: owner %s, spender %s, token %s.", g.Kind, g.Owner, g.Spender, g.Token)
		f.Subjects = []string{g.Owner, g.Spender, g.Token}
		out = append(out, f)
	}
	return out, nil
}

// --- TXS-PATTERN-003 --------------------------------------------------------

type batchRule struct{}

func (batchRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-003", Name: "Batched execution",
		Description:        "One transaction executes several calls (multicall, Multicall3, Universal Router, or similar). Each sub-call has its own effects.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityInfo,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Review each sub-call in the decoded call tree, not only the first one.",
		FalsePositiveNotes: "Batching is normal for swaps and DeFi interactions. Informational only.",
	}
}

func (r batchRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	total := 0
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		if fr.Depth > 0 {
			total++
		}
	})
	if total < 2 {
		return nil, nil
	}
	f := core.NewFinding(r.Metadata())
	f.Description = fmt.Sprintf("The transaction contains %d nested calls or router commands.", total)
	return []models.Finding{f}, nil
}

// --- TXS-PATTERN-004 / 005 --------------------------------------------------

type ownershipRule struct{}

func (ownershipRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-004", Name: "Ownership change",
		Description:        "The transaction transfers, accepts, or renounces ownership of a contract, or changes who controls a Safe multisig (owners, signature threshold, modules, guard).",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Verify every new owner, module, or guard address carefully. Renouncing ownership is irreversible, and a Safe module can move funds without any owner's signature.",
		FalsePositiveNotes: "Expected for contract administrators performing planned handovers.",
	}
}

// safeControl explains the Safe functions that change who controls it.
var safeControl = map[string]string{
	"addOwnerWithThreshold": "adds an owner who can approve the Safe's transactions",
	"removeOwner":           "removes an owner of the Safe",
	"swapOwner":             "replaces an owner of the Safe",
	"changeThreshold":       "changes how many signatures the Safe needs",
	"enableModule":          "lets a module move the Safe's funds without any owner's signature",
	"disableModule":         "disables a module of the Safe",
	"setGuard":              "changes the guard that can block the Safe's transactions",
	"setFallbackHandler":    "changes the contract that answers other calls to the Safe",
}

type accountChange struct {
	title, description string
	severity           models.Severity
	subjects           []string
}

// ownAccount explains a call that a smart account makes to itself, or that
// changes who controls it.
func ownAccount(ac *interfaces.AnalysisContext, fr core.Frame) (accountChange, bool) {
	c := fr.Call
	self := fr.Self == ac.Tx.From && fr.Sender == ac.Tx.From && (fr.Depth > 0 || !ac.Tx.IsBatch())
	if c.Standard != "smart-account" {
		// Anything that a site makes an account call on itself changes the
		// account. A batch is written as such a call, but starts at depth 0.
		if self && c.Kind == models.CallUnknown {
			return accountChange{"Changes your own smart account", fmt.Sprintf("The request makes your account call itself with a function that TxShield does not know (%s). Such calls change who controls the account.", c.Selector),
				models.SeverityMedium, nil}, true
		}
		return accountChange{}, false
	}
	out := accountChange{title: "Gives someone control of your smart account", severity: models.SeverityHigh}
	switch c.Method {
	case "addOwnerAddress":
		v, _ := core.Param(c, "owner")
		a, _ := core.AsAddress(v)
		out.description = fmt.Sprintf("Adds %s as an owner of %s. Every owner can move everything in it.", a.Hex(), fr.Self.Hex())
		out.subjects = []string{a.Hex()}
	case "addOwnerPublicKey":
		out.description = fmt.Sprintf("Adds a key as an owner of %s. Whoever holds the key can move everything in it.", fr.Self.Hex())
	default: // installModule
		v, _ := core.Param(c, "module")
		a, _ := core.AsAddress(v)
		out.description = fmt.Sprintf("Installs %s in %s. A module can move everything in the account.", a.Hex(), fr.Self.Hex())
		out.subjects = []string{a.Hex()}
	}
	return out, true
}

func (r ownershipRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if own, ok := ownAccount(ac, fr); ok {
			f := core.NewFinding(r.Metadata(), fr.Self.Hex(), c.Signature+c.Selector)
			f.Title, f.Description, f.Severity = own.title, own.description, own.severity
			f.Mitigation = "Sign only if you started this in your wallet's own settings."
			f.Subjects = append([]string{fr.Self.Hex()}, own.subjects...)
			out = append(out, f)
			return
		}
		safe := safeControl[c.Method]
		if c.Standard != "ownable" && (c.Standard != "gnosis-safe" || safe == "") {
			return
		}
		f := core.NewFinding(r.Metadata(), fr.Self.Hex(), c.Method)
		if c.Standard == "gnosis-safe" {
			f.Description = fmt.Sprintf("%s on %s: %s.", c.Signature, fr.Self.Hex(), safe)
			f.Subjects = []string{fr.Self.Hex()}
			for _, name := range []string{"newOwner", "owner", "module", "guard", "handler"} {
				if a, ok := core.Param(c, name); ok {
					f.Description += fmt.Sprintf(" The %s is %v.", strings.TrimPrefix(strings.ToLower(name), "new"), a)
					if s, ok := a.(string); ok {
						f.Subjects = append(f.Subjects, s)
					}
				}
			}
			switch c.Method {
			case "addOwnerWithThreshold", "swapOwner", "enableModule":
				f.Severity = models.SeverityHigh // hands someone control of the Safe
			}
			out = append(out, f)
			return
		}
		f.Description = fmt.Sprintf("%s on %s.", c.Signature, fr.Self.Hex())
		if v, ok := core.Param(c, "newOwner"); ok {
			f.Description += fmt.Sprintf(" New owner: %v.", v)
		}
		if c.Method == "renounceOwnership" {
			f.Description += " This is irreversible."
		}
		f.Subjects = []string{fr.Self.Hex()}
		out = append(out, f)
	})
	return out, nil
}

type upgradeRule struct{}

func (upgradeRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-005", Name: "Proxy upgrade or admin change",
		Description:        "The transaction replaces a proxy's implementation or admin, changing the logic behind every user of that contract.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityHigh,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Verify the new implementation's code and audit status; use a timelock for upgrades.",
		FalsePositiveNotes: "Expected for protocol administrators executing planned upgrades.",
	}
}

func (r upgradeRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if c.Standard != "proxy-upgrade" {
			return
		}
		f := core.NewFinding(r.Metadata(), fr.Self.Hex(), c.Signature)
		f.Description = fmt.Sprintf("%s via %s.", c.Signature, fr.Self.Hex())
		for _, name := range []string{"newImplementation", "implementation", "newAdmin", "proxy"} {
			if v, ok := core.Param(c, name); ok {
				f.Description += fmt.Sprintf(" %s: %v.", name, v)
			}
		}
		f.Subjects = []string{fr.Self.Hex()}
		out = append(out, f)
	})
	return out, nil
}

// --- TXS-PATTERN-006 --------------------------------------------------------

type selfdestructRule struct{}

func (selfdestructRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-006", Name: "Self-destruct during execution",
		Description:        "The simulated trace contains a SELFDESTRUCT. Since EIP-6780 it only deletes contracts created in the same transaction, but it still forwards the contract's entire balance.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Understand why a contract self-destructs in this transaction and where its balance goes.",
		FalsePositiveNotes: "Some gas-token and deployment patterns use SELFDESTRUCT legitimately. Requires a call trace.",
	}
}

func (r selfdestructRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if ac.Simulation == nil || ac.Simulation.Trace == nil {
		return nil, nil
	}
	var out []models.Finding
	core.WalkTrace(ac.Simulation.Trace, func(fr *models.CallFrame, _ []*models.CallFrame) {
		if fr.Type != "SELFDESTRUCT" {
			return
		}
		f := core.NewFinding(r.Metadata(), fr.From, fr.To)
		f.Description = fmt.Sprintf("%s self-destructs, sending its balance (%s wei) to %s.", fr.From, fr.Value, fr.To)
		f.Subjects = []string{fr.From, fr.To}
		out = append(out, f)
	})
	return out, nil
}

// --- TXS-PATTERN-007 --------------------------------------------------------

type flashLoanRule struct{}

var flashSelectors = map[string]bool{
	"0x42b0b77c": true, "0xab9c4b5d": true, "0x5c38449e": true, "0x490e6cbc": true, "0x5cffe9de": true,
}

func (flashLoanRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-007", Name: "Flash loan",
		Description:        "The transaction takes a flash loan or flash swap (Aave, Balancer, Uniswap, or ERC-3156 interfaces). Flash loans are a building block of most price-manipulation exploits.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityLow,
		DefaultConfidence:  models.ConfidenceMedium,
		Mitigation:         "Ordinary wallet users rarely need flash loans. Make sure you understand the strategy being executed.",
		FalsePositiveNotes: "Arbitrage, liquidations, collateral swaps, and debt refinancing use flash loans legitimately.",
	}
}

func (r flashLoanRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		isFlash := c.Standard == "flash-loan"
		if c.Standard == "uniswap-v2-pair" {
			if v, ok := core.Param(c, "data"); ok && v != "0x" {
				isFlash = true
			}
		}
		if !isFlash {
			return
		}
		f := core.NewFinding(r.Metadata(), "decoded", fr.Path)
		f.Source = models.SourceHeuristic
		f.Description = fmt.Sprintf("%s on %s.", c.Signature, fr.Self.Hex())
		f.Subjects = []string{fr.Self.Hex()}
		out = append(out, f)
	})
	if ac.Simulation != nil && ac.Simulation.Trace != nil {
		core.WalkTrace(ac.Simulation.Trace, func(fr *models.CallFrame, anc []*models.CallFrame) {
			if len(anc) == 0 || len(fr.Input) < 10 || !flashSelectors[strings.ToLower(fr.Input[:10])] {
				return
			}
			f := core.NewFinding(r.Metadata(), "trace", fr.To)
			f.Source = models.SourceHeuristic
			f.Description = fmt.Sprintf("Execution calls flash-loan function %s on %s.", fr.Input[:10], fr.To)
			f.Subjects = []string{fr.To}
			out = append(out, f)
		})
	}
	return out, nil
}

// --- TXS-PATTERN-008 --------------------------------------------------------

type embeddedTransferRule struct{}

// tokenMovingSelectors are calls that move or authorize tokens. Finding one
// inside opaque calldata means some contract will be asked to forward it.
var tokenMovingSelectors = map[string]string{
	"23b872dd": "transferFrom(address,address,uint256)",
	"42842e0e": "safeTransferFrom(address,address,uint256)",
	"b88d4fde": "safeTransferFrom(address,address,uint256,bytes)",
	"f242432a": "safeTransferFrom(address,address,uint256,uint256,bytes)",
	"2eb2c2d6": "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
	"36c78516": "transferFrom(address,address,uint160,address)",
	"095ea7b3": "approve(address,uint256)",
	"a22cb465": "setApprovalForAll(address,bool)",
	"a9059cbb": "transfer(address,uint256)",
	"d505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
}

// fromBasedSelectors take the token owner as their first argument.
var fromBasedSelectors = map[string]bool{"23b872dd": true, "42842e0e": true, "b88d4fde": true, "f242432a": true, "2eb2c2d6": true, "36c78516": true}

// ownSelectors move or approve the tokens of whoever runs them. Inside another
// contract's calldata, that is the contract and not the signer, unless the
// contract is an account that runs what its owner says.
var (
	ownSelectors     = map[string]bool{"095ea7b3": true, "a22cb465": true, "a9059cbb": true}
	accountSelectors = map[string]bool{
		"b61d27f6": true,                   // execute(address,uint256,bytes)
		"e9ae5c53": true,                   // execute(bytes32,bytes), ERC-7579
		"34fcd5be": true,                   // executeBatch((address,uint256,bytes)[])
		"47e1da2a": true,                   // executeBatch(address[],uint256[],bytes[])
		"18dfb3c7": true,                   // executeBatch(address[],bytes[])
		"6a761202": true,                   // execTransaction, Safe
		"1cff79cd": true,                   // execute(address,bytes)
		"765e827f": true, "1fad948c": true, // handleOps, EntryPoint
	}
)

func (embeddedTransferRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-008", Name: "Token transfer or approval hidden in forwarded calldata",
		Description:       "Opaque calldata contains an encoded token transferFrom/approve/permit that the target contract would forward to another contract (an arbitrary external call). Drainers use this to move tokens the victim previously approved.",
		Category:          models.CategoryDangerousPattern,
		DefaultSeverity:   models.SeverityHigh,
		DefaultConfidence: models.ConfidenceMedium,
		Mitigation:        "Do not sign unless you know exactly which contract will execute the embedded call and why. Review your existing token approvals.",
		FalsePositiveNotes: "Generic executors, account-abstraction wallets, and aggregator routers legitimately carry encoded token calls. Confidence is high when the embedded call moves tokens from the sender. " +
			"Severity is low when the simulation went through and the call can only concern the contract's own tokens, as in the steps of a swap.",
	}
}

func (r embeddedTransferRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	seen := map[string]bool{}
	report := func(path string, embedded []byte) {
		sel := hex.EncodeToString(embedded[:4])
		sig, ok := tokenMovingSelectors[sel]
		if !ok || seen[path+sel] {
			return
		}
		seen[path+sel] = true
		f := core.NewFinding(r.Metadata(), path, sel)
		f.Source = models.SourceHeuristic
		f.Description = fmt.Sprintf("Embedded %s found in calldata (%s).", sig, path)
		if fromBasedSelectors[sel] && len(embedded) >= 36 && common.BytesToAddress(embedded[16:36]) == ac.Tx.From {
			f.Confidence = models.ConfidenceHigh
			f.Description += " It moves tokens from the sender's address."
		}
		if ownSelectors[sel] && simUsable(ac) && (ac.Tx.To == nil || *ac.Tx.To != ac.Tx.From) && !accountSelectors[hex.EncodeToString(ac.Tx.Data[:min(4, len(ac.Tx.Data))])] {
			f.Severity = models.SeverityLow
			f.Description += " It concerns the contract's own tokens, not yours."
		}
		f.Evidence = []models.Evidence{core.Evidence("calldata_embedded_call", "selector found at an ABI word boundary", models.SourceFact,
			map[string]string{"selector": "0x" + sel, "signature": sig, "via": path})}
		out = append(out, f)
	}
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if len(c.Children) > 0 || c.CallType == models.CallTypeRouterCommand {
			return // containers are decoded into children and judged there
		}
		if c.Kind == models.CallUnknown && c.RawData != "" {
			if raw, err := hexutil.Decode(c.RawData); err == nil && len(raw) > 4 {
				for _, emb := range scanABIWords(raw[4:]) {
					report(fr.Path, emb)
				}
			}
			return
		}
		walkBytesParams(c.Params, func(b []byte) {
			if len(b) >= 4 {
				report(fr.Path, b)
			}
		})
	})
	return out, nil
}

// scanABIWords finds dynamic `bytes` values in ABI-encoded arguments: a
// 32-byte length word L followed by data starting with a token-moving
// selector. ABI encoding aligns dynamic data to 32-byte words.
func scanABIWords(args []byte) [][]byte {
	var out [][]byte
	for off := 0; off+64 <= len(args); off += 32 {
		l := new(big.Int).SetBytes(args[off : off+32])
		if !l.IsUint64() {
			continue
		}
		n := l.Uint64()
		if n < 4 || n > uint64(len(args)-off-32) { //nolint:gosec // len is non-negative
			continue
		}
		data := args[off+32 : off+32+int(n)] //nolint:gosec // n bounded by len(args)
		if _, ok := tokenMovingSelectors[hex.EncodeToString(data[:4])]; ok {
			out = append(out, data)
		}
	}
	return out
}

func walkBytesParams(ps []models.DecodedParam, fn func([]byte)) {
	for _, p := range ps {
		if p.Type == "derived" {
			continue
		}
		switch v := p.Value.(type) {
		case string:
			if p.Type == "bytes" {
				if b, err := hexutil.Decode(v); err == nil {
					fn(b)
				}
			}
		case []any:
			for _, item := range v {
				walkBytesParams([]models.DecodedParam{{Type: elemType(p.Type), Value: item}}, fn)
			}
		case []models.DecodedParam:
			walkBytesParams(v, fn)
		}
	}
}

// elemType strips one array suffix: "bytes[]" -> "bytes".
func elemType(t string) string {
	if i := strings.LastIndexByte(t, '['); i > 0 {
		return t[:i]
	}
	return t
}

// --- TXS-PATTERN-009 --------------------------------------------------------

type trailingDataRule struct{}

func (trailingDataRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-009", Name: "Extra data after encoded arguments",
		Description:        "Calldata contains bytes beyond the ABI-encoded arguments, or uses a non-canonical encoding. Contracts normally ignore such bytes, but custom code can read them.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityInfo,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Ask the application why extra calldata is attached.",
		FalsePositiveNotes: "Many frontends and aggregators append referral or tracking tags.",
	}
}

func (r trailingDataRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		for _, w := range fr.Call.Warnings {
			if strings.Contains(w, "trailing bytes") || strings.Contains(w, "non-canonical") {
				f := core.NewFinding(r.Metadata(), fr.Path)
				f.Description = fmt.Sprintf("%s: %s", fr.Path, w)
				out = append(out, f)
			}
		}
	})
	return out, nil
}

// --- TXS-PATTERN-010 --------------------------------------------------------

type reentrancyRule struct{}

func (reentrancyRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-010", Name: "Re-entrant call",
		Description:        "During simulation, a contract is called again while an earlier call into it is still executing (re-entrancy).",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityInfo,
		DefaultConfidence:  models.ConfidenceLow,
		Mitigation:         "Re-entrancy is the mechanism behind many exploits; review it if the contracts involved are not well known.",
		FalsePositiveNotes: "Swap callbacks, flash loans, and hooks re-enter by design. Informational only.",
	}
}

func (r reentrancyRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if ac.Simulation == nil || ac.Simulation.Trace == nil {
		return nil, nil
	}
	var out []models.Finding
	seen := map[string]bool{}
	core.WalkTrace(ac.Simulation.Trace, func(fr *models.CallFrame, anc []*models.CallFrame) {
		if fr.Type != "CALL" {
			return
		}
		target := strings.ToLower(fr.To)
		for i := range anc {
			if contextOf(anc[:i+1]) == target && !seen[target] {
				seen[target] = true
				f := core.NewFinding(r.Metadata(), target)
				f.Source = models.SourceHeuristic
				f.Description = fmt.Sprintf("%s is re-entered at call depth %d.", fr.To, len(anc))
				f.Subjects = []string{fr.To}
				out = append(out, f)
				return
			}
		}
	})
	return out, nil
}

// contextOf returns the storage context address of the last frame in stack:
// a frame's own target for CALL-like frames, its caller's context for
// DELEGATECALL/CALLCODE.
func contextOf(stack []*models.CallFrame) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if t := stack[i].Type; t != "DELEGATECALL" && t != "CALLCODE" {
			return strings.ToLower(stack[i].To)
		}
	}
	if len(stack) > 0 {
		return strings.ToLower(stack[0].From)
	}
	return ""
}

// --- TXS-SIM-001 ------------------------------------------------------------

type revertRule struct{}

func (revertRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-SIM-001", Name: "Transaction is expected to revert",
		Description:        "In simulation the transaction reverted. If broadcast as-is it would most likely fail and still cost gas.",
		Category:           models.CategorySimulation,
		DefaultSeverity:    models.SeverityLow,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not broadcast until the cause is understood (insufficient balance or allowance, slippage, expired deadline, wrong parameters).",
		FalsePositiveNotes: "State can change between simulation and inclusion; a transaction that reverts now may succeed later and vice versa. Some contracts behave differently under simulation.",
	}
}

func (r revertRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if ac.Simulation == nil || ac.Simulation.Status != models.SimReverted {
		return nil, nil
	}
	f := core.NewFinding(r.Metadata())
	reason := ac.Simulation.RevertReason
	if reason == "" {
		reason = "no reason returned"
	}
	// Revert strings are attacker-controlled.
	f.Description = fmt.Sprintf("Reverted at block %d: %s", ac.Simulation.BlockNumber, logging.Sanitize(reason, 200))
	return []models.Finding{f}, nil
}

// --- TXS-PATTERN-011 --------------------------------------------------------

type hiddenOrderRule struct{}

func (hiddenOrderRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-011", Name: "Approves an order or transaction ahead of time",
		Description:        "The transaction approves something that is carried out later: an order at an exchange or marketplace, or a transaction of a Safe. The wallet shows no assets leaving, and often only a hash of what is approved.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Sign only if you placed this order or proposed this transaction yourself, and check its terms on the application's own site.",
		FalsePositiveNotes: "Smart accounts place orders this way on CoW Swap, and Safe owners approve transactions with it. Ordinary accounts sign orders instead.",
	}
}

func (r hiddenOrderRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	var out []models.Finding
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		if c.Standard != "on-chain-order" {
			return
		}
		f := core.NewFinding(r.Metadata(), fr.Self.Hex(), c.Method)
		f.Subjects = []string{fr.Self.Hex()}
		switch c.Method {
		case "setPreSignature":
			v, _ := core.Param(c, "signed")
			if on, ok := core.AsBool(v); ok && !on {
				return // takes the approval back
			}
			f.Description = "Approves an order at CoW Swap. The transaction holds only the order's number, so neither you nor TxShield can see what it sells, for how much, or who gets the money."
		case "approveHash":
			f.Description = fmt.Sprintf("Approves a transaction of the Safe %s by its hash alone. Neither you nor TxShield can see what it does.", fr.Self.Hex())
		default: // validate
			v, _ := core.Param(c, "orders")
			orders, _ := v.([]any)
			f.Description = fmt.Sprintf("Puts %d order(s) on the marketplace that anyone can fill later.", len(orders))
			if n := givenAway(orders, ac.Tx.From); n > 0 {
				f.Title = "Order gives assets away for nothing"
				f.Description += fmt.Sprintf(" %d of them pay your account nothing.", n)
				f.Severity = models.SeverityCritical
				f.Mitigation = "Do not sign. Anyone can take the assets without paying you."
			}
		}
		out = append(out, f)
	})
	return out, nil
}

// givenAway counts the Seaport orders of offerer that offer something and pay
// offerer nothing.
func givenAway(orders []any, offerer common.Address) int {
	count := 0
	for _, o := range orders {
		p, _ := core.Field(o, "parameters")
		who, _ := core.Field(p, "offerer")
		if a, ok := core.AsAddress(who); !ok || a != offerer {
			continue
		}
		offer, _ := core.Field(p, "offer")
		if items, _ := offer.([]any); len(items) == 0 {
			continue
		}
		paid := false
		cons, _ := core.Field(p, "consideration")
		items, _ := cons.([]any)
		for _, it := range items {
			to, _ := core.Field(it, "recipient")
			amount, _ := core.Field(it, "endAmount")
			a, _ := core.AsAddress(to)
			n, ok := core.AsBig(amount)
			paid = paid || a == offerer && ok && n.Sign() > 0
		}
		if !paid {
			count++
		}
	}
	return count
}

// --- TXS-PATTERN-012 --------------------------------------------------------

type anyPriceRule struct{}

func (anyPriceRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-012", Name: "Swap accepts any price",
		Description:        "The swap names no lowest amount that it has to pay out. Others can move the price just before it runs and keep the difference, down to almost nothing. A real exchange always fills in a limit.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not sign. Set a slippage limit on the exchange's own site and try again.",
		FalsePositiveNotes: "Trading bots and some wallets leave the limit out for tiny amounts. Swaps that pay in less than 0.01 ETH worth are not reported, as far as TxShield knows the price.",
	}
}

func (r anyPriceRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	limited, open := false, false
	var where common.Address
	core.Walk(ac.Tx, ac.Decoded, func(fr core.Frame) {
		c := fr.Call
		name := ""
		switch {
		case strings.HasPrefix(c.Method, "swapExact") && (c.Standard == "uniswap-v2-router" || c.Standard == "uniswap-swaprouter02"),
			c.Method == "V2_SWAP_EXACT_IN", c.Method == "V3_SWAP_EXACT_IN":
			name = "amountOutMin"
		case (c.Method == "exactInput" || c.Method == "exactInputSingle") && (c.Standard == "uniswap-v3-router" || c.Standard == "uniswap-swaprouter02"):
			name = "amountOutMinimum"
		case c.Method == "unwrapWETH9" || c.Method == "sweepToken":
			v, _ := core.Param(c, "amountMinimum")
			n, ok := core.AsBig(v)
			limited = limited || ok && n.Sign() > 0
			return
		case c.CallType == models.CallTypeRouterCommand:
			// These carry the limit for the whole transaction; what cannot be
			// read, such as a V4 swap, may hold one too.
			min := map[string]string{"SWEEP": "amountMin", "UNWRAP_WETH": "amountMin", "BALANCE_CHECK_ERC20": "minBalance"}[c.Method]
			v, _ := core.Param(c, min)
			n, ok := core.AsBig(v)
			limited = limited || ok && n.Sign() > 0 || c.Kind != models.CallContract
			return
		default:
			return
		}
		v, ok := core.Param(c, name)
		if !ok {
			params, _ := core.Param(c, "params")
			v, ok = core.Field(params, name)
		}
		n, isNumber := core.AsBig(v)
		if !ok || !isNumber {
			return
		}
		if n.Sign() == 0 {
			open, where = true, fr.Self
		} else {
			limited = true
		}
	})
	if !open || limited || r.small(ac) {
		return nil, nil
	}
	f := core.NewFinding(r.Metadata(), where.Hex())
	f.Subjects = []string{where.Hex()}
	return []models.Finding{f}, nil
}

// small reports whether what the sender pays is known to be worth little.
func (anyPriceRule) small(ac *interfaces.AnalysisContext) bool {
	if !simUsable(ac) {
		return false
	}
	var gives []models.SignedAsset
	for _, b := range ac.Simulation.BalanceChanges {
		if d, ok := new(big.Int).SetString(string(b.Delta), 10); ok && d.Sign() < 0 && common.HexToAddress(b.Owner) == ac.Tx.From {
			gives = append(gives, models.SignedAsset{Asset: b.Asset, Amount: models.QuantityFromBig(d.Neg(d))})
		}
	}
	if len(gives) == 0 {
		return false
	}
	paid, known := core.Worth(ac.Prices, gives, true)
	return known && paid.Cmp(tradeFloorWei) < 0
}

// --- TXS-PATTERN-013 --------------------------------------------------------

type wastefulRule struct{}

func (wastefulRule) Metadata() models.RuleMetadata {
	return models.RuleMetadata{
		ID: "TXS-PATTERN-013", Name: "Costs far more in fees than it should",
		Description:        "A token approval or transfer uses many times the gas it needs, or the site asks for a fee far above the market. Worthless airdropped tokens do this to do work for their maker, such as minting other tokens, at your expense.",
		Category:           models.CategoryDangerousPattern,
		DefaultSeverity:    models.SeverityMedium,
		DefaultConfidence:  models.ConfidenceHigh,
		Mitigation:         "Do not sign. Leave tokens alone that appeared in your wallet uninvited, and let your wallet choose the fee.",
		FalsePositiveNotes: "Some tokens pay out rewards during a transfer. The limit of 500,000 gas is about ten times what an ordinary transfer uses.",
	}
}

// ordinaryGas is far more than approving or sending a token takes.
const ordinaryGas = 500_000

func (r wastefulRule) Evaluate(_ context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
	if !simUsable(ac) {
		return nil, nil
	}
	var out []models.Finding
	if c := ac.Decoded; c != nil && c.Kind == models.CallContract && ac.Simulation.GasUsed > ordinaryGas {
		switch c.Method {
		case "approve", "transfer", "transferFrom", "increaseAllowance", "setApprovalForAll":
			f := core.NewFinding(r.Metadata(), "gas")
			f.Description = fmt.Sprintf("%s uses %d units of gas in the simulation. An ordinary token needs less than a tenth of that.", c.Method, ac.Simulation.GasUsed)
			f.Subjects = []string{ac.Tx.To.Hex()}
			out = append(out, f)
		}
	}
	// The part of the fee above the market goes to the block's producer.
	// Nothing of the old gas price is given back, so it counts as a whole.
	tip := ac.Tx.MaxPriorityFeePerGas
	if tip == nil {
		tip = ac.Tx.GasPrice
	}
	if tip == nil || ac.Simulation.GasUsed == 0 {
		return out, nil
	}
	cost := new(big.Int).Mul(tip, new(big.Int).SetUint64(ac.Simulation.GasUsed))
	if tip.Cmp(absurdTip) > 0 && cost.Cmp(tradeFloorWei) > 0 {
		f := core.NewFinding(r.Metadata(), "fee")
		f.Title = "The site asks for an absurdly high fee"
		f.Description = fmt.Sprintf("The request offers block producers %s ETH on top of the ordinary fee.", core.Ether(cost))
		out = append(out, f)
	}
	return out, nil
}

// absurdTip is 500 gwei. Ordinary tips are below 5.
var absurdTip = big.NewInt(500_000_000_000)
