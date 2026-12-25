# Security Rules

TxShield ships 39 rules: 30 judge transactions and 9 judge messages a wallet
is asked to sign. Each has a stable ID, default severity and confidence,
mitigation, and documented false positives. Those strings live in code
(`Metadata()` of each rule) and are returned in every finding. This page is
the overview. A test (`TestRuleCatalogDocumented`) fails if a rule is missing
here.

Detection is **not exhaustive**. Rules flag patterns and evidence; they do not
prove malice, and the absence of findings does not prove safety.

Columns: **Sev/Conf** is default severity / confidence. **Needs** lists the
inputs a rule requires: `calldata` (always available), `chain` (RPC contract
facts), `rep` (reputation sources), `source` (source-code verification),
`sim` (simulation), `message` (the signing request itself).

In a batch (`calls`), rules about the target look at every call of the batch.

## Approvals (`internal/security/approvals`)

Only grants that touch the **sender's** assets are judged (owner is the
sender, or the Safe being executed). Grants made by intermediary contracts and
revocations are listed in the report but not scored. Neither is an approval
sent to an address without code: it has no effect, and TXS-INTERACT-005 reports
the call. A **signed** approval is judged even then, because the signature can
be used after a contract is created there; the report warns that it is missing.

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-APPROVAL-001 | Unlimited token allowance | medium/high | calldata | ERC-20 max, increaseAllowance max, EIP-2612, DAI `allowed`, Permit2 uint160 max. Confidence medium when ERC-20 vs ERC-721 is unresolved. |
| TXS-APPROVAL-002 | Very large token allowance | medium/high | chain | At least the token's total supply, which has the effect of an unlimited allowance. Without a known supply: ≥ 2^128 base units (configurable), with medium confidence, or low if the standard is unresolved (ENS-style token IDs). |
| TXS-APPROVAL-003 | Collection-wide NFT operator approval | high/high | calldata | `setApprovalForAll(op, true)`. Marketplaces need it, and so do drainers. |
| TXS-APPROVAL-004 | Approval to an externally owned account | high/medium | chain | Spender has no code. |
| TXS-APPROVAL-005 | Approval to a flagged spender | critical/high | rep | Suspicious gives high. Operator allowlists override external opinions. |
| TXS-APPROVAL-006 | Approval to a spender with no reputation record | low/low | rep | Only when at least one source is configured. |
| TXS-APPROVAL-007 | Long-lived Permit2 allowance | low/high | calldata | Expiration more than 90 days out, configurable. |
| TXS-APPROVAL-008 | Permission covers everything you hold of this token | medium/high | chain | A limited amount that is at least 90 % of the owner's balance. Silent for well-known applications (below), but not for a Permit2 transfer, where the signature alone moves the tokens. |

### Well-known applications (`internal/security/known`)

A short built-in list of contracts on Ethereum, such as Uniswap, Aave, CoW
Swap, OpenSea, Lido and the main bridges. It never clears a request. For these
contracts only, findings about *not knowing the other side* are lower or
absent:

- unlimited, very large, whole-balance and operator permissions
  (APPROVAL-001, 002, 003, 008), unless a Permit2 allowance lasts for years or
  a signature moves the tokens directly;
- "no reputation record" (APPROVAL-006, INTERACT-003);
- "nothing comes back" and destroyed receipt tokens (VALUE-003, VALUE-001),
  only for the listed pay-in functions and only when the arguments name the
  sender as the beneficiary.

A blocklist entry wins over this list. Contracts that also take tokens through
signed orders whose price TxShield cannot read (1inch, the old 0x contract,
UniswapX) are named in the report but keep every finding. Each address was
checked against its published source code before it was added.

## Interactions and reputation (`internal/security/rules/interaction.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-INTERACT-001 | Interaction with a blocklisted address | critical/high | rep | Any role (target, recipient, parameter, traced call) except spender-only (APPROVAL-005 covers that). |
| TXS-INTERACT-002 | Interaction with a suspicious address | high/medium | rep | |
| TXS-INTERACT-003 | Target contract has no reputation record | low/low | rep | "Requires investigation", not malicious. Not raised for plain transfers. |
| TXS-INTERACT-004 | Unverified contract | medium/medium | chain + source | Call targets, approval spenders, and the implementation behind a proxy. Silent when no registry covers the chain or a lookup failed. |
| TXS-INTERACT-005 | Function call sent to an account without code | medium/high | chain | Wrong address or wrong network. |
| TXS-INTERACT-006 | Execution reaches contracts not named in calldata | info/low | sim (trace) | Lists them. Routers legitimately call pools. |

## Value transfer (`internal/security/rules/value.go`)

These rules need a successful simulation (completeness `full` or `partial`),
and stay silent when the transaction reverts or simulation did not run.

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-VALUE-001 | Unexpected asset leaves the wallet | high/medium | sim | Token not referenced anywhere in calldata (including decoded swap paths, and address-shaped arguments of undecoded calls). Receipt and debt tokens that a well-known lending application destroys do not count. |
| TXS-VALUE-002 | Several different assets leave the wallet | high/medium | sim | 3 or more distinct assets. |
| TXS-VALUE-003 | Assets leave and nothing comes back | high/medium | sim | Skipped for explicit sends (transfer, safeTransferFrom, plain ETH). Low when a known function pays into a well-known lending application or bridge on the sender's own behalf. |
| TXS-VALUE-004 | Native currency sent to a non-payable or unrecognized function | medium/high | calldata | Low confidence for unrecognized functions. |
| TXS-VALUE-005 | Entire token balance leaves the wallet | low/high | sim | Weak alone; a draining signal in combination. |

## Dangerous patterns (`internal/security/rules/pattern.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-PATTERN-001 | Delegatecall execution | high/high | calldata (+trace, chain) | Decoded delegatecalls (Safe `operation=1`, upgrade-and-call). In traces, a delegatecall into an address supplied in the calldata (arbitrary delegatecall) is high/medium; other delegatecalls to non-implementations are low/low. |
| TXS-PATTERN-002 | Off-chain signature permit used | info/high | calldata | Amounts and spenders are judged by approval rules. |
| TXS-PATTERN-003 | Batched execution | info/high | calldata | 2 or more nested calls or router commands. |
| TXS-PATTERN-004 | Ownership change | medium/high | calldata | transfer/accept/renounce, and changes to who controls a Safe multisig. Adding an owner, swapping one, and enabling a module are high. |
| TXS-PATTERN-005 | Proxy upgrade or admin change | high/high | calldata | |
| TXS-PATTERN-006 | Self-destruct during execution | medium/high | sim (trace) | |
| TXS-PATTERN-007 | Flash loan | low/medium | calldata/trace | Aave, Balancer, Uniswap V3 `flash`, ERC-3156, V2 flash swaps. |
| TXS-PATTERN-008 | Token transfer or approval hidden in forwarded calldata | high/medium | calldata | Scans `bytes` arguments and raw ABI words of unknown calls. High confidence when the embedded call moves the sender's tokens. |
| TXS-PATTERN-009 | Extra data after encoded arguments | info/high | calldata | Trailing bytes or non-canonical encoding. |
| TXS-PATTERN-010 | Re-entrant call | info/low | sim (trace) | Callbacks re-enter by design. |

## Simulation (`internal/security/rules/pattern.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-SIM-001 | Transaction is expected to revert | low/high | sim | Revert reason is attacker-controlled and sanitized. Infrastructure failures are never reported as reverts. |

## Signatures (`internal/security/signature`)

These run on `POST /api/v1/signatures/analyze`, together with the approval
rules (a permit is an approval), TXS-INTERACT-001, -002, and -004. A Safe
signature also gets the full analysis of the transaction it approves.

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-SIGN-001 | Signature grants a token permission | low/high | message | EIP-2612, DAI, Permit2, ERC-721 and ERC-1155 permits. The approval rules judge spender and amount. |
| TXS-SIGN-002 | Signature moves tokens directly | medium/high | message | EIP-3009, Permit2 signature transfers. Low with a Permit2 witness (extra terms the receiving contract enforces). |
| TXS-SIGN-003 | Order gives assets away for nothing | critical/high | message | Seaport orders (single and bulk) and CoW Swap orders that pay the signer nothing or next to nothing, for example because the proceeds go to someone else. |
| TXS-SIGN-004 | Blind signature (eth_sign) | critical/high | message | high/medium when the data is readable text. |
| TXS-SIGN-005 | Message cannot be read | medium/high | message | A hash or binary data sent through `personal_sign`. |
| TXS-SIGN-006 | Sign-in message is for a different site | high/high | message + `origin` | EIP-4361 domain compared with the site that asks. Silent without `origin`. |
| TXS-SIGN-007 | Signature is for another network | medium/high | message | The EIP-712 domain names another chain than the wallet's. |
| TXS-SIGN-008 | Message can be shown differently than it is signed | high/high | message | Values that do not fit their type, undeclared or repeated fields, hidden characters. medium/medium when the mismatch is harmless. |
| TXS-SIGN-009 | Unrecognized message that may move assets | medium/medium | message | Heuristic, from type and field names. |

A message TxShield does not recognize, or cannot read, never gets high
confidence, and its verdict says so.

## Engine guarantees (`internal/security/rules/engine.go`)

- Rules run concurrently, each with a timeout (default 2 s).
- A rule that panics, errors, or times out is reported as a report warning and
  lowers assessment confidence. It never aborts the analysis.
- Findings are capped at 100 per rule.
- Rules cannot set another rule's ID on their findings.
- Metadata is validated at startup: unique IDs, and every field required.

## Writing a rule

Implement `interfaces.Rule`:

```go
type myRule struct{}

func (myRule) Metadata() models.RuleMetadata {
    return models.RuleMetadata{ID: "ORG-001", Name: "...", Description: "...",
        Category: models.CategoryInteraction, DefaultSeverity: models.SeverityMedium,
        DefaultConfidence: models.ConfidenceMedium, Mitigation: "...", FalsePositiveNotes: "..."}
}

func (r myRule) Evaluate(ctx context.Context, ac *interfaces.AnalysisContext) ([]models.Finding, error) {
    // Read ac.Decoded, ac.Approvals, ac.Simulation, ac.Contracts, ac.Reputation.
    // Use core.NewFinding(r.Metadata(), subjectKeys...) for consistent fingerprints.
    return nil, nil
}
```

Guidelines: stay silent when required inputs are missing
(`ac.ContractsKnown`, simulation completeness), label inferred findings
`SourceHeuristic`, sanitize attacker-controlled strings, and add both a true
positive and a false-positive scenario to `tests/fixtures/gen`.

## Reputation list format

```json
{
  "name": "team-blocklist",
  "entries": [
    {"chainId": 1, "address": "0x...", "status": "blocked",
     "reason": "drainer reported in incident #12", "labels": ["drainer"], "confidence": "high"}
  ]
}
```

- `status`: `allowed`, `suspicious`, or `blocked`.
- `chainId` 0 or omitted means every chain.
- `confidence` defaults to high.
- Addresses must be valid, and mixed-case addresses must carry a correct
  EIP-55 checksum. **A list with any invalid entry is rejected entirely**,
  because a silently skipped blocklist entry is a security bug.

Resolution when sources disagree:
1. An operator `blocked` wins.
2. Otherwise an operator `allowed` wins over external opinions.
3. Otherwise the most severe status wins.

Overridden records still appear as evidence.

`TXSHIELD_REPUTATION_FEEDS` loads lists over HTTPS and refreshes them every 6
hours. Besides this format it reads a plain JSON array of addresses and a text
file with one address per line. Feeds are third-party opinions: their
`allowed` entries are ignored, and their findings are marked `external`. See
[api.md](api.md) for the settings.
