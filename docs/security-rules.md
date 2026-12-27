# Security Rules

TxShield ships 53 rules: 42 judge transactions and 11 judge messages a wallet
is asked to sign. Each has a stable ID, default severity and confidence,
mitigation, and documented false positives. Those strings live in code
(`Metadata()` of each rule) and are returned in every finding. This page is
the overview. A test (`TestRuleCatalogDocumented`) fails if a rule is missing
here.

Detection is **not exhaustive**. Rules flag patterns and evidence; they do not
prove malice, and the absence of findings does not prove safety.
[Scams and the checks that catch them](scams.md) lists the tricks in use today,
what stops each one, and what TxShield cannot see.

Columns: **Sev/Conf** is default severity / confidence. **Needs** lists the
inputs a rule requires: `calldata` (always available), `chain` (RPC contract
facts), `rep` (reputation sources), `source` (source-code verification),
`sim` (simulation), `price` (market prices, below), `message` (the signing
request itself).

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
| TXS-APPROVAL-008 | Permission covers everything you hold of this token | medium/high | chain | A limited amount that is at least 90 % of the owner's balance, or a single NFT. Silent for well-known applications (below), but not for a Permit2 transfer, where the signature alone moves the tokens. |
| TXS-APPROVAL-009 | Lets someone else act for your account | medium/high | calldata or message | The operators, managers, relayers and delegates of Morpho, Compound, Uniswap v4, Aave, Balancer, Euler, Curve, Sky (Maker) and ERC-777, and the signed versions of Morpho, Compound, Aave and ERC-7710. High when it goes to a personal account, low for the helper contracts on the list below. Also CryptoPunks offered for less than 0.01 ETH. |
| TXS-APPROVAL-010 | Permission that anyone can use | high/high | calldata or message | The spender is Multicall or Multicall3, which carries out any call for anyone. |
| TXS-APPROVAL-011 | Hands your account to a contract | high/high | `authorizationList` | EIP-7702. Takes effect even when the transaction itself fails. Critical for contracts that thieves are known to use, low for the account contracts of well-known wallets. Ending an authorization is not reported. |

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
signed orders (1inch, the old 0x contract, UniswapX, CoW Swap) are named in the report but
keep every finding. Each address was
checked against its published source code before it was added.

## Interactions and reputation (`internal/security/rules/interaction.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-INTERACT-001 | Interaction with a blocklisted address | critical/high | rep | Any role (target, recipient, parameter, traced call) except spender-only (APPROVAL-005 covers that). |
| TXS-INTERACT-002 | Interaction with a suspicious address | high/medium | rep | |
| TXS-INTERACT-003 | Target contract has no reputation record | low/low | rep | "Requires investigation", not malicious. Not raised for plain transfers. |
| TXS-INTERACT-004 | Unverified contract | medium/medium | chain + source | Call targets, approval spenders, and the implementation behind a proxy. Low when the simulation shows that the call takes nothing: no payment beyond a tiny fee (0.0001 ETH), nothing else leaves the wallet, nobody gets a permission. Silent when no registry covers the chain or a lookup failed. |
| TXS-INTERACT-005 | Function call sent to an account without code | medium/high | chain | Wrong address or wrong network. |
| TXS-INTERACT-006 | Execution reaches contracts not named in calldata | info/low | sim (trace) | Lists them. Routers legitimately call pools. |
| TXS-INTERACT-007 | Address imitates one you know | critical/high | calldata + chain | The first and last three characters agree with the sender's own address, a listed application or token, or an address that the sender paid recently (address poisoning). See below. |
| TXS-INTERACT-008 | Account passes on whatever arrives | high/medium | chain + sim | A personal account that runs a contract's code (EIP-7702) and sends the payment on in the simulation. Critical when the sender's own account runs code that thieves use. Exchanges collect some deposits this way. |
| TXS-INTERACT-009 | Token pretends to be another one | high/high | sim or message + chain | A token that comes in has the name of a well-known one, also when written with look-alike letters, but another address. Only on Ethereum. |

### Earlier payments

For a plain payment, INTERACT-007 reads whom the sender sent tokens to before,
from the transfer logs of the token being sent and of USDC and USDT. It asks the
network's RPC endpoint for a week of blocks, or for a day when the endpoint
refuses more. `payment-history` in `enabledChecks` says that this worked; a
warning says that it did not. Payments of zero do not count, because anyone can
put those into someone else's history. Earlier payments in ETH leave no log, so
they are not known.

## Value transfer (`internal/security/rules/value.go`)

These rules need a successful simulation (completeness `full` or `partial`),
and stay silent when the transaction reverts or simulation did not run.

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-VALUE-001 | Unexpected asset leaves the wallet | high/medium | sim | Token not referenced anywhere in calldata (including decoded swap paths, and address-shaped arguments of undecoded calls). Receipt and debt tokens that a well-known lending application destroys do not count. |
| TXS-VALUE-002 | Several different assets leave the wallet | high/medium | sim | 3 or more distinct assets. |
| TXS-VALUE-003 | Assets leave and nothing comes back | high/medium | sim | Skipped for explicit sends (transfer, safeTransferFrom, plain ETH), unless the target keeps the payment for itself. Low below 0.0001 ETH, and when a known function pays into a well-known lending application or bridge on the sender's own behalf. Also when the payout of a Uniswap position goes to someone else, and (medium/high) when a contract pays a personal account and the sender gets nothing, as when a deposit is withdrawn to a thief. |
| TXS-VALUE-004 | Native currency sent to a non-payable or unrecognized function | medium/high | calldata | Low confidence for unrecognized functions, and low severity below 0.0001 ETH. |
| TXS-VALUE-005 | Entire balance leaves the wallet | low/high | sim | Medium when plain transfers send at least 90 % of a token or of the ETH, or an NFT to a personal account. Low when an application uses the balance (selling everything), or when it is worth less than 0.001 ETH. |
| TXS-VALUE-006 | You give far more than you get | high/medium | sim + price | What comes back is worth less than half of what is given. Confidence is high below a tenth. Silent below 0.01 ETH, and when anything received has no known price. |
| TXS-VALUE-007 | Your money only comes back if the contract wants it to | high/medium | sim | At least 0.01 ETH goes in, at least 90 % comes straight back, and nothing else happens. Contracts do this only while they are checked. |
| TXS-VALUE-008 | Token can be bought but not sold | high/high | sim (`rpc-simulate`) | After the purchase, the simulation sends the token back to the market one minute later. The token refuses, or keeps at least half. |

### Market prices (`internal/evm/prices.go`)

VALUE-005, VALUE-006 and SIGN-010 compare amounts at market prices. These are
read from Uniswap V2 and V3 pools at the block of the analysis, in one call to
the same RPC endpoint; no price service is asked. Only on Ethereum, for up to 8
tokens, and only from pools that hold at least 5 ETH. A holding never counts for
more than its pool could pay. A price can add a finding, never remove one, and
a token without a price is never guessed.

## Dangerous patterns (`internal/security/rules/pattern.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-PATTERN-001 | Delegatecall execution | high/high | calldata (+trace, chain) | Decoded delegatecalls (Safe `operation=1`, upgrade-and-call). In traces, a delegatecall into an address supplied in the calldata (arbitrary delegatecall) is high/medium; other delegatecalls to non-implementations are low/low. |
| TXS-PATTERN-002 | Off-chain signature permit used | info/high | calldata | Amounts and spenders are judged by approval rules. |
| TXS-PATTERN-003 | Batched execution | info/high | calldata | 2 or more nested calls or router commands. |
| TXS-PATTERN-004 | Ownership change | medium/high | calldata | transfer/accept/renounce, `setOwner`, `grantRole`, the owner of an ENS name, and changes to who controls a Safe multisig. Adding an owner, swapping one, and enabling a module are high, for a Safe and for ERC-4337 and ERC-7579 accounts. An unknown call of an account to itself is medium. |
| TXS-PATTERN-005 | Proxy upgrade or admin change | high/high | calldata | |
| TXS-PATTERN-006 | Self-destruct during execution | medium/high | sim (trace) | |
| TXS-PATTERN-007 | Flash loan | low/medium | calldata/trace | Aave, Balancer, Uniswap V3 `flash`, ERC-3156, V2 flash swaps. |
| TXS-PATTERN-008 | Token transfer or approval hidden in forwarded calldata | high/medium | calldata | Scans `bytes` arguments and raw ABI words of unknown calls. High confidence when the embedded call moves the sender's tokens. Low when the simulation went through and the call (`approve`, `transfer`, `setApprovalForAll`) can only concern the contract's own tokens, as in the steps of a swap. |
| TXS-PATTERN-009 | Extra data after encoded arguments | info/high | calldata | Trailing bytes or non-canonical encoding. |
| TXS-PATTERN-010 | Re-entrant call | info/low | sim (trace) | Callbacks re-enter by design. |
| TXS-PATTERN-011 | Approves an order or transaction ahead of time | medium/high | calldata | `setPreSignature` (CoW Swap), `approveHash` (Safe) and `validate` (Seaport). Critical when a Seaport order pays the sender nothing. |
| TXS-PATTERN-012 | Swap accepts any price | medium/high | calldata (+ price) | Uniswap swaps with a minimum of 0 and no limit later in the transaction. Silent when what is paid is known to be worth less than 0.01 ETH. |
| TXS-PATTERN-013 | Costs far more in fees than it should | medium/high | sim | An approval or transfer that uses more than 500,000 gas, or a priority fee above 500 gwei that adds up to more than 0.01 ETH. An old-style gas price counts as a priority fee, because wallets treat it like one. |

## Simulation (`internal/security/rules/pattern.go`)

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-SIM-001 | Transaction is expected to revert | low/high | sim | Revert reason is attacker-controlled and sanitized. Infrastructure failures are never reported as reverts. |

## Signatures (`internal/security/signature`)

These run on `POST /api/v1/signatures/analyze`, together with the approval
rules (a permit is an approval), TXS-INTERACT-001, -002, -004, -007 and -009. A Safe
signature also gets the full analysis of the transaction it approves. So does a
message that has someone else send a call for the signer (`MetaTransaction`,
ERC-2771 `ForwardRequest`, ERC-4337 user operations): what that call does is
simulated and judged as if the signer sent it.

| ID | Name | Sev/Conf | Needs | Notes |
|---|---|---|---|---|
| TXS-SIGN-001 | Signature grants a token permission | low/high | message | EIP-2612, DAI, Permit2, ERC-721 and ERC-1155 permits. The approval rules judge spender and amount. |
| TXS-SIGN-002 | Signature moves tokens directly | medium/high | message | EIP-3009, Permit2 signature transfers. Low with a Permit2 witness (extra terms), if the receiving contract is well known or has published its source code, so that it can be expected to enforce them. |
| TXS-SIGN-003 | Order gives assets away for nothing | critical/high | message | Orders of Seaport (single and bulk), CoW Swap, UniswapX, 1inch, 0x and Blur that pay the signer nothing or next to nothing, for example because the proceeds go to someone else. Medium when an unknown contract receives them and may pass them on, and when the order is in the name of another account, which may be a smart account of the signer. |
| TXS-SIGN-004 | Blind signature (eth_sign) | critical/high | message | high/medium when the data is readable text. |
| TXS-SIGN-005 | Message cannot be read | medium/high | message | A hash or binary data sent through `personal_sign`, or a call that someone else sends for the signer and that could not be read or simulated. |
| TXS-SIGN-006 | Sign-in message is for a different site | high/high | message + `origin` | EIP-4361 domain, and Polymarket's login, compared with the site that asks. Medium for a sign-in text of a site's own that names another site. Silent without `origin`. |
| TXS-SIGN-007 | Signature is for another network | medium/high | message | The EIP-712 domain names another chain than the wallet's. |
| TXS-SIGN-008 | Message can be shown differently than it is signed | high/high | message | Values that do not fit their type, undeclared or repeated fields, hidden characters. medium/medium when the mismatch is harmless. |
| TXS-SIGN-009 | Unrecognized message that may move assets | medium/medium | message | Heuristic, from type and field names. |
| TXS-SIGN-010 | Order pays you far less than it should | high/high | message (+ price) | Most of the price goes to others, or the order pays less than half of the market value. Medium for an NFT sold for less than 0.00001 ETH, or for less than 0.01 ETH to a buyer that the order names, and for a bid that uses at least 90 % of a token balance. |
| TXS-SIGN-011 | Message acts on your account at an exchange | medium/high | message (+ `origin`) | Hyperliquid: sending, withdrawing, a trading key for someone else, and (critical) handing the account over. Low when the exchange's own site asks, except for the last one. Blur: listings and bids, whose prices are only in the message as a hash; low on Blur's own site or when the site is not known. |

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
