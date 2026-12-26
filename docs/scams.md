# Scams and the checks that catch them

The tricks that empty wallets today, how each one works, and what TxShield does
about it. Every name in the last column is a scenario in
`tests/fixtures/scenarios` that runs with the tests; a test
(`TestScamsDocumented`) fails when a scam is missing here. Written in December
2026; the numbers come from the sources at the end.

## A signature that costs nothing

| Trick | How it works | Check | Scenario |
|---|---|---|---|
| Signed permission | A "claim" asks for a message. It is a permit, and the thief takes the tokens later | APPROVAL-001, -004, -008 | `scam-sign-permit`, `scam-sign-permit2-batch` |
| Signed transfer | A message that sends USDC by itself | SIGN-002 | `scam-sign-usdc-transfer` |
| Order that pays the thief | A real marketplace order, but the price goes to someone else | SIGN-003, SIGN-010 | `scam-sign-nft-listing`, `scam-sign-uniswapx-order`, `scam-sign-cow-order` |
| Bare hash | It can stand for a transaction, an order, or the whole account | SIGN-004, SIGN-005 | `scam-sign-hash` |
| Exchange account | Hyperliquid carries out signed messages: withdraw, trade, hand over the account | SIGN-011 | `scam-sign-hyperliquid-withdrawal`, `scam-sign-hyperliquid-takeover` |
| Login for another site | A copied page passes on the real site's login, and the thief is logged in | SIGN-006 | `scam-sign-login-for-another-site`, `scam-sign-old-login-for-another-site`, `scam-sign-polymarket-login` |

## A permission that is used later

| Trick | How it works | Check | Scenario |
|---|---|---|---|
| Account hand-over (EIP-7702) | One authorization puts a contract's code into the account | APPROVAL-011 | `scam-account-delegation` |
| Several approvals in one click | `wallet_sendCalls` hides them in a batch | APPROVAL-001, -003, -004 | `scam-approvals-in-one-batch` |
| Approval for Multicall3 | Anyone can make that contract spend it | APPROVAL-010 | `scam-permission-for-multicall3` |
| Same power, other name | `hope`, `setRelayerApproval`, `setAccountOperator` | APPROVAL-009 | `scam-maker-hope`, `scam-balancer-relayer`, `scam-euler-operator` |
| New owner of a smart account | A call of the account to itself adds the thief | PATTERN-004 | `scam-smart-account-new-owner` |
| Code swapped inside a Safe | Looks like `transfer()`, but replaces the Safe's code (Bybit) | PATTERN-001 | `scam-safe-replaced-code` |
| Order by its number | An order is approved on-chain, and only a number is shown | PATTERN-011 | `scam-hidden-cow-order` |

## A transaction that is not what it seems

| Trick | How it works | Check | Scenario |
|---|---|---|---|
| Simulation spoofing | The contract returns the money while it is being checked, and keeps it afterwards | VALUE-007, and simulations that look real | `scam-simulation-spoofing` |
| "Security update" | A function with a reassuring name takes the ETH | VALUE-003, VALUE-004 | `scam-security-update` |
| Send everything | A plain transfer of the whole balance, sold as a verification | VALUE-005 | `scam-whole-balance-transfer`, `scam-prediction-shares-sent-in-bulk` |
| Payout to the thief | A deposit is withdrawn to another address; the wallet shows that nothing leaves | VALUE-003 | `scam-withdrawal-to-thief` |
| Fake trading bot | The victim deploys and funds it; `start()` pays its author | VALUE-003 | `scam-fake-trading-bot` |
| Honeypot | A token that can be bought but not sold | VALUE-008 | `scam-honeypot-token` |
| Counterfeit token | A worthless token called USDT | INTERACT-009 | `scam-counterfeit-usdt` |
| Any price | A swap without a lowest price, emptied by others on the way | PATTERN-012 | `scam-swap-at-any-price` |
| Gas-burning airdrop | A token that makes its victim pay for the maker's work | PATTERN-013 | `scam-gas-burning-airdrop` |

## The wrong address

| Trick | How it works | Check | Scenario |
|---|---|---|---|
| Address poisoning | A look-alike address is planted in the history and copied by mistake | INTERACT-007 | `scam-address-poisoning` |
| Sweeper | The receiving account is stolen and passes everything on | INTERACT-008 | `scam-stolen-account-passes-money-on` |
| Own account taken over | The sender's account runs a thief's code | INTERACT-008 | `scam-own-account-taken-over` |

The extension also stops a site that wants to replace the wallet's connection to
Ethereum with its own server, which could then show wrong balances.

## What TxShield cannot see

- **A recovery phrase typed into a page.** No request reaches the wallet, so there
  is nothing to check. Never type it anywhere.
- **Money sent on purpose**, such as fake investments and romance scams. It is an
  ordinary payment.
- **A stolen key, a hacked exchange, or a wallet that is itself malicious.**
- **A site session that was already stolen**, where the site acts without asking
  the wallet.
- **Approvals from the past.** They can be used at any time, without a request.
- **Requests that do not come from a website**, when only the extension is used:
  what is sent from inside the wallet does not pass through it.
- **Contracts that change later.** A token can be sold today and blocked tomorrow.

## Sources

- Volumes: [Scam Sniffer reports](https://drops.scamsniffer.io/category/reports/)
- EIP-7702: [EIP-7702 Phishing Attack](https://arxiv.org/abs/2512.12174)
- Address poisoning: [Bitquery](https://bitquery.io/investigations/address-poisoning-ethereum),
  [Blockaid](https://blockaid.io/blog/address-poisoning-the-growing-threat-draining-millions-from-crypto-users),
  [campaign 2025-2026](https://avoid.net/mass-address-poisoning-campaign-ethereum-2025-2026)
- Simulation spoofing: [DeFiHackLabs](https://defihacklabs.substack.com/p/transaction-simulation-spoofing-a)
- Drainers: [Check Point on Inferno Drainer](https://research.checkpoint.com/2025/inferno-drainer-reloaded-deep-dive-into-the-return-of-the-most-sophisticated-crypto-drainer/)
- Multicall3: [Quadriga Initiative](https://www.quadrigainitiative.com/hackfraudscam/bnbtokendrainaftergrantingmulticall3contractapproval.php)
- Hyperliquid: [The Block](https://www.theblock.co/news/regulation/2026-08-13-google-ad-phishing-scam-drains-550000-from-hyperliquid-user-security-specialist-says-411755)
- Polymarket: [DeFi Prime](https://defiprime.com/polymarket-debugbear-frontend-drain.html)
- Honeypots: [Hacken](https://hacken.io/discover/honeypot-scam/)
