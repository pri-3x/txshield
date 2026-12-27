# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
contain breaking changes to the API, CLI, and SDK; they are listed under
**Changed**.

The release workflow publishes the section whose heading matches the tag
(`## [0.1.0]` for `v0.1.0`), so keep that heading format.

## [Unreleased]

### Added

- **More wallets** (extension 0.4.1). A website could reach some wallets without
  TxShield noticing. Now covered: wallets that lock `window.ethereum`, wallets
  under a name of their own (OKX, Phantom, Bitget and others), and MetaMask's
  direct line to websites. See [Which wallets](extension/README.md#which-wallets).
- **Requests that are written oddly** are read the way MetaMask reads them, so the
  warning names the danger instead of "could not be checked". Amounts that wallets
  read differently are always shown, with both readings.
- NFT orders of the 0x protocol, listings on Blur's current exchange (which hide
  their prices), private sales for almost nothing, and orders in the name of
  another account.
- All 25 messages of MetaMask's public test page as a permanent test.
- **A public website** ([website/](website)): one page that shows real warnings next to
  the raw requests, how to install the extension, and what it does not catch. It has
  no trackers and loads nothing from other sites. GitHub Pages serves it.
- **The extension asks before it sends anything** (0.4.0). The page that opens
  after the installation says what is sent and who gets it. Until the user agrees,
  no server is contacted and requests to the wallet stop. "Turn off" takes the OK
  back. People who update are asked once.
- [A privacy policy](docs/privacy.md), and the texts and pictures for the Chrome
  Web Store ([extension/store](extension/store/listing.md)).
- **Checks for the scams in use today** ([docs/scams.md](docs/scams.md)), with a
  test scenario for each, next to the honest request it imitates (63 scenarios,
  before 19). Eleven new rules:
  - an account handed to a contract with EIP-7702 (`TXS-APPROVAL-011`), and
    accounts that already pass on whatever arrives (`TXS-INTERACT-008`);
  - address poisoning (`TXS-INTERACT-007`): recipients are compared with addresses
    that were paid before, read from the network's logs;
  - tokens that cannot be sold (`TXS-VALUE-008`, tried in the simulation) and
    tokens with the name of another one (`TXS-INTERACT-009`);
  - contracts that return the money only while they are checked (`TXS-VALUE-007`);
  - permissions for Multicall3 (`TXS-APPROVAL-010`), orders approved by their number
    (`TXS-PATTERN-011`), swaps at any price (`TXS-PATTERN-012`), and absurd fees
    (`TXS-PATTERN-013`);
  - messages that act on a Hyperliquid account (`TXS-SIGN-011`).
- UniswapX orders, Polymarket logins, sign-in texts of a site's own, more
  applications that let someone act for an account, new owners of smart accounts,
  and payouts that go to someone else.
- `authorizationList` on `/analyze`, `/simulate` and `/approvals/analyze`, in the
  SDK, the extension and the dashboard.
- The extension stops a site that offers its own server for Ethereum or Sepolia.
- **Sending away everything you have** now stops the request: plain transfers of
  at least 90 % of a token or of the ETH, and an NFT sent to a personal account
  (`TXS-VALUE-005`, which scored 8 before).
- **Trades that give far more than they get** (`TXS-VALUE-006`): compared at
  market prices, which are read from Uniswap pools through the same RPC endpoint.
- **Orders that pay far less than they should** (`TXS-SIGN-010`), and orders of
  1inch, 0x and Blur next to Seaport and CoW Swap.
- **Permission to act for your account** (`TXS-APPROVAL-009`): the operators and
  managers of Morpho, Compound and Uniswap v4, borrowing in your name on Aave,
  ERC-7710 delegations, and CryptoPunks offered for next to nothing.
- **Calls that someone else sends for you** (`MetaTransaction`, ERC-2771,
  ERC-4337) are simulated and judged like your own transaction. The new values of
  `signature.kind` are `account_permission` and `relayed_transaction`.
- A permission to take a single NFT (`TXS-APPROVAL-008`), and `approve` without an
  amount.
- **A permission for everything the wallet holds** (`TXS-APPROVAL-008`): an
  approval or signed permit for at least 90 % of the owner's balance. Before,
  it scored 7 to 11.
- **A built-in list of well-known applications** on Ethereum (Uniswap, Aave,
  CoW Swap, OpenSea, Lido, bridges). Ordinary use of them no longer scores like
  a request from a stranger. It never clears a request.
- Reports name these applications (`spenderName`, `toName`) and give the token
  symbol, decimals and balance with each permission.
- CoW Swap orders and `increaseApproval` are understood.
- The popup says when the page in front was open before the extension was, and
  offers to reload it.
- **An approval of at least a token's total supply** counts as unlimited
  (`TXS-APPROVAL-002`). Before, 2^64-1 base units of USDC, 18 trillion USDC, scored
  0 because it is not the exact maximum.
- The hosting setups use ScamSniffer's list of scam addresses, and the server
  waits up to 3 seconds for its lists before it starts to answer.
- **A ready-made extension for testers** (`npm run package -- --server <url>`)
  that connects to one server without any setup, and [a guide](docs/try-it.md)
  for people who want to try it.
- The extension says to wait when a network asked for too many anonymous tokens,
  instead of saying that the server refused a key.
- **Signature checks** (`POST /api/v1/signatures/analyze`, SDK
  `analyzeSignature`): says what an EIP-712 or plain message would allow.
  Understands Permit (EIP-2612, DAI, NFT), Permit2, EIP-3009 transfers, Seaport
  orders, Safe transactions and sign-in messages (EIP-4361), and flags unknown
  or unreadable data. Nine new rules (`TXS-SIGN-001` to `-009`). Never stored.
- **Batches**: `calls` on `/analyze` and `/simulate` for EIP-5792
  `wallet_sendCalls`, simulated in order as one transaction. The decoder reads
  smart-account batches, Safe `multiSend`, and Safe owner, module and guard
  changes.
- **Blocklist feeds** (`TXSHIELD_REPUTATION_FEEDS`): downloaded over HTTPS and
  refreshed every 6 hours. A feed can warn about an address, never clear one.
- **Source-code lookup** (`TXSHIELD_SOURCE_VERIFICATION`): Sourcify and
  Etherscan, off by default. Makes `TXS-INTERACT-004` active.
- **Shared rate limits**: with Redis configured, all replicas count together,
  and fall back to their own counters when Redis is unreachable.
- **`TXSHIELD_BLOCK_CACHE`** (default 1 s): reuses the latest block number
  between requests, saving one RPC round trip.
- **Extension**: checks signatures, batches and permission requests, not only
  transactions; works in embedded frames; stops with a warning when something
  cannot be checked; opens the full report in the dashboard. New end-to-end
  test in a real browser (`npm run test:e2e`).
- **Dashboard**: signature scanner and report, batches, links from the
  extension that never reach a server log.
- **`rpc-simulate` simulator** (`TXSHIELD_SIMULATOR=rpc-simulate`): one
  `eth_simulateV1` round trip with native transfer tracing, plus one for the
  sender's token balance diffs; falls back to `rpc-trace`. Works with public
  endpoints that do not offer `debug_*` methods (for example Sepolia's public
  RPC).
- **Anonymous install tokens** (`TXSHIELD_INSTALL_TOKENS`, `POST
  /api/v1/install`) for the browser extension: stateless HMAC tokens, limited
  to analyze/signatures/decode/info, rate limited per token, never persisted.
- **Latency visibility**: `Server-Timing` header and
  `txshield_analysis_stage_duration_seconds{stage}`.
- **Extension**: fetches and stores an install token automatically (replaced
  once if the server rejects it), sends `persist: false`, 8 s timeout (was
  25 s).

### Changed

- The extension's short notice says what leaves the wallet and who gets it,
  instead of "No significant risks detected".
- Fewer false alarms: Hyperliquid's messages, withdrawing from and repaying
  Aave, bridging with Relay and others, Uniswap v4 sales, and smart accounts
  (EIP-7702).
- **TxShield on Railway's free plan** (`deploy/railway/`): a guide and a script
  that prints the settings. For hosts like it, the server can create its own
  tables (`TXSHIELD_DB_MIGRATE`), take the client address from a named header
  (`TXSHIELD_CLIENT_IP_HEADER`) and serve no metrics
  (`TXSHIELD_METRICS_PATH=off`).
- **Putting TxShield online** (`deploy/oracle/`): `setup.sh` runs once from
  start to finish, without logging in again or finding a node first. The server
  uses the fast simulator (Anvil takes longer than the extension waits), checks
  Ethereum as well as Sepolia, allows the dashboard more than one request per
  second, and can accept extensions without a key. CI builds and checks the
  whole stack on ARM.
- Extension: new design in the dashboard's style. The toolbar button now opens
  a small popup (is the server answering, which networks, from which risk to
  warn) instead of the whole settings page, and the extension has an icon. In
  the warning, the buttons stay in view however long it is.
- **Dashboard redesigned**: a dark glass theme, a one-sentence verdict with the
  score as a ring, what leaves the wallet, what comes back and what can be taken
  later, and a list of every check with its outcome. There is no light theme.
- Simulation now runs in parallel with reputation and contract lookups for
  the addresses named in calldata; token symbol lookups run in parallel and are
  cached; contract inspection reads proxy slots in parallel and caches token
  standards by code hash and implementation. Sepolia, public RPC: whole
  analysis 2.6-2.8 s on a new block before, 0.73-0.89 s after.

### Fixed

- **Fewer wrong warnings.** 134 recent transactions from six networks were run
  through the old and the new version: 39 are stopped instead of 73. A contract
  without published source code stops a request only when it gets something
  (money, tokens, a permission); fees below 0.0001 ETH and transfers of 0 tokens
  are no loss; an approval among the steps of a swap concerns the router's own
  tokens; OpenSea's bulk listings are recognized.
- A new installation that got many requests at once asked for a token for each of
  them and was turned away. It asks for one.
- A permission to act for the account was shown as "Nothing new" under "Can be
  taken later" in the dashboard, and the extension's short notice could say that
  nothing leaves the wallet. Both now name it.
- Contracts could tell a simulation from a real block, because fees, fee recipient
  and random value were zero (`rpc-simulate`).
- A payment could hide behind calls that look like plain transfers when the
  contract kept the money, and the payout of a Uniswap position could go to
  someone else, both without "nothing comes back" (`TXS-VALUE-003`).
- `setOwner` and `grantRole` count as an ownership change (`TXS-PATTERN-004`).
- Extension: a transaction the server could not simulate, for example on a
  network it has no RPC endpoint for, was let through with "No significant
  risks detected" when its score was low. So was a signed token permission whose
  addresses could not be looked up. The extension now stops, says what could not
  be checked, and does not show the low score.
- Dashboard: the report of such a request said "No significant risks detected"
  with a low score, and that nothing new could be taken later. It now says that
  the request could not be fully checked and why, without a score, and the
  history lists it as unchecked.
- Extension: **Test connection** failed on a server that uses install tokens,
  although checks worked.
- Extension: a website could replace the font of the warning with its own, for
  example one with swapped letters, or hide the warning with its own styles.
  The warning now uses system fonts only, and page styles do not reach it.
- Sending ETH on a chain that logs native transfers (EIP-7708, such as Sepolia)
  was reported as an unknown token leaving the wallet by the `anvil` and
  `rpc-trace` simulators, so a harmless send scored 34. With `rpc-simulate`,
  nodes that log a transfer twice made the amount count double.
- A signed permission for a token contract that does not exist on the chain
  skipped the approval rules, so an unlimited permit to a blocklisted spender
  scored 8. A signature can be used later, so it is now judged as if the
  contract exists, and the report says that it does not.
- Dashboard: "Blocklisted address: Nothing found" was shown for a request that
  gives a blocklisted address a permission. The row is now flagged too.
- With sender storage off, the sender's address could still be stored as the
  target of a transaction to oneself. It is now left out.
- Addresses that only appear in the simulation (asset senders and recipients,
  moved tokens, spenders of simulated approvals) are now checked against
  reputation lists. A drainer forwarding funds to a blocklisted collection
  wallet held in its storage was previously not flagged.
- A panic in the simulation, lookup, or token-metadata goroutines no longer
  crashes the server; the report degrades instead.
- Extension warning no longer labels every target a "contract": it says
  "to 0x…" for plain transfers, "calls 0x…" for function calls (noting an
  address with no code), and "creates a contract" for deployments.

### Security

- **The extension's warning could be hidden, covered or rewritten by the page.**
  It is now a modal dialog in the browser's top layer, counts only real clicks
  after it has been in plain view, handles one request at a time, and rejects
  when the page removes or keeps covering it.

## [0.1.0] - Unreleased

First public release.

### Added

- **Decoder**: offline calldata decoding for ERC-20/721/1155, Permit and
  Permit2, Uniswap V2/V3 and Universal Router, Multicall/Multicall3, Safe,
  proxy upgrades, flash loans, nested calls, and user-supplied ABIs; trailing
  data and non-canonical encoding warnings.
- **Security engine**: 29 rules across approvals, interactions, value transfer,
  dangerous patterns, and simulation results, with panic and timeout
  isolation; reputation from JSON lists and Postgres with an operator-first
  resolution policy; 0-100 risk scoring with confidence, deduplication, and
  per-finding contributions. Reports never call a transaction "safe".
- **Simulation**: Anvil fork worker pool (per-job re-fork, impersonation, call
  traces, events, balance diffs) and an `rpc-trace` fallback.
- **RPC client**: read-only method allowlist, retries with jitter, circuit
  breaker, response size caps, URL redaction; SSRF guard for opt-in
  caller-supplied endpoints.
- **REST API** with OpenAPI 3.1: analyze, simulate, approvals, decode,
  transaction lookup, address inspector, history, stats, health, metrics.
  Optional API keys, per-client rate limiting, CORS allowlist.
- **Persistence** (optional) with privacy defaults: sender and calldata are
  not stored unless enabled; retention purge.
- **CLI** `txshield`: `serve`, `analyze`, `simulate`, `approval-check`,
  `decode`, `healthcheck`.
- **TypeScript SDK** `@txshield/sdk`: types generated from OpenAPI,
  client-side validation, timeouts, retries, ESM and CommonJS builds.
- **Dashboard** (Next.js): an analyst console with overview, scanner,
  security report (summary bar, score breakdown, findings table with
  evidence, balance diff, asset transfers, call trace), history and address
  inspector; header search by tx hash, address or analysis ID; strict nonce
  CSP; optional HTTP Basic auth.
- **Token display metadata**: simulated token assets carry the symbol and
  decimals their contracts report (sanitized, at most 16 tokens per report),
  labelled unverified and never used by the security rules.
- **Browser extension** (prototype, Manifest V3): checks
  `eth_sendTransaction` before the wallet opens and shows a plain-language
  warning; Reject is the default.
- **Single-VM deployment** (`deploy/oracle/`): Caddy with automatic HTTPS,
  generated secrets, firewall setup; written for Oracle Cloud Always Free.
- **Deployment**: Docker images (API with pinned, checksum-verified Anvil;
  distroless dashboard), Docker Compose stack, CI, and a release workflow
  that publishes binaries with checksums and provenance, and multi-arch
  images with SBOM and provenance.
- **Docs**: architecture, threat model, decoder, simulation, rules, scoring,
  API, and [benchmarks with methodology](docs/benchmarks.md).

### Security

Fixed before release, from an independent review (details in the
[threat model](docs/threat-model.md), T17-T28):

- ABI decoding could be made to allocate gigabytes from a few KiB of calldata
  (aliased array offsets). Decoding now has an element budget.
- RPC endpoint URLs, which usually carry API keys, could reach server logs on
  timeouts and cancellations. All error paths are now redacted.
- The dashboard let anyone who could reach it use its API key. It now
  supports HTTP Basic auth on every request, including server actions.
- Anvil no longer receives the provider URL in its process arguments (fork
  relay), picks its own port, runs with CORS disabled, and crashed workers
  are restarted rather than reused.
- Health checks are cached so unauthenticated probes cannot drive upstream
  RPC calls; approvals requests read at most 20 current allowances; caller gas
  is capped; rate limiting runs before authentication and groups IPv6 by /64.
- Analyses built from caller-supplied RPC endpoints are not stored; stored
  calldata hashes are keyed when calldata storage is off; more non-routable
  IPv6 ranges are rejected by the SSRF guard.
- The server listens on 127.0.0.1 by default.

### Fixed

- The "assets leave and nothing comes back" finding listed the ETH sent with
  the call twice (once as the call's value, once as the simulated transfer).

[0.1.0]: https://github.com/pri-3x/txshield/releases/tag/v0.1.0
