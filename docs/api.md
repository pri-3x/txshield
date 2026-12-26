# TxShield HTTP API

The machine-readable contract is the OpenAPI 3.1 document, served at
`GET /api/v1/openapi.json` (source: [`internal/api/openapi.json`](../internal/api/openapi.json)).
It is generated from the Go types the handlers use, and CI fails if it drifts
from the code or if any route is undocumented. The TypeScript SDK's types are
generated from the same document ([`sdk/typescript`](../sdk/typescript/README.md)).
This page is the guide.

TxShield never signs or broadcasts transactions, and never labels a
transaction or message safe.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/analyze` | Full analysis: decode, reputation, contract facts, simulation, rules, risk report |
| POST | `/api/v1/simulate` | Simulation only |
| POST | `/api/v1/signatures/analyze` | What signing a message would allow: EIP-712 typed data and plain messages; nothing stored |
| POST | `/api/v1/decode` | Offline calldata decoding (`data`, optional `to`, `value`, `abi`); nothing stored |
| GET | `/api/v1/transactions/{hash}?chainId=` | Fetch a transaction from the configured RPC in `/analyze` request form; mined transactions replay on their parent block (approximation: earlier transactions in that block are not re-applied) |
| POST | `/api/v1/approvals/analyze` | Permissions a transaction grants, the permission currently in force on-chain, approval findings scored on their own |
| GET | `/api/v1/address/{address}?chainId=` | Contract facts, reputation (resolved status and every record), stored analyses involving the address |
| GET | `/api/v1/analyses` | Stored analyses, newest first (`limit`, `offset`, `chainId`, `minScore`, `address`, `since`) |
| GET | `/api/v1/analyses/{id}` | One stored report |
| GET | `/api/v1/stats` | Totals, high-risk count, by category, by chain |
| GET | `/api/v1/info` | Configured chains, simulator, rule count, reputation and source-code registries |
| POST | `/api/v1/install` | Anonymous install token for the browser extension (only with `TXSHIELD_INSTALL_TOKENS=true`) |
| GET | `/api/v1/openapi.json` | OpenAPI document |
| GET | `/health`, `/livez`, `/metrics` | Readiness with dependency checks, liveness, Prometheus |

## Example

```bash
curl -s localhost:8080/api/v1/analyze -H 'Content-Type: application/json' -d '{
  "chainId": 11155111,
  "from": "0x1111111111111111111111111111111111111111",
  "to":   "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "value": "0",
  "data": "0x095ea7b3000000000000000000000000dead000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
}'
```

Request fields: `chainId`, `from` (required); `to` (omit for contract
creation); or `calls` for a batch (below); `value`, `gas`, `gasPrice` | (`maxFeePerGas`, `maxPriorityFeePerGas`)
as decimal strings, JSON numbers, or 0x-hex; `data` as 0x-hex; `block`
(`latest`, `safe`, `finalized`, number, or hash); `abi` (JSON ABI of the
target); `simulate` (default true for `/analyze`, false for
`/approvals/analyze`); `persist` (default true); `rpcUrl` (only if the operator
allows it, see below). Unknown fields are rejected, because a typo in a fee
field must not be silently ignored.

Key response fields of `/analyze`:

- `risk.score` (0-100), `risk.category`, `risk.confidence`
- `risk.contributions`: how each finding moved the score
- `verdict`: never "safe"
- `findings[]`: each carries `severity`, `confidence`, `source` (`fact` |
  `heuristic` | `external`), `evidence`, `mitigation`, `falsePositiveNotes`
- `approvals[]`, `simulation`, `balanceChanges`, `recommendations`,
  `enabledChecks`
- `warnings`: what was not checked and why

### Batches

A wallet can send several calls as one request (EIP-5792 `wallet_sendCalls`).
Pass them as `calls` instead of `to`, `value` and `data` (at most 100):

```json
{"chainId": 1, "from": "0x…", "calls": [
  {"to": "0x…", "data": "0x095ea7b3…"},
  {"to": "0x…", "value": "10000000000000000"}
]}
```

The calls are simulated in order, all or nothing, as if the wallet made them
itself. `transaction.batchSize` is the number of calls, `transaction.value` the
total, and every rule applies to each call.

### Account hand-over (EIP-7702)

`authorizationList` names the contracts whose code the sender's account would
run from now on, as in `eth_sendTransaction` (at most 16; it needs `to`):

```json
{"chainId": 1, "from": "0x…", "to": "0x…", "authorizationList": [
  {"address": "0x…", "chainId": "1"}
]}
```

`chainId` 0 means every network; without it, the network of the transaction
counts. The simulation runs with that code in place. Only pass authorizations
that the sender signs. `GET /transactions/{hash}` leaves out those of other
accounts, and says so.

## Signatures

Signing a message costs no gas and shows no balance change, yet it can hand
over tokens. `POST /api/v1/signatures/analyze` says what a signature allows:

```bash
curl -s localhost:8080/api/v1/signatures/analyze -H 'Content-Type: application/json' -d '{
  "chainId": 1,
  "from": "0x1111111111111111111111111111111111111111",
  "method": "personal_sign",
  "message": "app.example.org wants you to sign in with your Ethereum account:\n0x1111111111111111111111111111111111111111\n\nURI: https://app.example.org\nVersion: 1\nChain ID: 1\nNonce: 8f3k2l1m\nIssued At: 2026-12-22T10:00:00Z",
  "origin": "https://other.example"
}'
```

| Field | Meaning |
|---|---|
| `chainId`, `from` | The wallet's network and address |
| `method` | `eth_signTypedData_v4`, `_v3`, `eth_signTypedData`, `personal_sign` or `eth_sign` |
| `typedData` | The EIP-712 object (or the JSON string dApps pass), for the typed-data methods |
| `message` | Text, or 0x-hex bytes, for `personal_sign` and `eth_sign` |
| `origin` | Optional: the site that asks. Compared with the site that a sign-in message is for, and with the exchange that a Hyperliquid or Polymarket message belongs to. Not stored. |

`signature.kind` is one of `token_permission` (Permit, Permit2),
`token_transfer` (Permit2 `permitTransferFrom`, EIP-3009), `marketplace_order`
(Seaport, CoW Swap, UniswapX, 1inch, 0x, Blur), `safe_transaction`, `account_permission`
(lets someone act for the account in an application), `relayed_transaction` (a
call that someone else sends for the signer), `sign_in` (EIP-4361), `text`,
`unknown_typed_data` or `opaque_data`. `approvals`, `outgoing` and `incoming`
list what the signature lets others spend, what leaves, and what comes back.
A Safe transaction is also analyzed as the transaction it is, in
`transaction`. For a relayed call, the findings, `approvals`, `outgoing` and
`incoming` are those of the call. Risk, findings and recommendations have the same shape as in
`/analyze`.

The message, its sender and the site are never written to the database or to
logs.

## Errors

Every error has the same shape:

```json
{"error": {"kind": "invalid_input", "code": "validation_failed", "message": "request validation failed",
           "fields": [{"field": "from", "message": "is required"}], "requestId": "9f2c..."}}
```

| HTTP | `kind` | Typical cause |
|---|---|---|
| 400 | invalid_input | Validation, malformed JSON, unknown field, bad ABI, forbidden `rpcUrl` |
| 401 | invalid_input (`code: unauthorized`) | API keys configured and missing or wrong |
| 404 | not_found | Unknown route, analysis not found or expired |
| 405 | invalid_input (`code: method_not_allowed`) | Wrong method |
| 413 | payload_too_large | Body over `TXSHIELD_MAX_BODY_BYTES`, oversized ABI |
| 422 | unsupported | Chain has no simulator, RPC endpoint serves a different chain |
| 429 | rate_limited | Per-client limit; honor `Retry-After` |
| 503 | unavailable | Persistence disabled (history endpoints), dependency down |
| 504 | timeout | Analysis or simulation exceeded its deadline |

A transaction that **reverts in simulation** is not an error: it is a 200
response with `simulation.status: "reverted"`. Infrastructure failures during
`/analyze` do not fail the request either. The report states
`simulation.status: "error"` and lowers `risk.confidence`.

Every response carries `X-Request-ID`. A well-formed incoming one is
preserved for correlation.

## Chains and RPC

- Chains with an RPC endpoint in `TXSHIELD_RPC_URLS` get contract facts and
  simulation.
- Other chains are analyzed offline: static checks only, with a warning in
  the report.
- `rpcUrl` in requests is rejected unless `TXSHIELD_ALLOW_USER_RPC=true`.
  When allowed:
  - Only https is accepted.
  - The host must resolve to public addresses only, and the IP is re-checked
    at connect time (blocks DNS rebinding).
  - Redirects are refused.
  - Simulation is limited to the `rpc-trace` backend, because Anvil would
    open its own unguarded connections.

## Authentication, limits, CORS

| Setting | Effect |
|---|---|
| `TXSHIELD_API_KEYS=k1,k2` | Requires `Authorization: Bearer <key>` on `/api/` routes (except `openapi.json`). Keys must be at least 24 characters, are stored as SHA-256 digests, and are compared in constant time. |
| `TXSHIELD_RATE_LIMIT_RPS` / `_BURST` | Token bucket per client IP on `/api/` routes (default 5 rps, burst 20; RPS 0 disables). |
| `TXSHIELD_TRUST_PROXY_HEADERS=true` | Use the last `X-Forwarded-For` entry as the client IP (only behind a proxy that sets it). |
| `TXSHIELD_CLIENT_IP_HEADER` | Use this header as the client IP instead, for example `X-Real-IP`. Only behind a proxy that overwrites it: a client that can set it can avoid the per-IP limit. |
| `TXSHIELD_CORS_ORIGINS=https://dash.example` | Explicit browser origins; wildcards are rejected. |
| `TXSHIELD_MAX_BODY_BYTES`, `TXSHIELD_MAX_CALLDATA_BYTES`, `TXSHIELD_REQUEST_TIMEOUT` | Request size and time bounds. |

With `TXSHIELD_REDIS_URL` set, all limits are shared by every replica that uses
the same Redis. If Redis is unreachable, each replica falls back to its own
counters, so limits loosen but never disappear.

Without API keys the API is open. Bind it to localhost (the Compose default)
or put it behind an authenticating proxy.

### Install tokens (browser extension)

`TXSHIELD_INSTALL_TOKENS=true` lets each extension install fetch an anonymous
token from `POST /api/v1/install`, so no shared secret has to ship inside the
extension. A token is a random ID plus an HMAC; the server verifies it without
storing anything, and it identifies no person or device.

| Property | Behavior |
|---|---|
| Scope | `POST /api/v1/analyze`, `POST /api/v1/signatures/analyze`, `POST /api/v1/decode`, `GET /api/v1/info` only; anything else is 403 (history stays behind API keys) |
| Persistence | Never stored, whatever `persist` says |
| Rate limits | `TXSHIELD_INSTALL_RATE_RPS` / `_BURST` per token (default 1 / 10), on top of the per-IP limit; issuance is limited to a burst of 5 per IP, then one per 12 minutes |
| Secret | `TXSHIELD_INSTALL_TOKEN_SECRET` (32+ characters) keeps tokens valid across restarts and replicas; without it a random per-process secret is used and the extension silently fetches a new token after a restart (401 `invalid_install_token`) |

Install tokens work whether or not API keys are configured.

## Outside data sources

Both are off by default, because each tells a third party something.

| Setting | Effect |
|---|---|
| `TXSHIELD_REPUTATION_FEEDS=name=https://…,…` | Blocklists downloaded at startup and every 6 hours. The feed's operator sees only that this server downloads the list, not which addresses are looked up. A feed can add warnings but never clear an address: "allowed" entries are ignored. The server waits up to 3 seconds for them before it starts to answer. A failed refresh keeps the last good copy, and `/health` reports the feed once that copy is 48 hours old. |
| `TXSHIELD_SOURCE_VERIFICATION=sourcify,etherscan` | Looks up whether contracts have published source code (`TXS-INTERACT-004`). **Sends the contract addresses of each analysis to that registry**, never the sender. Results are cached. Etherscan needs `TXSHIELD_ETHERSCAN_API_KEY`. |

A feed is a TxShield list (the format of `TXSHIELD_REPUTATION_FILES`), a JSON
array of addresses, or text with one address per line. The registries in use are listed in `sourceVerification` of `/api/v1/info` and, per report, as
`source-code:<name>` in `enabledChecks`.

`TXSHIELD_BLOCK_CACHE` (default `1s`, `0s` to `1m`) reuses the latest block
number between requests, which saves one round trip to the RPC endpoint.

## Persistence and privacy

With `TXSHIELD_DATABASE_URL` set, analyses are stored (unless `persist:
false`) and expire after `TXSHIELD_RETENTION_DAYS` (default 30; a worker
purges hourly). Defaults minimize stored data:

| Setting (default) | When off |
|---|---|
| `TXSHIELD_STORE_SENDER=false` | The sender address is removed from columns and replaced with `[redacted-sender]` everywhere in the stored report, findings, and simulation (including padded log topics). The target address is left out as well when it equals the sender (batches, transfers to oneself). |
| `TXSHIELD_STORE_CALLDATA=false` | Raw calldata, decoded parameter values, call traces, and logs are not stored. Kept: selector, calldata hash, method names, findings, approvals, asset movements, balance changes. |

`GET /api/v1/analyses/{id}` returns the stored copy, with these options
applied. Storage failures never fail an analysis: the response carries a
warning instead.

## Metrics

On top of the HTTP request metrics: `txshield_analyses_total{category}`,
`txshield_analysis_duration_seconds`,
`txshield_signature_analyses_total{kind,category}`,
`txshield_signature_analysis_duration_seconds`,
`txshield_analysis_stage_duration_seconds{stage}` (decode, block, simulate,
context, rules, tokens; context overlaps simulate),
`txshield_simulations_total{backend,status,completeness}`,
`txshield_rate_limited_total`,
`txshield_store_errors_total`, and `txshield_dependency_up{dependency}` (which
includes `rpc:<chainId>` and `simulator:anvil`).

Every analysis response also carries a `Server-Timing` header with the same
stages (`decode;dur=…, …, total;dur=…`, milliseconds), visible in browser
developer tools. It contains durations only, nothing about the transaction.
