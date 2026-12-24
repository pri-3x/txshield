# Put TxShield online

One Linux server runs everything: the API, the dashboard, Postgres, and Caddy
for automatic HTTPS. Only ports 80 and 443 are public. The API needs an API
key, the dashboard needs a password, and `/metrics` and the database are not
reachable from the internet.

The steps below use Oracle Cloud's free tier. `setup.sh` works the same on any
Ubuntu 22.04 or 24.04 server with 4 GB of memory (ARM or x86): create one, open
ports 80 and 443, and start at step 2.

## 1. Create the server (Oracle console)

1. Sign up at cloud.oracle.com (a card is needed for identity verification).
2. **Compute → Instances → Create instance**
   - Image: **Canonical Ubuntu 24.04**
   - Shape: **Ampere → VM.Standard.A1.Flex**, 2 OCPU, 4 GB memory
     ("Out of capacity" errors are common; retry later or in another
     availability domain)
   - Networking: keep "Assign a public IPv4 address" on
   - SSH keys: paste your public key (`cat ~/.ssh/id_ed25519.pub`)
3. **Open ports 80 and 443**: instance → subnet → default security list →
   **Add ingress rules**: source `0.0.0.0/0`, TCP, destination ports `80,443`.

**Oracle can take a free server back.** The
[free allowance](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
is 2 OCPU and 12 GB (checked December 2026), but a server counts as idle when
processor, network and memory use all stay below 20% for 7 days. TxShield needs
little, so do not ask for more memory than above, and use a paid server if other
people depend on it.

## 2. Install

```bash
ssh ubuntu@<public-ip>
```

```bash
git clone https://github.com/pri-3x/txshield.git && cd txshield
```

```bash
deploy/oracle/setup.sh
```

This installs Docker, opens the server's own firewall, writes
`deploy/oracle/.env` with generated secrets, builds the images (several minutes
the first time) and prints the addresses:

- Dashboard: `https://app.<ip-with-dashes>.sslip.io` (user `admin`)
- API: `https://api.<ip-with-dashes>.sslip.io`

The password and API keys are in `.env`; show them on the server with
`cat deploy/oracle/.env`.

`sslip.io` names resolve to the IP inside them, so no domain is needed. Many
people share that domain, and certificates per domain are limited, so with a
domain of your own HTTPS is more dependable: point two names at the server and
set `API_HOST` and `APP_HOST` in `.env`, then run `setup.sh` again.

## 3. Connect the browser extension

In the extension's settings:

| Setting | Value |
|---|---|
| Server address | `https://api.<ip-with-dashes>.sslip.io` |
| API key | `TXSHIELD_CLIENT_API_KEY` from `.env` |
| Dashboard address | `https://app.<ip-with-dashes>.sslip.io` |

Press **Save** and allow Chrome to contact the server. It should say
"Connected. Networks: Ethereum, Sepolia."

## Settings

Change `deploy/oracle/.env`, then run `deploy/oracle/setup.sh` again.

| Setting | Meaning |
|---|---|
| `TXSHIELD_RPC_URLS` | The nodes that simulate transactions. The default is two free public ones, for Ethereum and Sepolia. Whoever runs a node sees what is checked; a node of your own (for example a free Alchemy or Infura app) is more private and has known limits. It must support `eth_simulateV1`. |
| `TXSHIELD_INSTALL_TOKENS` | `true` lets any TxShield extension use the server without a key, which is needed before giving the extension to others. Those checks are never stored, and are limited per install and per address. |
| `TXSHIELD_API_KEYS` | To give one person access: generate a key (`openssl rand -hex 20`) and append it, comma-separated. |
| `TXSHIELD_SIMULATOR` | `rpc-simulate` by default. `anvil` also shows every call inside a transaction, but took about ten seconds per check, longer than the extension waits. |

## Operate

Logs:

```bash
cd ~/txshield && docker compose -f deploy/oracle/docker-compose.yml --env-file deploy/oracle/.env logs -f api
```

Update to the latest code:

```bash
cd ~/txshield && git pull && deploy/oracle/setup.sh
```

`deploy/oracle/test.sh` builds the stack with throwaway secrets, checks it
through HTTPS, and removes it. It needs ports 80 and 443, so run it on another
machine, not on the live server. CI runs it on ARM.

## Limits

- One server: if it is down, the extension says that it could not check, and
  asks before every request.
- 5 requests per second per client, with bursts of 20. Everyone who uses the
  dashboard counts as one client.
- Analyses are kept for 14 days without sender addresses or calldata (the
  default privacy settings). Nothing is backed up.
