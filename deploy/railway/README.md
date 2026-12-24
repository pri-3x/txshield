# TxShield on Railway's free plan

Three services: the API, the dashboard and Postgres. Railway builds them from
GitHub and adds HTTPS. No server to look after, and
[no card needed](https://docs.railway.com/reference/pricing/free-trial).

## Set up

1. **Sign in** at railway.com with the GitHub account that can see this
   repository, and create an empty project.
2. **Database:** Create → Database → PostgreSQL. Keep its name, `Postgres`.
3. **API:** Create → GitHub Repo → this repository. Rename the service to `api`.
4. **Dashboard:** add the same repository again. Rename it to `dashboard`.
5. **Settings:** run this on your computer. It prints two blocks with new
   passwords, and saves nothing:

   ```bash
   deploy/railway/settings.sh
   ```

   Paste each block into its service: Variables → RAW Editor. The names above
   must match exactly, because the settings refer to them.
6. Press **Deploy** and wait until all three services are running. The API
   creates its tables by itself.
7. **Addresses:** in `api` and in `dashboard`: Settings → Networking → Generate
   Domain. If it asks for a port: 8080 for `api`, 3000 for `dashboard`. Do not
   do this for Postgres.

Do step 7 last: without the settings of step 5, the API and the dashboard would
be open to anyone.

## Connect the browser extension

| Setting | Value |
|---|---|
| Server address | `https://` and the address of `api` |
| API key | `TXSHIELD_CLIENT_API_KEY`, in the variables of `api` |
| Dashboard address | `https://` and the address of `dashboard` |

The dashboard asks for a login: user `admin`, and the password after `admin:` in
`TXSHIELD_DASHBOARD_BASIC_AUTH`, in the variables of `dashboard`.

## What free means (checked December 2026)

- **The first 30 days are a trial** with $5 in total. When it ends, the services
  stop: choose the Free plan on Railway's Plans page and deploy again. The Free
  plan has $5 of usage every month.
- **If the $5 runs out, everything stops** until the next month. The extension
  then says that it could not check, and asks before every request. In a local
  test the three services used about 160 MB of memory, which is about $1.60 a
  month at Railway's price. Look at the project's Usage page after a few days.
- **Services sleep when nobody uses them** for a while, also with an open
  database connection. The first request wakes them, which took about 3 seconds
  in December 2026. The extension waits up to 8.
- 0.5 GB of memory per service and 0.5 GB for the database.

## Good to know

- Every push to `main` deploys again.
- Keep `TXSHIELD_SIMULATOR=rpc-simulate`: Anvil takes longer than the extension
  waits.
- The visitor's address comes from `X-Real-IP`, which Railway sets. A visitor who
  sent that header could not get around the limit when we tried it.
- `TXSHIELD_REPUTATION_FEEDS` downloads
  [ScamSniffer's list](https://github.com/scamsniffer/scam-database) of scam
  addresses (GPL-3.0). Its addresses were last updated in February 2024, so it
  knows older scams only. Another list can be added after a comma.
- To let others use the extension without a key, set
  `TXSHIELD_INSTALL_TOKENS=true`. Their checks are not stored.
- The checks go to free public Ethereum nodes, whose operator sees them. Put your
  own in `TXSHIELD_RPC_URLS`.
