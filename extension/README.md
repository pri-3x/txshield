# TxShield browser extension

Checks what a website asks your wallet to send or sign, **before your wallet
opens**: transactions, batches of calls, and messages. It sends the request to
a TxShield API, which simulates transactions on a private fork and reads
messages for what they allow, and shows a plain-language warning when
something is wrong, for example:

> Don't sign this. It sends 0.01 ETH, 1,000 TUSD* and NFT #1 out of your
> wallet, and you receive nothing.

**Reject** is the default. For high and critical risk, **Continue to wallet**
stays disabled until you tick "I understand the risk". Low-risk requests show
a short notice and the wallet opens as usual.

| The site asks for | What is checked |
|---|---|
| `eth_sendTransaction`, `eth_signTransaction` | The whole transaction, simulated, with an EIP-7702 authorization list (which hands the account to a contract) and the fee. |
| `wallet_sendCalls` (EIP-5792) | The whole batch, simulated in order as one transaction |
| `eth_signTypedData`, `_v3`, `_v4` | What the signature allows: Permit, Permit2, marketplace orders, Safe multisig transactions |
| `personal_sign`, `eth_sign` | Sign-in messages (compared with the site that asks), readable text, unreadable data |
| `wallet_addEthereumChain` | For Ethereum and Sepolia only: stops a site that offers its own server for a network your wallet already knows. Other networks go straight to the wallet. |
| `wallet_grantPermissions`, `wallet_requestExecutionPermissions` | Not analyzed. The warning lists what is asked for and says it could not be checked. |

If a check fails (no server, timeout, unknown format), the warning says so and
**Reject** stays the default. The same goes for a request the server could not
fully check: a transaction it could not simulate, or a token permission whose
addresses it could not look up, for example on a network it has no RPC endpoint
for. The low score of such a report is not shown, because it only means that
nothing could be seen. Nothing is let through silently.

The toolbar button shows whether the server answers, which networks it is
connected to, and from which risk level the full warning appears. The other
settings are behind the button in its corner.

Status: early version (v0.4.1). Chrome, Edge, and Brave, version 119 or later
(Manifest V3). Not yet in an extension store; the texts and pictures for the
Chrome Web Store are in [`store/`](store/listing.md).

## Install

To use the hosted test server, download the ready-made extension and follow
[Try TxShield](../docs/try-it.md). It needs no key and no settings.

To use your own server (developer mode):

1. Start a TxShield API (see the repository README), or use one you trust.
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load
   unpacked**, and choose this `extension/` folder.
3. A page opens and says what is sent. Click **Agree and turn on**; before that,
   nothing is sent. Then set the server's **Address** (default
   `http://127.0.0.1:18080`). With `TXSHIELD_INSTALL_TOKENS=true` on the
   server, no key is needed: the extension fetches an anonymous install token
   on first use. Otherwise set an **API key** if the server needs one, and the
   **Dashboard** address for "Full report" links. Click **Test connection**, then
   **Save**. Saving a non-local address asks Chrome for permission to contact
   that host.

## Try it

`demo/index.html` is a fake airdrop dApp. Its buttons ask for a drainer
"claim", a plain ETH send, an unlimited approval to a blocklisted address, a
Permit signature, a batch that hides an approval, a sign-in message for this
site and for a different one, the whole account (EIP-7702), and another server
for Ethereum. Without a wallet extension it uses a
built-in mock wallet.

It needs a local Anvil chain with the demo contracts. Start a fresh one:

```bash
anvil
```

Deploy the contracts to it (an optional argument is the chain's URL):

```bash
extension/demo/setup-chain.sh
```

Serve the page:

```bash
python3 -m http.server 5180 --bind 127.0.0.1 --directory extension
```

Then open http://127.0.0.1:5180/demo/index.html with the extension loaded. For
a chain on another port, add `?rpc=http://127.0.0.1:<port>`.

`demo/harness.html` runs the extension's own scripts inside the page (no
extension install needed) and calls the API directly, which is quick for
working on the warning's design. The API must allow the page's origin:
`TXSHIELD_CORS_ORIGINS=http://127.0.0.1:5180`.

## How it works

| File | Runs in | Role |
|---|---|---|
| `src/inpage.js` | the page's JavaScript world, before any page script | Stands in front of every wallet it can find (see [Which wallets](#which-wallets)) so the requests above wait for TxShield. The wallet gets a copy taken before the check, so a page cannot change the request afterwards. A rejection reaches the dApp as error `4001`, the standard "user rejected" code. |
| `src/content.js` | isolated extension world | Bridges the page and the extension, and draws the warning in a closed shadow root, as a modal dialog in the browser's top layer. The page can neither style it, cover it, nor take the focus from it: if something is drawn over it, the warning is raised again, and "Continue" works only after it has really been in view for half a second. If the page removes or keeps covering it, the request is rejected. Runs in embedded frames too; their warnings are drawn on the top page and name the frame that asked. All text is set with `textContent`, and only in system fonts, because a page could replace a named font with one whose letters are swapped. |
| `src/background.js` | extension service worker | Holds the settings and calls `POST /api/v1/analyze` or `/api/v1/signatures/analyze`. Pages never see the API URL or key. |
| `src/popup.html`, `src/options.html` | the toolbar popup and the settings page | Share `src/theme.css` (the dashboard's look, with its fonts in `src/fonts`) and `src/settings.js`. |
| `src/lib.js` | everywhere | Pure logic: request building, the warn/allow decision, and the plain-language view of a report. |

## Which wallets

Any wallet extension for Ethereum-like networks, not only MetaMask. A website can
reach a wallet in four ways, and TxShield stands in all of them:

- the standard announcement (EIP-6963), which MetaMask, Trust Wallet, Uniswap,
  Rabby and most others use;
- `window.ethereum`, including the older `send` and `sendAsync`, also when a
  wallet locks it so that nobody can replace it;
- a wallet's own name, such as `window.okxwallet` or `window.phantom.ethereum`
  (the list is `NAMES` in `src/inpage.js`);
- MetaMask's direct line to websites (`chrome.runtime.connect`).

Versions 0.3.0 and 0.4.1 were used with the real MetaMask. The other ways are
tested with stand-ins that behave like these wallets, not yet with the real ones.
Not covered: wallets on a phone (WalletConnect, QR codes, a wallet's own
browser), and other systems such as Solana and Bitcoin, also when the same wallet
extension offers them.

Requests are read the way MetaMask reads them, because a scam site can write
them so that a checker stumbles: numbers and data without `0x`, an odd number of
digits, two instructions in one transaction. An amount that wallets read
differently is always shown, with both readings.

## Privacy

The [privacy policy](../docs/privacy.md) covers the package for other people and
our server. In short:

**Nothing is sent before the user agrees** on the page that opens after the
installation, not even a request for a token. `lib.js` refuses to contact a server
without that OK. It is stored on the device with a number (`CONSENT`); raise the
number when more is sent or someone else gets it, and everyone is asked again.

Every request listed above (addresses, value, calldata, or the message text)
goes to the API URL you configure, and nowhere else. The address of the site
that asks is sent only with messages that one particular site should ask for:
sign-in messages, orders and logins of Hyperliquid and Polymarket, and listings
on Blur. There it
is compared with the site that the message is for. Transactions are sent with `persist: false`, a
server with install tokens enabled never stores them regardless, and message
checks are never stored by any server. "Full report" puts the request behind
the `#` of the dashboard link; browsers do not send that part over the
network, and the dashboard removes it from the address bar. Run your own
server, or use one you trust. The API key is stored on this device only
(`chrome.storage.local`). The extension never sees or handles private keys
and cannot sign or send anything itself.

## Limits

- **Best effort.** Only requests made through the normal wallet API are
  checked. A site built to evade the extension (for example by capturing
  the wallet before the extension loads, or by answering its messages
  itself) can bypass it. Wallet-level integration, such as a MetaMask Snap,
  is the robust option.
- **Pages that were already open** when the extension was installed or updated
  are not covered until they are reloaded. The popup says so and offers to
  reload the page (this is what the `activeTab` permission is for; it shows the
  page's address to the extension only while the popup is open).
- **Not every message can be explained.** Message formats TxShield does not
  know are reported as unknown, with their fields, not guessed at.
- **Programs on your computer.** TxShield sees what websites ask a wallet for.
  A script that you run, and that has your secret key or recovery phrase, signs
  by itself: no wallet opens, and neither the wallet nor TxShield can stop it.
  Never put the key of a wallet with money in it into a project's files, and run
  code you do not know with an empty wallet.
- **Wallet Connect and other wallets outside the page** (a phone wallet
  paired by QR code) do not go through the browser's wallet API, so their
  requests are not seen.
- **Detection is not exhaustive.** Below your warning level you get a short
  notice that says what leaves the wallet and who gets it. It never means that
  a request is safe.
- **Token names are unverified.** Symbols and decimals come from the token
  contract, so they are marked `*`.

## Development

```bash
cd extension
npm install
npm test          # unit tests against real API responses
npm run test:e2e  # the real extension in a real browser, against its own API and chain
npm run package   # dist/txshield-extension-<version>.zip
```

`npm run package -- --server https://your-server.example` builds
`dist/txshield-extension.zip` for other people. It uses that server and can never
contact another one, so its settings page has no fields for a server, a key or a
dashboard. The server needs
`TXSHIELD_INSTALL_TOKENS=true`, or people need a key.

The PNG icons in `src/icons` are drawn from the two SVG files next to them:
`icon-small.svg` for 16 and 32 pixels, `icon.svg` for 48 and 128.

`test:e2e` needs Go (or `TXSHIELD_BIN`), Foundry, and **Chromium** or
**Chrome for Testing**; regular Chrome no longer loads unpacked extensions from
the command line. It looks in Playwright's browser folder, or set
`TXSHIELD_E2E_BROWSER` to the executable. `HEADED=1` shows the window.
