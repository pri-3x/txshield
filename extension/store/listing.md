# Chrome Web Store listing

What to put in each field of the
[Developer Dashboard](https://chrome.google.com/webstore/devconsole). The pictures
are in this folder. Checked against the store's rules on 26 December 2026.

**The file to upload** is `extension/dist/txshield-extension.zip`:

```bash
cd extension && npm run package -- --server https://api-production-5f395576.up.railway.app
```

Every upload needs a higher version number than the one before. The name and the
short description come from `manifest.json`.

## Before the first upload

- `docs/privacy.md` has to be on `main`, because the listing and the extension link
  to it.
- The developer account needs the one-time registration fee and Google's 2-step
  verification. Its email address cannot be changed later, so use one that may be
  seen by users.

## Store listing

| Field | Value |
|---|---|
| Category | Privacy & Security |
| Language | English |
| Store icon | `icon-128.png` |
| Screenshots | `screenshot-1.jpg` to `screenshot-5.jpg`, in this order |
| Small promo tile | `tile-440x280.jpg` |
| Marquee promo tile | leave empty |
| Homepage URL | `https://github.com/pri-3x/txshield` |
| Support URL | `https://github.com/pri-3x/txshield/issues` |
| Mature content | No |

Description:

```text
TxShield checks what a website asks your crypto wallet to do, before the wallet opens. If it looks like a scam, it stops the request and tells you why in plain words.

WHAT IT CHECKS
• Transactions: they are tried out first, so you see what would leave your wallet and who would get it.
• Permissions: who could take your tokens or NFTs later, and how much.
• Messages: what a signature would really allow.
• Logins: the message is compared with the address of the website that asks. If it is meant for another site, TxShield stops it.
• Your whole account: requests that would hand it to a contract.

HOW IT WORKS
1. Install it, read what is sent, and click "Agree and turn on".
2. Use crypto websites as usual.
3. When something looks wrong, a warning appears before your wallet opens. "Reject" is always the first choice. Everyday requests only show a short note.

YOUR PRIVACY
To check a request, TxShield sends it with your wallet address to the TxShield server. For logins and exchange messages it also sends the address of the website that asks. Requests are not stored, not sold and not used for ads. Your browsing history is never sent. TxShield cannot see your keys or recovery phrase, and it cannot sign or send anything.

GOOD TO KNOW
• This is an early version. It misses some scams, so keep checking every request yourself.
• It fully checks Ethereum and the Sepolia test network. On other networks it stops transactions and says that it could not fully check them.
• It works with browser wallets such as MetaMask. It does not see what you start inside your wallet, or phone wallets connected with a QR code.
• It is free and open source, and you need no account.

TxShield is an independent project. It is not made or endorsed by MetaMask or any other wallet.
```

## Privacy

**Single purpose**

```text
TxShield warns people before they approve a harmful request in their crypto wallet. It checks the transactions and messages that websites ask the wallet to sign, and shows the result before the wallet opens.
```

**Why each permission is needed**

`storage`

```text
Keeps the user's settings (from which risk level to warn), the user's agreement to the data use, and a random anonymous token for the TxShield server.
```

`activeTab`

```text
When the user clicks the TxShield button, the popup says whether the page in front is protected. Pages that were open before the installation are not, and the popup offers to reload them. Nothing about the page is stored or sent.
```

Host permissions (the server's address, and the content scripts on all websites)

```text
Server address: the extension sends the requests to be checked to this one server, which returns the result as data.

Content scripts on http and https pages: any website can ask a wallet for a signature, and scam sites change their address all the time, so there is no list of sites that would be enough. The scripts only wait for requests to the wallet (window.ethereum and EIP-6963 providers) and draw the warning. They do not read page content or collect browsing history.
```

**Remote code:** No, I am not using remote code. The server returns only data
(JSON); all scripts and fonts are in the package.

**Data that is collected.** Tick these, and nothing else (the form may word the
names a little differently):

| Category | Why |
|---|---|
| Personally identifiable information | The wallet address can point to a person |
| Financial and payment information | Transactions: amount, recipient, tokens |
| Location | Only because this category names the IP address, which the server sees and uses to limit requests. TxShield does not work out where anyone is |
| Web history | The address of the website that asks, only with logins and exchange messages |
| Website content | The text of the messages that a website asks the user to sign |

Google plans an "Other user data" field for January 2027. If it is there, write:
"Browser version, and a random token that limits how often one copy may ask."

**Tick all three statements** (not sold; not used for anything unrelated to the
single purpose; not used for creditworthiness or lending). All three are true, see
`docs/privacy.md`.

**Privacy policy URL**

```text
https://github.com/pri-3x/txshield/blob/main/docs/privacy.md
```

## Distribution

| Field | Value |
|---|---|
| Payment | Free |
| Visibility | Unlisted for the first testers: anyone with the link can install it, but it does not show up in the store's search. Public later |
| Regions | All |
| Trader | Your own decision. A hobby project without income is usually "non-trader" |

## Test instructions for the reviewer

```text
No account or key is needed. A browser wallet is, for example MetaMask with a new, empty account.

1. After the installation, TxShield's page opens. Click "Agree and turn on". It says "Connected. Networks: Ethereum, Sepolia."
2. Open https://metamask.github.io/test-dapp/ (MetaMask's public test page), click "Connect" and choose the empty account on Ethereum.
3. Click "Malicious Permit". TxShield shows "Don't sign this." before the wallet opens. Click "Reject".
4. Click "Sign" under "Personal Sign". It is harmless: a short note appears and the wallet opens as usual.

The first request can take a few seconds, because the server sleeps when nobody uses it. Source code: https://github.com/pri-3x/txshield (folder "extension").
```
