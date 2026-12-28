# Try TxShield

TxShield is a browser extension that checks what a website asks your crypto
wallet to do, **before your wallet opens**. If it looks like a scam, it stops
the request and tells you why in plain words.

It is free, and you need no account and no key. It never sees your private keys
and cannot send or sign anything.

<img src="images/warning.jpg" alt="A TxShield warning: Don't sign this. It lets a stranger spend every NFT you own in a collection. Score 90 of 100, critical risk." width="480">

> **This is an early test version.** It misses some scams, so keep checking
> every request yourself. Please test with an empty wallet, not the one that
> holds your money.

## What you need

- A computer with Chrome, Edge or Brave (version 119 or later). Phones do not
  work.
- [MetaMask](https://metamask.io), or another browser wallet. In MetaMask, add
  a new, empty account for this test.

## Install (2 minutes)

1. Download
   **[txshield-extension.zip](https://github.com/pri-3x/txshield/releases/download/extension-v0.4.1/txshield-extension.zip)**.
2. Unzip it, and keep the folder somewhere it can stay. The browser loads
   TxShield from it, so deleting the folder removes TxShield.
3. Open `chrome://extensions` in a new tab (Edge: `edge://extensions`, Brave:
   `brave://extensions`).
4. Turn on **Developer mode**.
5. Click **Load unpacked** and choose the unzipped folder, the one with
   `manifest.json` in it.

A TxShield page opens. It tells you what is sent and asks for your OK: read it and
click **Agree and turn on**. Then it should say **"Connected. Networks: Ethereum,
Sepolia."** There is nothing to fill in.

**Reload pages that were already open.** TxShield protects only pages that load
after it was installed. Its button (behind the puzzle icon in the toolbar) tells
you when the page in front of you is not protected yet.

## Try it

MetaMask has a public test page with fake scams on it. With an empty account and
the **Reject** button, nothing can be lost.

1. Open <https://metamask.github.io/test-dapp/>. If it was already open, reload
   it.
2. Click **Connect** and choose your empty account. Stay on Ethereum.
3. Find each button below and click it. Your browser's search
   (Ctrl+F, or ⌘F on a Mac) helps, because the page is long.

| Click this | What should happen |
|---|---|
| **Malicious Set Approval For All** | TxShield stops it: "Don't sign this." It would let a stranger take all your NFTs of one collection. |
| **Malicious ERC20 Approval (BUSD)** | TxShield stops it: the address that asks is on a list of known scammers, and it wants more tokens than exist. |
| **Malicious Permit** | TxShield stops it: "Don't sign this." One signature would let a stranger take your USDC. |
| **Sign In With Ethereum (Bad Domain)** | TxShield stops it: the message is for a different website. |
| **Sign**, under "Personal Sign" | A short TxShield notice, then your wallet opens as usual, because this one is harmless. |

Click **Reject** each time, in TxShield or in your wallet.

After that, use any crypto site as you normally would. TxShield speaks up only
when it finds something, or when it could not check.

## What it does not catch yet

- **New scam addresses.** It compares addresses with
  [ScamSniffer's public list](https://github.com/scamsniffer/scam-database),
  which was last updated in February 2024. A newer scam is stopped only if the
  request itself looks dangerous.
- **Other networks.** It can check Ethereum and Sepolia. For transactions
  anywhere else it stops and says that it could not fully check.
- **Actions you start inside your wallet,** and phone wallets connected with a
  QR code. It sees only what websites ask for in this browser.

When a request passes, a short notice says what leaves your wallet and who gets
it. That does not mean that the request is safe: compare it with your wallet.

## Your privacy

To check a request, TxShield sends it to our server: your wallet address, and
the transaction or message, and for a login or exchange message also the
website's address.
We do not store it. The server looks up the
addresses involved through a public Ethereum node
([PublicNode](https://ethereum.publicnode.com)), whose operator can see them.
Only requests to your wallet are sent, never your browsing. The
[privacy policy](privacy.md) has the details.

## If something goes wrong

| You see | Do this |
|---|---|
| "The server got too many requests from your network" | Several people installed it from the same Wi-Fi. Wait 15 minutes, then click **Try again** in the TxShield button. |
| "TxShield can't check right now" | The test server is down or was asleep. Try again in a minute. Until then, TxShield stops every request and asks you first. |
| "TxShield is not turned on yet" | Click the TxShield button, then **Read and turn on**. |
| No TxShield message at all | Click the TxShield button: it says whether the page is protected. Reload the page. Check that TxShield is turned on in `chrome://extensions`. |

**To update,** download the new zip, replace the files in your TxShield folder
with the new ones, and click the round arrow on TxShield's card in
`chrome://extensions`. Then reload your open pages. If you had version 0.3.0 or
older, TxShield asks for your OK once. New versions are not installed
automatically.

**To remove it,** click **Remove** in `chrome://extensions` and delete the
folder.

**Found a scam it missed, or a false alarm?** Please
[open an issue](https://github.com/pri-3x/txshield/issues) with the website and
what you clicked. Issues are public, so leave out your wallet address if you do
not want it linked to you.
