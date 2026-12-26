# Privacy policy of the TxShield browser extension

Last changed: 26 December 2026. It applies to version 0.4.0 and later, from the
Chrome Web Store or from this project's download page.

TxShield checks what a website asks your crypto wallet to do, before the wallet
opens. For that it has to send the request to a server. **It sends nothing until
you agree on its first page,** and you can take that back at any time.

## What is sent, and why

| Data | When | What for |
|---|---|---|
| The transaction: your wallet address, the recipient, the amount, the data, the fee, the network | A website asks your wallet to send or sign a transaction | To try it out, and to tell you what would leave your wallet |
| The message, with your wallet address | A website asks your wallet to sign a message | To tell you what the signature allows |
| The address of the website that asks (such as `https://app.example.org`) | Only with logins and with messages for exchanges | To warn you when a login or an exchange message is meant for another website |
| Your internet (IP) address and browser version | With every contact, as with any website | To answer you, and to limit how many requests one network can send |
| A random pass (token) that the server gave to your copy of TxShield | With every check | To accept checks without an account. It says nothing about who you are |

**Never sent:** your private keys and recovery phrase, which TxShield cannot see;
your browsing history; what you type; anything else on a page.

## Who gets it

- **The TxShield server.** It runs at [Railway](https://railway.com), a hosting
  company.
- **[PublicNode](https://ethereum.publicnode.com),** a public Ethereum node. The
  server asks it about the addresses in a request and tries out the transaction
  there, so PublicNode sees them, with your wallet address. It gets them from
  our server, not from your browser, so it does not see your IP address.

Nobody else. Your data is not sold, not used for ads, not used to judge your
creditworthiness, and not used to build a profile of you.

## What is kept

- **Requests are not stored.** The server checks a request in memory, sends the
  answer, and forgets it.
- **Technical log.** For each contact the server writes down the time, the kind of
  request, whether it worked, how long it took, its size, and the browser version.
  When a check fails because of an error, the error message is written down too,
  and it can contain an address from the request.
- **Railway's own log** also contains IP addresses. Railway decides how long it
  keeps its logs; see [Railway's privacy policy](https://railway.com/legal/privacy).
- **In your browser:** your settings, your OK, and the random pass. The warning
  level is part of Chrome's sync if you use it. Removing TxShield deletes all of it.

## People reading it

Nobody reads your requests. We look at the technical log only to find errors or to
stop abuse.

## Your choices

- **Do not agree:** nothing is sent. Every request to your wallet then stops and
  asks you first.
- **Turn it off:** TxShield's settings → "Your data" → "Turn off". Nothing is sent
  from then on.
- **Use your own server:** the source code of the server and the extension is in
  this repository. Your server then decides what is kept.

## Chrome Web Store: limited use

TxShield's use of the information it receives complies with the
[Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/),
including the Limited Use requirements.

## Changes

If TxShield is to send more, or to send it to someone else, this page changes and
the extension asks for your OK again before it sends anything.

## Questions

Write to the contact address on TxShield's Chrome Web Store page, or
[open an issue](https://github.com/pri-3x/txshield/issues). Issues are public, so
leave out your wallet address.
