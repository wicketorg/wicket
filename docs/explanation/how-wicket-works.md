---
title: How Wicket works
description: Personal servers, passkeys, invite fingerprints, hybrid post-quantum signatures, and offline delivery.
order: 1
---

## One server for each person

Each person runs their own Wicket server. The server holds one account, the contacts, and the messages. There is no central service, directory, or search. Two people can chat only after they link their servers.

```text
 Alice's browser            Bob's browser
       |                          |
 Alice's server  <---HTTPS--->  Bob's server
```

The browser talks only to its own server. Servers send messages to each other.

## Passkeys, not passwords

You sign in with a passkey (WebAuthn). The server keeps only your public key, so a database leak does not expose a password. For sensitive actions, such as a change to your passkeys, Wicket asks for a recent passkey sign-in.

Because there is one account and no password, a lost passkey needs server access to recover. See [Recover access](../how-to/recover-access.md).

## Invites link servers

An invite is similar to:

```text
https://alice.example.com/invite#<token>:<fingerprint>
```

| Part | Purpose |
| --- | --- |
| `alice.example.com` | Where to find the server. |
| `<token>` | A random, single-use secret that proves that Alice invited you. Alice's server stores only its SHA-256 hash. |
| `<fingerprint>` | The SHA-256 hash of the public key of Alice's server. |

The token and fingerprint are in the URL fragment (after `#`), so the browser does not send them in requests or `Referer` headers.

When Bob accepts the invite:

1. Bob's server sends a signed request with the token and its own public key to Alice's server.
2. Alice's server checks the signature, confirms that Bob's server serves that key at its URL, and uses the token.
3. Alice's server sends a signed response with its public key.
4. Bob's server checks that the key matches the fingerprint in the invite.
5. Each server stores (pins) the key of the other.

The fingerprint is the reason to send invites through a channel that you trust. It ties the invite to one server key, so nobody can take the place of Alice's server, even with control of DNS or the network.

## Signed messages between servers

Each server has a hybrid signing key, `mldsa65-ed25519-v1`. It combines ML-DSA-65, a post-quantum algorithm, with Ed25519, a classical algorithm. A signature is valid only if both parts are valid. If one algorithm is broken in the future, the other still protects the link.

Each message between servers is in a signed envelope. The receiving server checks the signature against the pinned key and refuses messages with a different key. That is why a changed contact key needs you to link again.

## Delivery when a server is offline

Your server first saves a message in a local outbox. A background worker sends it and tries again with longer delays if the other server does not answer. After 24 hours without success, the message is marked "failed". See [Lifetimes and limits](../reference/lifetimes.md).

## One binary

The Go server includes the web app (a React PWA that you can install) and uses a pure-Go SQLite database. You deploy one file and one data directory, with no external database or services.
