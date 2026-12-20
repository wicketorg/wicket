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

Your server uses two durable SQLite queues backed by bounded worker pools (8 workers each):

- The message `outbox` delivers 1-on-1 and group chat messages. It retries with exponential backoff and jitter for up to 24 hours. For group messages, each recipient has its own delivery status so one offline server does not block the others, and you can retry only failed recipients.
- The `control_outbox` delivers signed control calls (group invites, membership events, and direct message requests) and background key checks. It retries with exponential backoff and jitter for up to 7 days.

Errors that cannot succeed on retry (such as `Unimplemented` from an older server or `FailedPrecondition` for a rejected request) fail immediately without waiting out the retry window. See [Lifetimes and limits](../reference/lifetimes.md).

## Federated group chat

Groups use a full-mesh topology with no central relay. When you send a group message, your server sends a signed copy directly to every other active member's server. Groups are capped at 50 members.

### Three-stage peer verification

A group roster carries compact key ID fingerprints (about 43 bytes each) instead of full ML-DSA-65 public keys (about 2 KB each). This keeps signed group snapshots small while still binding each member to a single key.

Every remote server moves through up to three trust stages on your server:

1. Referenced: learned from an admin-signed group snapshot, with an expected key ID but no stored public key yet.
2. Verified group-only peer: your server fetches the remote key with `GetServerKey` and stores it after confirming its fingerprint matches the expected key ID. This lets the peer exchange group events and group messages, but not 1-on-1 messages.
3. 1-on-1 contact: promoted after an out-of-band contact invite or an accepted in-app direct message request. Group snapshots never overwrite the local display name of an existing 1-on-1 contact.

### Deterministic state fold

Each group stores a verified admin-signed base snapshot and an append-only log of signed membership events (`MEMBER_JOINED`, `MEMBER_REMOVED`, `MEMBER_LEFT`, `MEMBER_PROMOTED`, `ADMIN_STEPPED_DOWN`, and `GROUP_RENAMED`). Every server computes the same roster and roles with one uniform fold:

1. Start from the base snapshot (the creator's initial snapshot or the newest verified admin-signed snapshot received when joining).
2. Apply all verified events not already listed in the snapshot's `included_event_ids`, ordered by `(timestamp_unix_ms, event_id)`.
3. Re-check each event's actor authorization during the fold.

The snapshot also carries unexpired `consumed_invite_ids` so a removed member cannot replay an old invite. Because there is no timestamp cutoff, delayed or out-of-order events converge once delivered.

### Consent-based invites and DM requests

You cannot be added to a group without accepting a signed, single-use invite from an existing 1-on-1 contact. Likewise, group-only peers cannot send 1-on-1 messages directly. To start a private chat, one peer sends a direct message request referencing an active shared group. Accepting promotes both servers to 1-on-1 contacts. Declining records the decision locally, sends no network response, and silently ignores repeat requests. If both peers send requests at the same time, both servers accept automatically.

## One binary

The Go server includes the web app (a React PWA that you can install) and uses a pure-Go SQLite database. You deploy one file and one data directory, with no external database or services.
