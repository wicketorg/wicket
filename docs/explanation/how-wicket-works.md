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

Each peer key ID binds both the algorithm suite and public key: `base64url(SHA-256(suite_id || "\x00" || public_key))`. When a server calls `GetServerKey`, it sends a random 32-byte nonce and checks that the response includes a valid proof-of-possession signature over the server's `base_url` and nonce.

Each message between servers is in a signed envelope. The receiving server checks the signature against the pinned key and refuses messages with a different key. That is why a changed contact key needs you to link again.

## Delivery when a server is offline

Your server uses two durable SQLite queues backed by bounded worker pools (8 workers each):

- The message `outbox` delivers 1-on-1 and group chat messages. It retries with exponential backoff and jitter for up to 24 hours. For group messages, each recipient has its own delivery status so one offline server does not block the others, and you can retry only failed recipients.
- The `control_outbox` delivers signed control calls (group invites, membership events, and direct message requests). It retries with exponential backoff and jitter for up to 7 days.

Both queues cap in-flight deliveries at 2 per peer so one slow server cannot block delivery to others. Delivery errors shown in the UI are mapped to fixed local strings based on the transport status code rather than raw remote error text.

Errors that cannot succeed on retry (such as `Unimplemented` from an older server or `FailedPrecondition` for a rejected request) fail immediately without waiting out the retry window. See [Lifetimes and limits](../reference/lifetimes.md).

## Federated group chat

Groups use a full-mesh topology with no central relay. When you send a group message, your server sends a signed copy directly to every other active member's server. Groups are capped at 50 members.

### Three-stage peer verification

A group roster carries compact key ID fingerprints (about 43 bytes each) instead of full ML-DSA-65 public keys (about 2 KB each). This keeps signed group snapshots small while still binding each member to a single key.

Every remote server moves through up to three trust stages on your server:

1. Pending verification (`group_pending_peers`): learned from an owner- or admin-signed group snapshot, with an expected key ID and no stored public key yet. Keeping unverified entries out of the `peers` table prevents an inviter from poisoning known peers. A background poller calls `GetServerKey` (with `singleflight` deduplication and a 30-second negative cache, up to 10 attempts) until the key verifies or the entry expires.
2. Verified group-only peer (`peers` with `is_contact = 0`): promoted after `GetServerKey` succeeds with a valid proof-of-possession signature and matching key ID and URL. This lets the peer exchange group events and group messages, but not 1-on-1 messages. You can block or unblock any group-only peer locally; blocked peers are rejected before handlers process their requests.
3. 1-on-1 contact (`peers` with `is_contact = 1`): promoted after an out-of-band contact invite or an accepted in-app direct message request. Display names claimed by a peer itself (from 1-on-1 linking, signed `MEMBER_JOINED`, or signed DM requests) are never overwritten by third-party group snapshot claims.

### Deterministic state fold

Groups use a ranked role hierarchy: `owner > admin > member`. Only the owner can demote or remove an admin, and the owner cannot be removed or step down.

Each group stores a verified owner- or admin-signed base snapshot and an append-only log of signed membership events (`MEMBER_JOINED`, `MEMBER_REMOVED`, `MEMBER_LEFT`, `MEMBER_PROMOTED`, `ADMIN_DEMOTED`, `ADMIN_STEPPED_DOWN`, `GROUP_RENAMED`, and `INVITE_REVOKED`). Every event carries a content-addressed `event_id` and an inner `event_signature`, and must pass timestamp freshness bounds (up to +5 minutes ahead of local time and -7 days behind the envelope timestamp, strictly monotonic per actor, and not older than the base snapshot).

Every server computes the same roster and roles with one uniform fold:

1. Start from the base snapshot (the creator's initial snapshot or a verified snapshot chained via `prev_snapshot_hash` to the prior base snapshot hash).
2. Apply all verified events not already listed in the snapshot's `included_event_ids` and not older than `snapshot_at_unix_ms`, ordered by `(timestamp_unix_ms, event_id)`.
3. Re-check each event's actor authorization and role rank during the fold.

When post-snapshot events reach 200, owners and admins compact the group state into a new signed snapshot carrying at most 200 recent `included_event_ids`, set `snapshot_at_unix_ms` as the single cutoff, link `prev_snapshot_hash`, and prune older events. The snapshot also carries unexpired `consumed_invite_ids` so revoked or used invites cannot be replayed, and the fold rejects `MEMBER_JOINED` events whose invite `issued_at_unix_ms` precedes the member's latest removal.

The client renders group system notices locally from structured `SystemEvent` data rather than trusting stored or remote prose.

### Consent-based invites and DM requests

You cannot be added to a group without accepting a signed, single-use invite from an existing 1-on-1 contact. Owners and admins can revoke pending invites before they are accepted (`INVITE_REVOKED`), and removing a member automatically revokes any pending invites for that member.

Likewise, group-only peers cannot send 1-on-1 messages directly. To start a private chat, one peer sends a direct message request referencing an active shared group. Pending requests expire after 30 days and can be cancelled by the sender before acceptance. Accepting re-checks that the peers still share an active group and promotes both servers to 1-on-1 contacts. Declining records the decision locally, sends no network response, and silently ignores repeat requests. If both peers send requests at the same time, both servers accept automatically.

## One binary

The Go server includes the web app (a React PWA that you can install) and uses a pure-Go SQLite database. You deploy one file and one data directory, with no external database or services.
