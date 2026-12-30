---
title: Lifetimes and limits
description: Expiration times for sessions, ceremonies, invites, tokens, and message delivery retries.
order: 2
---

| Item | Lifetime |
| --- | --- |
| Session | 30 days, or 7 days without activity |
| Recent sign-in for sensitive actions | 5 minutes |
| Passkey ceremony (sign-in or registration) | 5 minutes |
| Invite | 24 hours, single use (revoked on `rotate-key` / `RotateServerKey`) |
| Group invite | 7 days, single use |
| Direct message request | 30 days |
| Generated setup token | 24 hours |
| `WICKET_SETUP_TOKEN`, `WICKET_RECOVERY_TOKEN` | 24 hours after the first start with that value |
| `wicket recover` token | 15 minutes, single use |
| Ephemeral device pairing session | 2 minutes, single use (server-enforced; max 16 active sessions) |

## End-to-end encryption limits

| Item | Value |
| --- | --- |
| Double Ratchet `MAX_SKIP` | 1000 skipped message keys (bounded FIFO eviction per session) |
| Sender Key `MAX_SKIP` | 1000 skipped message keys (bounded FIFO eviction per `(group_id, sender_key_id, chain_id)`) |
| Sender Key previous receiver chains | Up to 3 previous chains per `(group_id, sender)`, 7-day TTL |
| Sender Key rotation threshold | 100 messages or 7 days, plus on member leave, removal, or server key rotation |
| Pending Sender Key distributions (`pending_sender_key_distributions`) | 64 unacked rows per `(sender_peer_id, group_id)` cap (`ResourceExhausted` above cap); 30-day unacked retention; 14-day acked retention (7-day control-outbox retry window + 7-day margin); list page size 64 |
| Sender Key distribution replay window (`DeliverSenderKeyDistribution`) | `sent_at_unix_ms` must be positive, strictly less than `14d - 5m` old, and at most `+5m` ahead of local time |
| One-time pre-key pool low-water warning (`prekey_pool_low`) | 10 unconsumed pre-keys |
| One-time pre-key upload limit | 200 per `UploadPreKeyBundle` request; 1000 total unconsumed cap |

## Group limits

| Item | Value |
| --- | --- |
| Group size limit | 50 members (including you) |
| Group name limit | 120 characters (Unicode runes, NFC-normalized) |
| Pending group invites per inviter | 10 |
| Snapshot compaction threshold | 200 post-snapshot events |
| Group event freshness window | Up to +5 minutes ahead of local time and -7 days behind the envelope timestamp |

## Peer verification and rate limits

| Item | Value |
| --- | --- |
| Verified peer request rate limit | 30 per minute, burst 15 (per verified key ID) |
| Group event rate limit | 10 per minute, burst 5 (per group and actor key ID) |
| `group_pending_peers` polling | Max 10 attempts |
| `GetServerKey` negative cache | 30 seconds |
| Server signing-key rotation grace period (`peer_keys.valid_until`) | 7 days after peer accepts the rotated key |

## Message delivery (`outbox`)

| Item | Value |
| --- | --- |
| Worker concurrency | 8 |
| Per-peer in-flight cap | 2 |
| First retry delay | 2 seconds, then exponential with jitter |
| Maximum retry delay | 15 minutes |
| Retry window | 24 hours from send |

A message that is not delivered in the retry window gets the status "failed". For group messages, each recipient is tracked separately and you can retry failed recipients.

## Control delivery (`control_outbox`)

Used for group invites, group membership events, direct message requests, and server key rotation notifications (`RotateKey`). Unverified roster entries are polled separately in `group_pending_peers`.

| Item | Value |
| --- | --- |
| Worker concurrency | 8 |
| Per-peer in-flight cap | 2 |
| First retry delay | 2 seconds, then exponential with jitter |
| Maximum retry delay | 15 minutes |
| Retry window | 7 days |

## Permanent-failure observability signals

Structured `slog` warnings emitted when retries are permanently exhausted or rejected (never containing plaintext, keys, or nonces):

| Log event | Source | Meaning |
| --- | --- | --- |
| `outbox_permanent_failure_total` | `internal/messaging/outbox.go` | A 1-on-1 or group message delivery failed permanently. |
| `control_outbox_permanent_failure_total` | `internal/controloutbox/worker.go` | A control RPC delivery (invite, event, DM request, or `rotate_key`) failed permanently. |
| `sender_key_distribution_permanent_failure_total` | `internal/e2eeserver/service.go` | A pairwise Sender Key distribution delivery failed permanently. |
