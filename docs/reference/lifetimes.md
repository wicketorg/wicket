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
| Invite | 24 hours, single use |
| Group invite | 7 days, single use |
| Direct message request | 30 days |
| Generated setup token | 24 hours |
| `WICKET_SETUP_TOKEN`, `WICKET_RECOVERY_TOKEN` | 24 hours after the first start with that value |
| `wicket recover` token | 15 minutes, single use |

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

Used for group invites, group membership events, and direct message requests. Unverified roster entries are polled separately in `group_pending_peers`.

| Item | Value |
| --- | --- |
| Worker concurrency | 8 |
| Per-peer in-flight cap | 2 |
| First retry delay | 2 seconds, then exponential with jitter |
| Maximum retry delay | 15 minutes |
| Retry window | 7 days |
