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
| Generated setup token | 24 hours |
| `WICKET_SETUP_TOKEN`, `WICKET_RECOVERY_TOKEN` | 24 hours after the first start with that value |
| `wicket recover` token | 15 minutes, single use |

## Message delivery

| Item | Value |
| --- | --- |
| First retry delay | 2 seconds, then exponential with jitter |
| Maximum retry delay | 15 minutes |
| Retry window | 24 hours from send |

A message that is not delivered in the retry window gets the status "failed".
