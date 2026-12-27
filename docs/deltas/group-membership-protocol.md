---
status: draft
---
# Group membership protocol replacement

## Goal
Evaluate and plan a long-term replacement for Wicket's current snapshot-and-event-fold group membership engine with either Messaging Layer Security (MLS, RFC 9420) or a Matrix-style authorization DAG.

Out of scope: immediate hardening of the current membership engine (completed before merging `feat/group-chat`), end-to-end message encryption (`docs/deltas/message-encryption.md`), and short-term offline catch-up (`docs/deltas/group-sync.md`).

## Context
The current fold/snapshot model was hardened with:
- inner event signatures and content-addressed event IDs,
- `owner > admin > member` role hierarchy,
- `prev_snapshot_hash` chaining and 200-event compaction cutoffs,
- invite revocation and rejoin guards.

Those mitigations make the current protocol safe for pre-release groups up to 50 members, but a long-term protocol is worth evaluating once Go MLS library maturity or group concurrency demands justify the migration cost.

## Options to evaluate
1. **MLS (RFC 9420)**: provides standardized group key agreement, epoch-based membership trees, forward secrecy, and post-compromise security. Open risk: maturity and maintenance posture of pure-Go (`CGO_ENABLED=0`) MLS libraries, and how MLS integrates with decentralized delivery without a central delivery service.
2. **Matrix-style auth DAG**: keeps pure-Go simplicity and eliminates snapshot compaction cutoff trade-offs by verifying causal history directly across concurrent branches. Does not provide message encryption by itself (pairs with `docs/deltas/message-encryption.md`).

## Open questions
- Are pure-Go MLS libraries mature enough to adopt without CGO (`AGENTS.md` requires `CGO_ENABLED=0`)?
- How should decentralized epoch ordering (split-brain commits) be resolved without a central delivery service?
- Should membership protocol replacement be combined with `docs/deltas/message-encryption.md` or remain independent?
- What migration path is needed for existing groups and mixed-version peers?

## Steps
- [ ] 1. Evaluate pure-Go MLS implementations vs Matrix-style auth DAG and record an architecture decision (MR)
  - Done when: comparison of security properties, complexity, `CGO_ENABLED=0` compatibility, and migration cost is agreed.
  - Checks: `make lint && make test`
- [ ] 2. Prototype and implement the selected membership protocol (MR)
  - Needs: 1
  - Done when: unit, integration, and multi-server E2E tests pass and affected Diataxis docs are updated.
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 3. Delete this plan (MR)
  - Needs: 1, 2
  - Done when: decisions moved to code comments or docs; deferred work tracked; this file deleted.
  - Checks: `make lint && make test`

## Overlaps
- `message-encryption`: MLS would unify group key agreement and membership; an auth DAG leaves encryption separate. Agreed: to be settled during grilling.
- `group-sync`: catch-up protocol depends on whether groups use snapshots/events, a DAG, or MLS commits. Agreed: to be settled during grilling.
- `message-encryption` (shipped in v0.2.0): rotated server signing keys must map cleanly to member credentials in the new protocol. Agreed: to be settled during grilling.
