---
status: active
---
# Security hardening

## Goal
Fix all high and medium findings of the security review. Add a `make audit` target that runs all dependency and secret scanners in one command.

Out of scope: key rotation (also key encryption at rest with a KEK), domain migration, media upload, per-contact quotas, low findings not named in this plan.

## Users

### Jobs to be done
- Owner: chat with contacts from the PWA and manage passkeys and sessions safely.
- Operator: deploy and configure one instance (often the same person as the owner), and audit its dependencies.
- Contact: a remote Wicket instance that is linked to the owner and exchanges signed peer messages.

### User stories
1. As an owner, I want my server to refuse a new key for a known contact URL and to verify that a joiner controls the URL it claims, so that nobody can take over or impersonate a contact.
2. As an owner, I want each signed peer request bound to its recipient and each response bound to its request, so that a contact cannot replay my messages to another server or swap responses.
3. As an operator, I want setup and recovery tokens to be long and to expire, so that a weak or leaked token cannot take over my server.
4. As an operator, I want per-client rate, size, and time limits on the endpoints that strangers can reach, so that strangers cannot exhaust my server.
5. As an owner, I want to confirm with my passkey before I add or delete a passkey or sign out everywhere, and I want these actions to end all other sessions, so that a stolen session cannot lock me out.
6. As an owner, I want open event streams to stop when their session ends, so that a signed-out device stops receiving messages.
7. As an owner, I want every passkey ceremony to require user verification, so that an unlocked authenticator alone is not sufficient.
8. As an operator, I want strict browser security headers and private database file permissions, so that injected scripts and other local users cannot read my data or keys.

### Experience
- Step-up prompt (Settings, before add passkey, delete passkey, sign out everywhere): "Confirm with your passkey". It runs the normal login ceremony, then retries the action.
- Settings: new "Sign out everywhere" button.
- Invite errors (AcceptInvite and RedeemInvite):
  - "Contact key changed; remove the contact and link again"
  - "Already a contact at another URL"
- Startup error: "WICKET_RECOVERY_TOKEN must be at least 32 characters" (same form for `WICKET_SETUP_TOKEN`).
- Over a rate limit or a full challenge store: Connect `resource_exhausted`.

## Decisions

Compatibility: clean break. No users and no deployed instances exist yet.
Principle: strangers get limits; contacts get a remove button.

### Interfaces

Peer identity. The key is the peer identity. `base_url` is only an address. New code must not use `base_url` as identity.

```proto
service PeerService {
  rpc AcceptInvite(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverMessage(SignedEnvelope) returns (SignedEnvelope);
  // Unauthenticated. Returns this server's active public key.
  rpc GetServerKey(GetServerKeyRequest) returns (GetServerKeyResponse);
}

message GetServerKeyRequest {}
message GetServerKeyResponse {
  string suite_id = 1;
  bytes public_key = 2;
}

message SignedEnvelope {
  string suite_id = 1;
  string key_id = 2;
  int64 timestamp_unix = 3;
  bytes payload = 4;
  bytes signature = 5;
  string audience = 6;      // recipient normalized base URL
  bytes request_hash = 7;   // responses only: SHA-256 of the request's signed bytes
}
```

Envelope v2 signed bytes:

```go
const envelopeDomainSeparator = "wicket-peer-envelope-v2\x00"

// domain sep | procedure | direction | suite | key_id | ts | audience | request_hash | payload

// One place decides which audiences this server accepts. Today: == publicURL.
func (s *Service) isOwnAudience(audience string) bool
```

Rejected: audience = recipient key_id, because it breaks key rotation.
Rejected: configurable list of previous URLs now, because no domain migration exists yet (YAGNI).

Sessions:

```proto
service ClientService {
  // Step-up required. Deletes all other sessions; the caller stays signed in.
  rpc SignOutEverywhere(SignOutEverywhereRequest) returns (SignOutEverywhereResponse);
}
```

```go
const (
  stepUpMaxAge      = 5 * time.Minute     // now - session.created_at
  sessionIdleMax    = 7 * 24 * time.Hour  // now - session.last_seen_at
  streamRecheckTick = 30 * time.Second
)
// Step-up failure: connect.CodePermissionDenied, message "step-up required".
```

Step-up applies to BeginAddPasskey, FinishAddPasskey, DeletePasskey, SignOutEverywhere. The UI re-runs the existing BeginLogin/FinishLogin.
Rejected: a WebAuthn assertion inside each sensitive request, because it needs 3 proto changes and duplicates login.

Edge layer:

```go
// WICKET_CLIENT_IP_HEADER / --client-ip-header. Empty = use RemoteAddr.
// Client key: IPv4 address, or IPv6 /64 prefix.
func clientKey(r *http.Request, header string) string

const (
  authRate   = 20  // per minute, burst 10
  peerRate   = 60  // per minute, burst 30
  limiterIdle = 10 * time.Minute

  authMaxBody   = 64 << 10
  clientMaxBody = 256 << 10
  // peer keeps peerclient.MaxBodyBytes (128 KB)
  readDeadline  = 30 * time.Second // skip: SubscribeEvents

  maxPendingChallengesPerClient = 3
  maxPendingChallenges          = 1024 // unchanged
)
```

Security headers on all routes:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
Strict-Transport-Security: max-age=63072000
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

`/invite` keeps its own CSP: its handler's `Header().Set` replaces the CSP from the middleware. The inline theme script in `web/index.html` moves to `web/public/theme-init.js`, loaded by `<script src>` in `<head>`.
Rejected: CSP hash of the inline script, because each edit of the script breaks it.

Secrets:

```go
const minEnvTokenLen = 32 // WICKET_SETUP_TOKEN, WICKET_RECOVERY_TOKEN: startup error if shorter
const bootstrapTokenTTL = 24 * time.Hour // env setup, env recovery, generated setup tokens
// `wicket recover` tokens keep defaultRecoveryTokenTTL (15 min): shorter is safer, and it is the current behavior.
```

`GetAuthStatus.recovery_available` stays.

Audit:

```make
audit: # fails on any finding
	go tool govulncheck ./...
	go tool osv-scanner scan -L web/package-lock.json
	go tool gitleaks git
	trivy config --exit-code 1 .
	docker build --platform linux/amd64 -t wicket:audit .
	trivy image --severity HIGH,CRITICAL --exit-code 1 wicket:audit
```

`make audit` needs a running Docker daemon.
osv-scanner scans only the npm lockfile. Go dependencies go through govulncheck, which reports only reachable code. `go.mod` also holds tool dependencies (buf, sqlc, golangci-lint) that do not ship.
Rejected: `npm audit`, because osv-scanner reads `web/package-lock.json`.
Rejected: hadolint, because `trivy config` checks the Dockerfile.
The image keeps its root entrypoint: it runs `chown` on the data volume (Fly mounts volumes owned by root), then drops to `wicket` with `su-exec`. `.trivyignore` accepts DS002 for this reason.
Rejected: `USER wicket`, because the entrypoint then cannot `chown` a new Fly volume and the server cannot write its DB.

### Data model
No schema change and no migration. Existing columns cover all decisions:
- `auth_tokens.expires_at` (queries already check it) holds the 24 h token expiry.
- `sessions.created_at` gives the step-up age. `sessions.last_seen_at` gives the idle age.
- `peer_keys.key_id` (unique) gives the lookup for "same key at another URL".

Storage: the DB directory is chmod 0700. The DB file is created or chmod 0600 before `sql.Open`; WAL and SHM files get the same mode from SQLite.
Rejected (this plan): KEK encryption of `server_keys.private_key`, because it adds an identity-loss failure mode and the fix for a stolen key is rotation. Deferred to the key rotation issue.

### Data flow

Invite acceptance (host side):

```
joiner --AcceptInvite(v2, audience=host URL)--> host
host: isOwnAudience(audience)? else reject
host: base_url known with other key_id?   -> "Contact key changed; remove the contact and link again"
host: key_id known at other base_url?     -> "Already a contact at another URL"
host --GetServerKey (SSRF-safe peerclient)--> joiner base_url
host: KeyID(response key) == envelope key_id? else reject
host: pin peer + key, sign response (audience=joiner URL, request_hash)
joiner: check response request_hash == SHA-256(own request signed bytes)
```

RedeemInvite (joiner side) applies the same two refusals before it pins the host key.

Error codes: the two refusals and a GetServerKey mismatch or failure return `failed_precondition` with a fixed message (the Experience text; mismatch: "Could not verify the contact's server key"). `mapOutboundPeerError` on the joiner passes these fixed messages through, so the owner sees the Experience text.
DeliverMessage: the recipient checks `isOwnAudience`; the sender checks `request_hash` on the response.

Edge middleware order: security headers (whole mux, all routes) -> per RPC route: client key -> rate limit -> body limit -> read deadline -> handler. Body limits reuse `peerclient.MaxBytesMiddleware`. Never one global `MaxBytesReader` on the mux.
- The client key goes into the request context. The challenge store reads it from there.
- Challenge store: a 4th pending challenge for one client key evicts that key's oldest. When the store holds 1024, new challenges get `resource_exhausted`; the store never evicts other clients' challenges.
- Read deadline: per request through `http.ResponseController.SetReadDeadline`.
Rejected: `http.Server.ReadTimeout`, because it cancels the HTTP/1.1 SubscribeEvents stream context.

Sessions:
- FinishLogin deletes the session named by the old cookie (if any) before it sets the new one.
- FinishAddPasskey and DeletePasskey delete all other sessions.
- SubscribeEvents re-checks the session every 30 s. The session interceptor puts a re-check func into the stream context; the `events` stream loop calls it. On failure the stream ends with `unauthenticated`. The client already handles `unauthenticated`.
- The pruner also calls `DeleteExpiredSessions`.
Rejected: broker closes streams on session delete, because it puts session IDs in the broker for a 30 s gain.

Rejected: per-contact rate and byte quota, because contacts are semi-trusted and RemoveContact stops all their traffic. The per-IP PeerService limit stays.

### Technology
- New dependency: `golang.org/x/time/rate`.
- New go.mod `tool` entries: govulncheck, osv-scanner, gitleaks.
- Trivy through `mise.toml`.
- `golang.org/x/net` to v0.65.0 (GO-2026-7051).
- Step 1 upgrades vulnerable npm dev dependencies (vitest, tinypool, glob, minimatch, workbox-build, vite-plugin-pwa) within `min-release-age=7`, and the Dockerfile base images (`alpine:3.21` is end of life).

### Performance
- Rate limiter map: bounded by pruning entries idle for 10 min.
- Stream re-check: one indexed read per open stream per 30 s. `validateSession` writes `last_seen_at` at most once per 5 min, so the 7-day idle check is accurate to 5 min.
- GetServerKey: one extra outbound request per invite acceptance.

### Delivery
- Deploy order: one binary, no other services. Envelope v2 breaks old instances, so all instances upgrade together. Only local dev instances exist.
- Flag: none.
- Rollback: `git revert` of the step commit. No migrations.
- Delivery unit: one commit per step on one feature branch. Each `(MR)` step below is one commit.
- Repo rules (AGENTS.md): "Commit-per-step workflow", "Codegen", "Strict linting", "npm security".

## Steps
- [x] 1. `make audit` runs all scanners; `golang.org/x/net` v0.65.0; vulnerable npm dev dependencies upgraded (MR)
  - Done when: `make audit` runs govulncheck, osv-scanner on the npm lockfile, gitleaks, `trivy config`, and a Trivy HIGH/CRITICAL image scan, and exits non-zero on any finding; the Dockerfile base images are on supported versions; `.trivyignore` has DS002 (root entrypoint) and any other ignored rule, each with its reason; `make audit` passes on the branch.
  - Checks: `make gen && make lint && make test && make audit`
  - Note: `make audit` builds and scans the `linux/amd64` image (Fly deploys amd64). When this was written, Alpine had no fixed arm64 busybox for CVE-2026-124747.
  - Note: `golang.org/x/net` is v0.65.0, not v0.64.0, because the audit tools need it. It includes the GO-2026-7051 fix.
  - Note: DS-0026 (no HEALTHCHECK) is fixed with `wicket healthcheck`, which uses the `serve` listen flags and env to call `/healthz` on the local listener. The container HEALTHCHECK reads WICKET_* env only, so configure container deployments with env, not CMD flags.
- [x] 2. Secret lifecycle: token length, token expiry, DB file mode (MR)
  - Done when: tests show a setup or recovery env token shorter than 32 characters fails startup with the Experience message; env setup, env recovery, and generated setup tokens fail 24 h after insert, and `wicket recover` tokens keep their 15 min expiry; a new DB has directory mode 0700 and file mode 0600, and an existing 0644 file becomes 0600 (stories 3, 8).
  - Checks: `make gen && make lint && make test`
- [ ] 3. Edge layer: client IP header, per-client rate limits, per-route body limits and read deadline, security headers, theme script file, `fly.toml` sets `Fly-Client-IP` (MR)
  - Done when: tests show the 11th AuthService call in a burst from one client key gets `resource_exhausted` while another key passes; two IPv6 addresses in one /64 share a limit; a 65 KB AuthService body and a 257 KB ClientService body are refused; SubscribeEvents stays open past 30 s; every route returns the CSP, HSTS, nosniff, and Referrer-Policy headers and `/invite` keeps its own CSP; the built `index.html` has no inline script; README documents `WICKET_CLIENT_IP_HEADER` and says to set it only when the proxy always overwrites the header (stories 4, 8).
  - Checks: `make gen && make lint && make test && make build && make audit`
- [ ] 4. Challenge store: per-client cap and reject when full (MR)
  - Needs: 3
  - Done when: tests show a 4th challenge from one client key evicts that key's oldest only; a full store returns `resource_exhausted` and keeps all existing challenges (story 4).
  - Checks: `make gen && make lint && make test`
- [ ] 5. Peer identity: GetServerKey, callback check on AcceptInvite, refuse key change, refuse same key at another URL (MR)
  - Done when: tests show AcceptInvite fails when the claimed base_url serves another key; AcceptInvite and RedeemInvite refuse a new key for a known base_url and a known key at a new base_url, and the joiner's RedeemInvite shows the Experience text to the owner; e2e linking still succeeds (story 1).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 6. Envelope v2: signed audience, response request_hash, `isOwnAudience` (MR)
  - Done when: tests show a request with another audience is refused; a response with a wrong request_hash is refused by the requester; a v1 signature does not verify; e2e linking and messaging still succeed (story 2).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [ ] 7. Session hygiene: UV required, stream re-check, idle timeout, prune expired sessions, FinishLogin deletes old session (MR)
  - Done when: tests show an assertion or attestation without UV is refused on login and both registration paths; an open stream ends with `unauthenticated` within 30 s after its session is deleted; a session idle more than 7 days is refused; the pruner deletes expired sessions; after FinishLogin the old cookie's session is gone (stories 6, 7).
  - Checks: `make gen && make lint && make test`
- [ ] 8. Step-up, session revocation on passkey change, SignOutEverywhere RPC and UI (MR)
  - Needs: 7
  - Done when: tests show BeginAddPasskey, FinishAddPasskey, DeletePasskey, and SignOutEverywhere return `permission_denied` for a session older than 5 min and pass after a new login; passkey add and delete delete all other sessions; SignOutEverywhere deletes all other sessions and keeps the caller's; frontend tests show the "Confirm with your passkey" prompt retries the action, and the "Sign out everywhere" button calls SignOutEverywhere (story 5).
  - Checks: `make gen && make lint && make test && make build`
- [ ] 9. Delete this plan (MR)
  - Needs: 1, 2, 3, 4, 5, 6, 7, 8
  - Done when: useful decisions moved to code comments or the commit description; issues filed for key rotation (with the KEK encryption option and pre-rotation) and, separately, for domain migration; this file deleted.
  - Checks: `make gen && make lint && make test && make audit`
