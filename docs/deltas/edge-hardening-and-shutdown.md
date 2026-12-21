---
status: active
---
# Edge hardening and shutdown

## Goal
Bound `edge.Limiter` memory under distributed IP floods, allow operators behind reverse proxies to restrict `--client-ip-header` trust to configured proxy CIDRs, and make `wicket serve` graceful shutdown drain HTTP requests and background workers concurrently within `ShutdownTimeout`.

Out of scope: protocol or wire changes, per-procedure `ReadDeadline` or body-size changes (`docs/deltas/file-attachments.md`), planned `peer-transport-boundary` work in `docs/deltas/roadmap.md`, and SQLite schema changes.

## Users

### Jobs to be done
- Operator: run Wicket reliably on small self-hosted VMs or containers (such as 256 MB instances), directly or behind a reverse proxy, without OOMs from IP floods, spoofed rate-limit headers, or hung shutdowns.
- Developer: maintain clear, testable HTTP edge middleware and server lifecycle boundaries.

### User stories
1. As an operator, I want per-client rate limiters to stay within a fixed memory bound under distributed IP floods, so that small instances do not OOM.
2. As an operator, I want to restrict `--client-ip-header` trust to configured reverse-proxy IPs or CIDRs, so that direct clients cannot spoof rate-limit keys.
3. As an operator, I want `wicket serve` to drain HTTP requests and exit within `ShutdownTimeout` even if a background worker is stuck on a slow peer, so that restarts and deployments do not stall until a forced kill.
4. As a developer, I want clear, testable boundaries for edge rate limiting, proxy header trust, and shutdown sequencing, so that changes remain easy to verify.

### Experience
- CLI and env: `--trusted-proxies` / `WICKET_TRUSTED_PROXIES` accepts comma-separated IP addresses or CIDRs (for example, `127.0.0.1,10.0.0.0/8,fd00::/8`).
- Startup validation: invalid IPs or CIDRs fail startup immediately in `ParseServeConfig` with an error naming the invalid entry.
- Backward-compatible warning: if `--client-ip-header` is set without `--trusted-proxies`, Wicket keeps trusting the header and logs a startup warning recommending `--trusted-proxies`.
- Shutdown timeout: if background workers do not exit within `ShutdownTimeout`, Wicket logs an error, returns the error from `serve`, closes idle peer connections and the store, and exits instead of blocking indefinitely.

## Decisions

### Interfaces

```go
// CLI / server config
type ServeConfig struct {
    // ...existing fields...
    ClientIPHeader string
    TrustedProxies []netip.Prefix // from --trusted-proxies / WICKET_TRUSTED_PROXIES
}

type AppConfig struct {
    // ...existing fields...
    ClientIPHeader string
    TrustedProxies []netip.Prefix
}

// Edge middleware and rate limiter
func WithClientKey(header string, trustedProxies ...netip.Prefix) func(http.Handler) http.Handler

func NewLimiter(perMinute, burst int) *Limiter // defaults to 10,000 max entries (unexported newLimiter helper for tests)

// Peer client idle connection cleanup
func (c *Client) CloseIdleConnections() // forwards through peerRoundTripper to base transport

// App shutdown lifecycle
func (a *App) SignalBackgroundStop()                    // closes Broker and cancels worker ctx immediately
func (a *App) WaitBackground(ctx context.Context) error // waits for workers or returns ctx.Err(); records timeout
func (a *App) StopBackground()                          // compatibility wrapper (used by e2e): signals stop and waits with defaultShutdownTimeout
func (a *App) Close() error                             // skips wait if WaitBackground already timed out, else bounded wait (defaultShutdownTimeout); closes idle peer conns then Store
```

Rejected: rejecting `--client-ip-header` when `--trusted-proxies` is unset, because it would break existing reverse-proxy deployments on upgrade.

### Data model
Not relevant: all changes are in-memory rate-limiter state and process lifecycle/config; no SQLite schema or persisted data changes.

### Data flow

Inbound HTTP request:
```
request -> WithClientKey:
  if header != "" and (trustedProxies is empty or RemoteAddr matches a trusted prefix):
    parse header IP -> normalize IPv4 /32 or IPv6 /64
  else:
    parse RemoteAddr -> normalize IPv4 /32 or IPv6 /64

Limiter.Allow(key, now):
  prune entries idle >= 10m (periodic, as today)
  if key exists: move entry to front of LRU list, update lastSeen
  else:
    if len(clients) >= maxEntries: evict least-recently-seen entry in O(1)
    insert new entry at front of LRU list
```

Graceful shutdown (both single-listener and ACME modes):
```
SIGTERM/SIGINT (ctx canceled)
  -> app.SignalBackgroundStop()          // immediately closes Broker and cancels worker ctx
  -> shutdownCtx (timeout = ShutdownTimeout, default 10s)
  -> run concurrently under shutdownCtx:
       1. srv.Shutdown(shutdownCtx)      // drains in-flight HTTP requests (and HTTP+HTTPS in ACME mode)
       2. app.WaitBackground(shutdownCtx)
  -> if WaitBackground times out: log error and include in returned error
  -> defer app.Close():
       if WaitBackground already timed out: skip waiting; else signal stop and wait up to defaultShutdownTimeout (10s)
       -> peerClient.CloseIdleConnections()
       -> store.Close()
```

### Technology
Not relevant: uses existing Go stdlib (`net/netip`, `context`, `sync`, `container/list`) and existing `golang.org/x/time/rate` with no new dependencies.

### Performance
- Each `edge.Limiter` is capped at 10,000 entries (4 limiters in `App`), with O(1) LRU lookup and eviction under the limiter mutex, keeping worst-case limiter memory to a few MB on 256 MB instances.
- Shutdown completes within `ShutdownTimeout` (default 10s) because HTTP request drain and background worker wait run concurrently rather than sequentially.

### Delivery
- Deploy order: Not relevant: single static Go binary with no protocol, wire, or schema changes.
- Flag: Not relevant: limiter bounds and bounded shutdown are always-on safety improvements; `--trusted-proxies` is opt-in.
- Rollback: revert to the previous binary and remove `--trusted-proxies` or `WICKET_TRUSTED_PROXIES` if set.
- Repo rules (`AGENTS.md`): "Strict linting", "Commit-per-step workflow" (each step is delivered as one independent commit on the feature branch rather than a separate MR/PR; `(MR)` tags are kept for delta-plan format compatibility), and "Documentation" (update affected Diataxis docs in `docs/reference/configuration.md` and `docs/how-to/deploy.md` in the same commit).

## Steps
- [x] 1. Bound `edge.Limiter` at 10,000 entries with O(1) LRU eviction, add optional `--trusted-proxies` / `WICKET_TRUSTED_PROXIES` with startup validation and warning, and update docs (MR)
  - Done when: unit and integration tests cover the 10,000-entry cap and LRU eviction under flood, trusted-proxy allow/reject/fallback, invalid CIDR startup errors, startup warning when `--client-ip-header` is set without `--trusted-proxies`, and Diataxis configuration/deployment docs are updated (stories 1, 2, 4).
  - Checks: `make lint && make test && make build`
- [ ] 2. Make graceful shutdown close `Broker` and cancel workers immediately, run HTTP drain and bounded worker wait concurrently under `ShutdownTimeout`, keep `App.Close()` bounded with idle peer connection cleanup, update `docs/deltas/roadmap.md`, and delete this plan (MR)
  - Needs: 1
  - Done when: shutdown tests prove `wicket serve` exits within `ShutdownTimeout` even with a blocked background worker while draining HTTP cleanly (stories 3, 4); useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make lint && make test && make test-e2e && make build`
