---
title: Command line and configuration
description: Commands, flags, environment variables, data directory layout, and HTTP endpoints.
order: 1
---

## Commands

| Command | Description |
| --- | --- |
| `wicket serve` | Start the server. This is the default if you give no command. |
| `wicket recover --data-dir <dir>` | Print a one-time recovery token that expires in 15 minutes. The server must be initialized. Requires `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE`. |
| `wicket keygen` | Print a freshly generated 64-character hex key encryption key (32 bytes). |
| `wicket rotate-kek --db <path> --old-key-file <path> --new-key-file <path>` | Re-wrap the database DEK from the old KEK to the new KEK without re-encrypting data rows. |
| `wicket rotate-key --db <path>` | Generate a new server signing key, record the dual-signed rotation chain, and queue `RotateKey` notifications for all contacts and group peers. Requires `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE`. |
| `wicket healthcheck` | Call `/healthz` on the local listener. Exit with an error if the status is not 200. Reads `--domain`, `--listen`, `--tls-cert`, and `--tls-key`. |
| `wicket version` | Print the Wicket version, commit, and build date. |

## Settings

You can set each flag with a `WICKET_*` environment variable. A flag overrides its environment variable.

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--data-dir` | `WICKET_DATA_DIR` | `./data` | Directory for `wicket.db` and `certs/`. Wicket sets the directory to mode 0700 and `wicket.db` to 0600. |
| `--domain` | `WICKET_DOMAIN` | | Hostname for automatic Let's Encrypt TLS on `:443` and `:80`. |
| `--listen` | `WICKET_LISTEN` | `:8080` | Listen address when `--domain` is not set. |
| `--public-url` | `WICKET_PUBLIC_URL` | | Public HTTPS origin. Required when `--domain` is not set. |
| `--tls-cert` | `WICKET_TLS_CERT` | | Path to a TLS certificate PEM file. |
| `--tls-key` | `WICKET_TLS_KEY` | | Path to a TLS private key PEM file. |
| `--client-ip-header` | `WICKET_CLIENT_IP_HEADER` | | Request header that holds the client IP for rate limits. See [Client IP header](#client-ip-header). Empty means use the connection address. |
| `--trusted-proxies` | `WICKET_TRUSTED_PROXIES` | | Comma-separated proxy IP addresses or CIDRs (for example, `127.0.0.1,10.0.0.0/8,fd00::/8`) allowed to supply `--client-ip-header`. |
| `--allow-private-peers` | `WICKET_ALLOW_PRIVATE_PEERS` | `false` | Allow peers on loopback and private network addresses. For local tests only. |
| | `WICKET_KEY_ENCRYPTION_KEY` | | Hex-encoded 32-byte (64-character) key encryption key (KEK) for at-rest SQLite encryption. Required unless `WICKET_KEY_ENCRYPTION_KEY_FILE` is set. Generate one with `wicket keygen`. |
| | `WICKET_KEY_ENCRYPTION_KEY_FILE` | | Path to a file containing the 64-character hex KEK (whitespace trimmed). Do not set both this and `WICKET_KEY_ENCRYPTION_KEY`. |
| | `WICKET_PREVIOUS_KEY_ENCRYPTION_KEY` | | Optional previous 64-character hex KEK. When set during KEK rotation, Wicket unwraps the database key with the previous KEK on startup and atomically re-wraps it under the current KEK. Remove after rotation completes. |
| | `WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE` | | Optional path to a file containing the previous 64-character hex KEK for startup-time re-wrap. Do not set both this and `WICKET_PREVIOUS_KEY_ENCRYPTION_KEY`. |
| | `WICKET_SETUP_TOKEN` | | One-time first-run setup token. Ignored after setup. |
| | `WICKET_RECOVERY_TOKEN` | | One-time recovery token. Ignored after use. |

### Client IP header

- The header must hold exactly one IP, for example `Fly-Client-IP`, `X-Real-IP`, or `CF-Connecting-IP`.
- Do not use `X-Forwarded-For`.
- Set this flag only if your proxy always overwrites the header. If it does not, clients can set their own IP and avoid rate limits.
- Set `--trusted-proxies` (or `WICKET_TRUSTED_PROXIES`) to the IP addresses or CIDRs of your reverse proxy. When set, Wicket trusts `--client-ip-header` only from matching remote addresses and falls back to the connection address for other peers.
- Wicket accepts single IPv4 or IPv6 addresses (treated as `/32` or `/128`) and CIDR prefixes. Invalid entries fail startup and name the invalid entry.
- If `--client-ip-header` is set without `--trusted-proxies`, Wicket keeps trusting the header and logs a startup warning recommending `--trusted-proxies`.

### Key encryption key (KEK)

`WICKET_KEY_ENCRYPTION_KEY` and `WICKET_KEY_ENCRYPTION_KEY_FILE`:

- Exactly one must be set for `wicket serve`, `wicket recover`, and `wicket rotate-key`. Setting both fails startup.
- Must contain 64 hex characters (32 bytes). Leading and trailing whitespace is trimmed.
- Wicket keeps the KEK in memory only and uses it to wrap an internal data encryption key (DEK) stored in `server_dek`.
- If the KEK is missing, malformed, or does not match the database's `server_dek`, Wicket logs `kek_startup_error` and exits non-zero.
- To rotate the KEK, generate a new key with `wicket keygen`, write both keys to mode-0600 files, run `wicket rotate-kek --db <path> --old-key-file <old> --new-key-file <new>`, update the configured env var or file, and restart.

### Server signing-key rotation

To rotate the server signing key from the CLI, set `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE` and run `wicket rotate-key --db <path>`. Wicket generates a new signing key, revokes any pending 1-on-1 invites, stores a dual-signed `KeyRotationStatement` linking the old and new keys, and queues `RotateKey` notifications in `control_outbox` for every contact and group-only peer. Running `wicket serve` delivers the queued notifications automatically. Owners can also trigger rotation from PWA Settings via `ClientService.RotateServerKey` with recent passkey step-up authentication.

### Setup and recovery tokens

`WICKET_SETUP_TOKEN` and `WICKET_RECOVERY_TOKEN`:

- Must have at least 32 characters.
- Expire 24 hours after the first start with that value. To replace an expired token, set a new value and restart.

If you do not set `WICKET_SETUP_TOKEN`, Wicket generates a setup token and prints it at startup.

## Data directory

| Path | Content |
| --- | --- |
| `wicket.db` | SQLite database (WAL mode) with accounts, keys, contacts, and messages. |
| `certs/` | Let's Encrypt certificates when you use `--domain`. |

## Endpoints

| Path | Description |
| --- | --- |
| `/healthz` | Health check. Returns 200 when the server runs. |
| `/invite` | Landing page for invite links. |
