---
title: Deploy Wicket
description: Run Wicket as a binary, behind a reverse proxy, with Docker Compose, or on Fly.io.
order: 1
---

Wicket runs as one static binary with one data directory. Your server must have a public HTTPS URL that your contacts' servers can reach.

All options read the same settings. See [Command line and configuration](../reference/configuration.md).

## Download and verify a binary

Download the archive for your platform (`linux_amd64`, `linux_arm64`, or `darwin_arm64`) and `checksums.txt` from [GitHub Releases](https://github.com/wicketorg/wicket/releases).

1. Verify the SHA-256 checksum (on macOS without `sha256sum`, use `shasum -a 256 -c checksums.txt --ignore-missing`):

   ```sh
   sha256sum -c checksums.txt --ignore-missing
   ```

2. Verify the SLSA build provenance attestation with the GitHub CLI:

   ```sh
   gh attestation verify wicket_vX.Y.Z_linux_amd64.tar.gz --repo wicketorg/wicket
   ```

3. Extract the binary and check its version:

   ```sh
   tar -xzf wicket_vX.Y.Z_linux_amd64.tar.gz
   ./wicket version
   ```

To build from source instead, see [Develop Wicket](develop.md) and run `make build`.

## Generate the key encryption key (KEK)

Wicket requires a 32-byte key encryption key (KEK) to protect server private keys, peer URLs, and other sensitive server data at rest in `wicket.db`. Generate it once before first start:

```sh
./wicket keygen > ./kek.key
chmod 600 ./kek.key
```

You can also generate it with Docker (`docker run --rm ghcr.io/wicketorg/wicket:latest keygen > ./kek.key`) or run `openssl rand -hex 32 > ./kek.key`.

Provide the key with either `WICKET_KEY_ENCRYPTION_KEY_FILE` (recommended) or `WICKET_KEY_ENCRYPTION_KEY`, but not both. Wicket fails to start if the key is missing, malformed, or does not match the database.

## Binary with automatic TLS

Use this option when Wicket can bind to ports 443 and 80 directly. Wicket gets a certificate from Let's Encrypt.

1. [Download and verify a binary](#download-and-verify-a-binary).
2. [Generate the KEK](#generate-the-key-encryption-key-kek) and save it to `./kek.key`.
3. Point a DNS record for your domain to the server.
4. Start Wicket:

   ```sh
   WICKET_KEY_ENCRYPTION_KEY_FILE=./kek.key ./wicket serve \
     --data-dir ./data \
     --domain chat.example.com
   ```

5. [Finish the first-run setup](#finish-the-first-run-setup).

## Binary behind a reverse proxy

Use this option when a reverse proxy (for example, Caddy or nginx) terminates TLS.

1. [Download and verify a binary](#download-and-verify-a-binary).
2. [Generate the KEK](#generate-the-key-encryption-key-kek) and save it to `./kek.key`.
3. Start Wicket:

   ```sh
   WICKET_KEY_ENCRYPTION_KEY_FILE=./kek.key ./wicket serve \
     --data-dir ./data \
     --listen :8080 \
     --public-url https://chat.example.com
   ```

4. Configure the proxy to send `https://chat.example.com` to `localhost:8080`.
5. To apply rate limits per client, set `--client-ip-header` to a header that your proxy always overwrites (for example, `X-Real-IP`), and set `--trusted-proxies` to your proxy IP or CIDR (for example, `127.0.0.1`). If `--trusted-proxies` is unset, Wicket trusts the header from any address and logs a startup warning. Read the warning for these flags in the [configuration reference](../reference/configuration.md) first.
6. [Finish the first-run setup](#finish-the-first-run-setup).

To serve TLS from Wicket with your own certificate, add `--tls-cert` and `--tls-key`.

## Docker Compose

`docker-compose.yml` pulls the multi-arch (`linux/amd64`, `linux/arm64`) image `ghcr.io/wicketorg/wicket:latest`. To pin a specific version, replace `:latest` with `:vX.Y.Z` or `:vX.Y` in `docker-compose.yml`.

1. Optional: verify the container image SLSA build provenance attestation before pulling:

   ```sh
   gh attestation verify oci://ghcr.io/wicketorg/wicket:vX.Y.Z --repo wicketorg/wicket
   ```

2. [Generate the KEK](#generate-the-key-encryption-key-kek) and save it to `./kek.key` (mode `0600`). `docker-compose.yml` mounts `./kek.key` at `/run/secrets/wicket_kek` and sets `WICKET_KEY_ENCRYPTION_KEY_FILE`.
3. Start Wicket with your public HTTPS URL. The `wicket_data` volume keeps the data:

   ```sh
   WICKET_PUBLIC_URL=https://chat.example.com docker compose up -d
   ```

4. Configure your reverse proxy to send traffic to port 8080. To use a different host port, set `WICKET_PORT`.
5. Read the setup token from the logs:

   ```sh
   docker compose logs wicket
   ```

6. [Finish the first-run setup](#finish-the-first-run-setup).

Configure containers with `WICKET_*` environment variables, not command flags. The container health check reads the environment only.

## Fly.io

1. Create the app without a deploy:

   ```sh
   fly launch --no-deploy --copy-config
   ```

2. [Generate the KEK](#generate-the-key-encryption-key-kek).
3. Create the volume for `/data` and set your public URL and KEK secret:

   ```sh
   fly volumes create wicket_data --size 1 --region iad
   fly secrets set \
     WICKET_PUBLIC_URL=https://<your-app>.fly.dev \
     WICKET_KEY_ENCRYPTION_KEY=<64-hex-char-kek>
   ```

4. Deploy and read the setup token from the logs:

   ```sh
   fly deploy
   fly logs
   ```

5. [Finish the first-run setup](#finish-the-first-run-setup).

`fly.toml` sets `WICKET_CLIENT_IP_HEADER=Fly-Client-IP`, so rate limits apply per client.

## Finish the first-run setup

On first start, Wicket prints a one-time setup token:

```text
First-run setup token: <token> (expires in 24 h; restart for a new token)
```

1. Open your public URL in a browser.
2. Paste the token into "Bootstrap token".
3. Enter your display name.
4. Select "Create passkey & finish setup".
5. Print or save your Recovery Kit and confirm you saved it. You need this kit to restore encrypted chat history, group names, and contact nicknames if you lose all unlocked devices.

To supply your own token, set `WICKET_SETUP_TOKEN` (at least 32 characters) before the first start.

Next: [Link a contact](link-contact.md).

## Back up your server

The server state is in the data directory: `wicket.db` (with its WAL files) and `certs/`. Stop Wicket before you copy the directory, or copy all of it at the same time.

Back up your KEK separately from `wicket.db`:

- Do not store `kek.key` inside the data directory or in the same backup archive as `wicket.db`.
- If you lose the KEK, Wicket cannot unwrap its database encryption key or start with that database backup.
- Keeping the KEK separate ensures a leaked database backup does not expose server private keys or peer URLs.

## Upgrade Wicket

Before upgrading, check the release notes on [GitHub Releases](https://github.com/wicketorg/wicket/releases) for breaking changes and [back up your server](#back-up-your-server).

### Binary

1. [Download and verify the new release binary](#download-and-verify-a-binary).
2. Stop the running Wicket process.
3. Replace the `wicket` binary with the new version and start Wicket.
4. Confirm the new version with `./wicket version` or in authenticated Settings.

### Docker Compose

1. Optional: verify the new image attestation:

   ```sh
   gh attestation verify oci://ghcr.io/wicketorg/wicket:vX.Y.Z --repo wicketorg/wicket
   ```

2. If you pinned a tag in `docker-compose.yml`, update it to the new release tag.
3. Pull the image and recreate the container (pass the same `WICKET_PUBLIC_URL` if it is not set in `.env`):

   ```sh
   docker compose pull
   WICKET_PUBLIC_URL=https://chat.example.com docker compose up -d
   ```

4. Confirm the new version in authenticated Settings or with `docker compose exec wicket wicket version`.

## Rotate the key encryption key

Rotating the KEK re-wraps the internal database encryption key without re-encrypting existing rows.

### Docker Compose

1. Generate a new KEK in a mode-`0600` file:

   ```sh
   docker compose run --rm --no-deps wicket keygen > ./new-kek.key
   chmod 600 ./new-kek.key
   ```

2. Move the old key aside and put the new key in `./kek.key`, keeping both mode `0600`:

   ```sh
   mv ./kek.key ./old-kek.key
   mv ./new-kek.key ./kek.key
   ```

3. Temporarily mount `./old-kek.key` at `/run/secrets/wicket_prev_kek` and set `WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE=/run/secrets/wicket_prev_kek`, then restart:

   ```sh
   docker compose up -d
   ```

   On startup, Wicket unwraps the database key with the previous KEK, re-wraps it with the new KEK, and logs `kek_startup_rotated`.

4. Confirm `/healthz` passes, remove the temporary previous-KEK mount and env var, restart once more (`docker compose up -d`), replace your separate KEK backup, and securely delete `./old-kek.key`.

### Fly.io

1. Generate a new 64-character hex KEK (for example, `openssl rand -hex 32`).
2. Set the new KEK as `WICKET_KEY_ENCRYPTION_KEY` and the old KEK as `WICKET_PREVIOUS_KEY_ENCRYPTION_KEY` in one command (which triggers a single restart):

   ```sh
   fly secrets set \
     WICKET_KEY_ENCRYPTION_KEY=<new-64-hex-char-kek> \
     WICKET_PREVIOUS_KEY_ENCRYPTION_KEY=<old-64-hex-char-kek>
   ```

   On startup, Wicket re-wraps the database key under the new KEK and logs `kek_startup_rotated`.

3. Confirm `/healthz` passes, then remove the temporary previous-KEK secret and update your separate KEK backup:

   ```sh
   fly secrets unset WICKET_PREVIOUS_KEY_ENCRYPTION_KEY
   ```

### Host binary (offline)

1. Generate a new KEK in a mode-`0600` file:

   ```sh
   ./wicket keygen > ./new-kek.key
   chmod 600 ./new-kek.key
   ```

2. Stop Wicket so no other process writes to `wicket.db`.
3. Re-wrap the database encryption key using the old and new key files (keep both files mode `0600`):

   ```sh
   ./wicket rotate-kek \
     --db ./data/wicket.db \
     --old-key-file ./kek.key \
     --new-key-file ./new-kek.key
   ```

4. Update your deployment secret or `WICKET_KEY_ENCRYPTION_KEY_FILE` to use the new key.
5. Start Wicket and confirm it passes `/healthz`.
6. Replace your separate KEK backup with the new key, then securely delete the old key file.

## Rotate the server signing key

Rotate your server's `mldsa65-ed25519-v1` signing key without forcing contacts to re-link. For how rotation and grace periods work, see [How Wicket works](../explanation/how-wicket-works.md#verifiable-server-signing-key-rotation). Rotating revokes any pending 1-on-1 invites.

### From PWA Settings

1. Open Settings in an authenticated browser session.
2. Under "Server key", select "Rotate server key".
3. Select "Confirm rotation". Complete the recent passkey sign-in prompt if asked.

### From the CLI

1. Run `rotate-key` with your configured KEK:

   ```sh
   WICKET_KEY_ENCRYPTION_KEY_FILE=./kek.key ./wicket rotate-key --db ./data/wicket.db
   ```

2. Start (or keep running) `wicket serve` so the queued `RotateKey` notifications are delivered to contacts and group-only peers.

On Docker Compose, run the command through the entrypoint with `docker compose exec wicket docker-entrypoint.sh rotate-key --db /data/wicket.db`. On Fly.io, run it inside `fly ssh console` as the `wicket` user against `/data/wicket.db`.
