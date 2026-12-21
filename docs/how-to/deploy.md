---
title: Deploy Wicket
description: Run Wicket as a binary, behind a reverse proxy, with Docker Compose, or on Fly.io.
order: 1
---

Wicket runs as one static binary with one data directory. Your server must have a public HTTPS URL that your contacts' servers can reach.

All options read the same settings. See [Command line and configuration](../reference/configuration.md).

## Binary with automatic TLS

Use this option when Wicket can bind to ports 443 and 80 directly. Wicket gets a certificate from Let's Encrypt.

1. Build the binary:

   ```sh
   make build
   ```

2. Point a DNS record for your domain to the server.
3. Start Wicket:

   ```sh
   ./bin/wicket serve \
     --data-dir ./data \
     --domain chat.example.com
   ```

4. [Finish the first-run setup](#finish-the-first-run-setup).

## Binary behind a reverse proxy

Use this option when a reverse proxy (for example, Caddy or nginx) terminates TLS.

1. Build the binary with `make build`.
2. Start Wicket:

   ```sh
   ./bin/wicket serve \
     --data-dir ./data \
     --listen :8080 \
     --public-url https://chat.example.com
   ```

3. Configure the proxy to send `https://chat.example.com` to `localhost:8080`.
4. To apply rate limits per client, set `--client-ip-header` to a header that your proxy always overwrites (for example, `X-Real-IP`), and set `--trusted-proxies` to your proxy IP or CIDR (for example, `127.0.0.1`). If `--trusted-proxies` is unset, Wicket trusts the header from any address and logs a startup warning. Read the warning for these flags in the [configuration reference](../reference/configuration.md) first.
5. [Finish the first-run setup](#finish-the-first-run-setup).

To serve TLS from Wicket with your own certificate, add `--tls-cert` and `--tls-key`.

## Docker Compose

1. Start Wicket with your public HTTPS URL. The `wicket_data` volume keeps the data:

   ```sh
   WICKET_PUBLIC_URL=https://chat.example.com docker compose up -d --build
   ```

2. Configure your reverse proxy to send traffic to port 8080. To use a different host port, set `WICKET_PORT`.
3. Read the setup token from the logs:

   ```sh
   docker compose logs wicket
   ```

4. [Finish the first-run setup](#finish-the-first-run-setup).

Configure containers with `WICKET_*` environment variables, not command flags. The container health check reads the environment only.

## Fly.io

1. Create the app without a deploy:

   ```sh
   fly launch --no-deploy --copy-config
   ```

2. Create the volume for `/data` and set your public URL:

   ```sh
   fly volumes create wicket_data --size 1 --region iad
   fly secrets set WICKET_PUBLIC_URL=https://<your-app>.fly.dev
   ```

3. Deploy and read the setup token from the logs:

   ```sh
   fly deploy
   fly logs
   ```

4. [Finish the first-run setup](#finish-the-first-run-setup).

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

To supply your own token, set `WICKET_SETUP_TOKEN` (at least 32 characters) before the first start.

Next: [Link a contact](link-contact.md).

## Back up your server

All state is in the data directory: `wicket.db` (with its WAL files) and `certs/`. Stop Wicket before you copy the directory, or copy all of it at the same time.
