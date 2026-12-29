---
title: Recover access
description: Unlock encrypted messages with passkey fast-unlock, QR device pairing, or your Recovery Kit, and recover lost passkeys from the server.
order: 4
---

Use the matching procedure below depending on what you need to unlock or recover. For how the Master Key, Recovery Kit, PRF, and pairing work together, see [How Wicket works](../explanation/how-wicket-works.md#single-owner-identity-and-encrypted-history-vault).

## Unlock with WebAuthn PRF fast-unlock

On browsers and passkeys that support the WebAuthn Level 3 PRF extension, you can wrap your Master Key with your passkey for fast unlock on new or cleared browser sessions.

To enable it on an unlocked browser:

1. Open Settings.
2. Under "Encryption & recovery", select "Enable passkey fast-unlock".
3. Complete the passkey prompt.

When another browser session is locked and PRF is configured:

1. In the locked banner ("Messages are locked on this browser"), select "Unlock with passkey".
2. Complete the passkey prompt.

Your browser unwraps the Master Key locally and caches a non-extractable key in IndexedDB. If your browser or passkey does not support PRF, use QR device pairing or your Recovery Kit instead.

## Pair a new device with a one-time code

If you already have one unlocked browser session, pair a second signed-in browser without entering your Recovery Kit:

1. On the new (locked) browser, select "Pair device" in the locked banner. It displays a one-time QR code, a copyable `wicket-pair-v2:...` pairing code, and a 16-character confirmation code (SAS).
2. On your unlocked device, open Settings, and under "Encryption & recovery", select "Pair another device".
3. Scan the QR code or paste the `wicket-pair-v2:...` pairing code.
4. Check that the 16-character confirmation code matches the code on the new browser, then approve sending.

Each pairing session works one time only and expires after 2 minutes. If it expires, start a new pairing session on the new browser.

## Restore encrypted history with your Recovery Kit

Your printable Recovery Kit holds the encoded Master Key (grouped 4-character text and a `wicket-recovery:v1:...` QR code) generated during first-run setup. It is required to restore encrypted chat history, group names, and contact nicknames after losing all unlocked devices or running `wicket recover`.

To unlock a browser with your Recovery Kit:

1. Sign in to Wicket on the new browser.
2. In the locked banner, select "Use Recovery Kit".
3. Enter your grouped Recovery Kit key (or scan/paste the `wicket-recovery:v1:...` QR URI) and submit.

Your browser derives your owner E2EE identity and decryption keys locally, caches a non-extractable key in IndexedDB, and decrypts your Encrypted History Vault, group names, and local contact nicknames.

To print or view your kit again from an unlocked browser, open Settings and select "View Recovery Kit" under "Encryption & recovery".

## Recover lost passkeys from the server

Use this procedure if you lost all your passkeys. You need shell access to the server.

Recovering a passkey restores sign-in access only. Afterward, use WebAuthn PRF fast-unlock, QR pairing from an unlocked device, or your Recovery Kit to decrypt your chat history, group names, and contact nicknames.

1. Generate a recovery token (requires `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE` to match your server configuration):

   | Deployment | Command |
   | --- | --- |
   | Binary | `WICKET_KEY_ENCRYPTION_KEY_FILE=./kek.key ./bin/wicket recover --data-dir ./data` |
   | Docker Compose | `docker compose exec wicket docker-entrypoint.sh recover --data-dir /data` |
   | Fly.io | `fly ssh console -C "su-exec wicket /usr/local/bin/wicket recover --data-dir /data"` |

   The output is:

   ```text
   Recovery token: <token>
   Expires at:     <time>
   ```

2. Open your Wicket URL in a browser and select "Recover with token".
3. Paste the token, enter an optional passkey name, and select "Register new passkey".
4. Unlock your messages using passkey fast-unlock, QR device pairing, or your Recovery Kit.

The token works one time only and expires after 15 minutes. If it expires, run the command again.

If you cannot run commands on the server, set `WICKET_RECOVERY_TOKEN` (at least 32 characters) and restart Wicket. This token expires 24 hours after the start.

After you recover access, delete the lost passkeys in Settings. See [Manage passkeys](manage-passkeys.md).
