---
title: Recover access
description: Generate a one-time recovery token from the server to regain access when all passkeys are lost.
order: 4
---

Use this procedure if you lost all your passkeys. You need shell access to the server.

1. Generate a recovery token:

   | Deployment | Command |
   | --- | --- |
   | Binary | `./bin/wicket recover --data-dir ./data` |
   | Docker Compose | `docker compose exec -u wicket wicket wicket recover --data-dir /data` |
   | Fly.io | `fly ssh console -C "su-exec wicket /usr/local/bin/wicket recover --data-dir /data"` |

   The output is:

   ```text
   Recovery token: <token>
   Expires at:     <time>
   ```

2. Open your Wicket URL in a browser and select "Recover with token".
3. Paste the token, enter an optional passkey name, and select "Register new passkey".

The token works one time only and expires after 15 minutes. If it expires, run the command again.

If you cannot run commands on the server, set `WICKET_RECOVERY_TOKEN` (at least 32 characters) and restart Wicket. This token expires 24 hours after the start.

After you recover access, delete the lost passkeys in Settings. See [Manage passkeys](manage-passkeys.md).
