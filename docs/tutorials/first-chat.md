---
title: Your first chat
description: Run two local Wicket servers, link them with an invite, and send your first message.
order: 1
---

In this tutorial, you run two Wicket servers on your computer, one for Alice and one for Bob. You link them with an invite and send a message. It takes approximately 15 minutes.

## Before you start

You need:

- Go 1.27 or later and Node.js 26 or later. If you use [mise](https://mise.jdx.dev/), run `mise install`.
- [mkcert](https://github.com/FiloSottile/mkcert).
- A browser that supports passkeys, with a passkey provider (for example, your operating system or a password manager).

Clone the repository and go to its root directory.

## 1. Trust the local certificate authority

```sh
mkcert -install
```

You do this one time only. Your browser then trusts the HTTPS certificates that Wicket uses for local servers.

## 2. Start Alice's server

```sh
make dev-instance NAME=alice
```

The first start builds the web app, so it can take a few minutes. Look for these lines in the output:

```text
Instance: alice
URL:      https://alice.wicket.localhost:8441
First-run setup token: <token> (expires in 24 h; restart for a new token)
```

Keep this terminal open.

## 3. Set up Alice's account

1. Open Alice's URL in your browser. The "Set up Wicket" page opens.
2. Paste the setup token from the terminal into "Bootstrap token".
3. Enter `Alice` as the display name.
4. Select "Create passkey & finish setup" and save the passkey.
5. On the Recovery Kit screen, save or print your kit, select "I have saved my Recovery Kit", and continue.

You are now signed in as Alice.

## 4. Start and set up Bob's server

In a second terminal:

```sh
make dev-instance NAME=bob
```

Bob's server gets the next free port, for example `https://bob.wicket.localhost:8442`. Open Bob's URL in a new browser tab and do step 3 again (including confirming Bob's Recovery Kit) with Bob's setup token and the name `Bob`.

Each server has its own origin, so the two tabs keep separate sign-ins and passkeys.

## 5. Invite Bob

1. In Alice's tab, open Contacts.
2. Under "Invite someone", select "Create invite".
3. Select "Copy link".

The link is similar to `https://alice.wicket.localhost:8441/invite#<token>:<fingerprint>`.

## 6. Accept the invite as Bob

1. In Bob's tab, open Contacts.
2. Paste the link into the "Add contact" field.
3. Select "Add contact".

Bob's server contacts Alice's server, and the two servers exchange signed keys. Alice now shows in Bob's contacts, and Bob shows in Alice's contacts.

## 7. Send a message

1. In Bob's tab, open Chats and select Alice.
2. Type a message and send it.
3. Go to Alice's tab. The message is there.

Reply as Alice to see a message go the other way.

## What you did

- You started two independent servers. Each server holds one person's account and data.
- You linked them with a single-use invite that you gave out of band (here, with copy and paste).
- You sent messages directly from one server to the other, with no central service.

To remove the test data, stop both servers and run `make dev-reset`.

## Next steps

- [Deploy Wicket](../how-to/deploy.md) on a server that your contacts can reach.
- Read [How Wicket works](../explanation/how-wicket-works.md).
