---
title: Link a contact
description: Create, accept, and revoke single-use invites, remove contacts, and troubleshoot linking errors.
order: 2
---

You and your contact each need a Wicket server. One of you creates an invite, and the other accepts it.

## Create an invite

1. Open Contacts.
2. Under "Invite someone", enter an optional label (for example, `Bob`) and select "Create invite".
3. Send the invite to your contact with "Share invite", "Copy link", or "Copy code".

Use a channel that you trust, for example in person or in an end-to-end encrypted messenger. The invite contains your server's key fingerprint. If an attacker changes the invite on the way, they can make your contact link to a different server.

An invite works one time only and expires after 24 hours.

## Accept an invite

1. Open Contacts.
2. Paste the link or code into the "Add contact" field.
3. Select "Add contact".

Both forms work:

```text
https://alice.example.com/invite#<token>:<fingerprint>
alice.example.com#<token>:<fingerprint>
```

The contact then shows on both servers.

## Revoke an invite

Pending invites show under "Invite someone". Select "Revoke" next to an invite that you do not want used.

## Remove a contact

Remove the contact on the Contacts page.

- If the contact shares no groups with you (active or past), Wicket deletes the contact's keys, the conversation, and all its messages from your server.
- If the contact shares a group with you, Wicket removes them as a 1-on-1 contact and deletes only the direct conversation. Their server key stays on your server so group membership and history remain readable with sender attribution.

Wicket does not tell the contact. To chat 1-on-1 again, link again with a new invite or accept a direct message request from a shared group.

## Troubleshooting

| Message | Cause | Fix |
| --- | --- | --- |
| "Could not add contact. Check the invite and try again." | The invite is incorrect, used, revoked, or expired, or the other server is not reachable. | Ask for a new invite. Make sure that the other server is online at its public URL. |
| "Already a contact at another URL" | You already linked this server under a different URL. | Remove the existing contact, then link again. |
| "Could not verify the contact's server key" | The server at the invite URL does not serve the key that it claims. | Make sure that the URL is correct and that the server is reachable. |
| "Contact key changed; remove the contact and link again" | The contact's server now uses a different key. | Confirm the change with your contact by another channel. Then remove the contact and link again. |

Wicket refuses peers on loopback and private network addresses unless you start it with `--allow-private-peers`. Use this flag for local tests only.
