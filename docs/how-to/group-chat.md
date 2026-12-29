---
title: Use group chat
description: Create groups, invite contacts, manage owners and admins, send direct message requests, and block group-only peers.
order: 6
---

A group connects up to 50 Wicket servers directly. You must link a contact 1-on-1 before inviting them, and keep your browser unlocked to read or send group messages and see decrypted group names. For how group encryption works, see [How Wicket works](../explanation/how-wicket-works.md#sender-keys-and-metadata-keys-for-groups).

## Create a group

1. Open Chats and select "New group".
2. Enter a group name (up to 120 characters).
3. Select one or more 1-on-1 contacts.
4. Select "Create group".

You become the group owner. Your browser creates a group Metadata Key, encrypts the group name, and sends each selected contact a pending group invite containing the pairwise-encrypted Metadata Key. A contact joins only after they accept.

## Accept or decline a group invite

1. Open Chats.
2. Expand the "Pending" section at the top of the chat list.
3. Review the group name (decrypted locally from the invite's Metadata Key), the inviter's name and server domain, the member count, and the current roster.
4. Select "Accept" to join, or "Decline" to reject the invite.

An invite works one time only and expires after 7 days. You see messages sent after you join, not earlier history.

## Manage members and roles

Open the group chat and open the Members panel. Your server appears first. Non-contact members and members with duplicate display names show their verified server domain inline.

- Invite a 1-on-1 contact (owner or admin): select a contact not already in the group and send an invite.
- Revoke a pending invite (owner or admin): open the pending invite and select "Revoke" so the invitee cannot use it to join.
- Rename the group (owner or admin): enter a new name and save. Your browser encrypts the new name under the group's Metadata Key before sending it.
- Promote a member (owner or admin): confirm the prompt to make another member an admin. A group can have multiple admins.
- Demote an admin (owner only): return an admin to a regular member.
- Remove a member (owner or admin): owners can remove admins and members. Admins can remove only regular members and cannot remove the owner or other admins. Removing a member also revokes any pending invites for that member, blocks rejoin with pre-removal invites, and triggers automatic Sender Key and Metadata Key rotation so the removed member cannot read future messages or renames. A removed member keeps a read-only copy of past messages and cannot send new messages.
- Step down from admin (admin only): become a regular member. The owner cannot step down.

To re-add a removed member, an owner or admin must send a new invite.

## Leave a group

1. Open the group chat and open the Members panel.
2. Select "Leave group".
3. If you are the owner or an admin and other members remain, select a successor. The successor becomes owner (if you are the owner) or admin (if you are the last admin).
4. Confirm to leave.

Remaining members automatically rotate their Sender Keys and the group Metadata Key so you cannot read future messages or renames. Your server keeps a read-only copy of the group history and stops sending or receiving new messages for that group.

## Message a group-only member directly

Members you meet only in a group are not 1-on-1 contacts yet. Neither side can send direct messages until a request is accepted.

To send a request:

1. Open the group chat and open the Members panel.
2. Find the member and select "Message directly".

The other person sees your request with the shared group name. The server exchanges only opaque `shared_group_ids`, and your browser resolves the decrypted group names locally. If you both send requests at the same time, Wicket accepts them automatically and opens the direct conversation.

To cancel an outgoing request:

1. Open Chats and expand "Pending".
2. Find the outgoing request and select "Cancel".

Pending direct message requests expire after 30 days.

To respond to an incoming request:

1. Open Chats and expand "Pending".
2. Review the requester's name, server domain, and shared group name(s) (resolved locally from `shared_group_ids`).
3. Select "Accept" to add them as a 1-on-1 contact and open a direct conversation, or "Decline" to ignore the request.

Declining a request is silent. Wicket does not notify the requester and ignores repeat requests from that server.

## Block or unblock a group-only member

If a group-only member sends unwanted messages, events, or direct message requests, you can block their server locally.

1. Open the group chat and open the Members panel.
2. Find the member and select "Block".

Your server rejects group messages, group events, and direct message requests from the blocked server. To receive messages and requests from that server again, open the Members panel and select "Unblock".

## Retry a failed group message

If one member's server is offline or rejects a message, delivery still completes for the other members.

1. In the chat thread, check the inline delivery status on your message (for example, "Failed for 1 member").
2. Right-click, double-click, or double-tap the message and select "Details" to see which member servers did not receive the message.
3. Select "Retry" to send the message again to failed recipients only.
