# Roadmap

High-level user stories for planned future Wicket features. Detailed design happens when a feature moves into an active delta plan.

## Messaging and Organization

### File Attachments
- As an owner, I want to attach photos and files to 1-on-1 and group messages, so that I can share documents and media without leaving Wicket.
- As an owner, I want safe inline previews for images and explicit downloads for other files, so that I can inspect attachments safely.
- As an operator, I want configurable attachment size and storage limits, so that peers cannot exhaust my server's disk space.
- As an owner, I want unauthorized or corrupted attachments to be rejected before they reach my conversations.

### Unread Badges
- As an owner, I want each conversation in the chat list to show a quiet unread count when new messages arrive while it is closed, so that I can see what needs attention at a glance.
- As an owner, I want my read state synced across my devices, so that reading a conversation on my phone clears the badge on my laptop too.
- As an owner, I want to be able to mark a conversation as unread, so that I can return to it later.
- As an owner, I want my read state to stay private to me rather than sending read receipts to remote contacts.

### Message Search
- As an owner, I want to search message text across all conversations or inside the current conversation, so that I can jump directly to a past message without scrolling.
- As an owner, I want to filter the chat list by contact name, group name, or server domain, so that I can open the right conversation with minimal typing.
- As an owner, I want search results to show conversation context, sender, timestamp, and a highlighted snippet, so that I can recognize the right result before opening it.

### Group Pinned Notes
- As a group admin, I want to set, edit, or clear a single short pinned note for a group, so that members have key reference context (links, rules, meeting times) without scrolling through old messages.
- As a group member, I want to see the pinned note as a quiet banner at the top of the group thread and collapse or dismiss it locally, so that it never interrupts reading or writing messages.
- As a group member, I want pinned note updates to stay consistent across all active members even when edited around the same time.

## Resilience and Self-Hosting

### Offline Group Catch-Up
- As a group member, I want my server to catch up on missed membership changes after being offline for more than a week, so that my roster, roles, and group name match active members without leaving and getting re-invited.
- As a group member, I want my server to detect when I was removed during an outage and mark the group read-only, so that I stop sending messages to a group I am no longer part of.
- As a group member, I want only verified members of a group to be able to request catch-up data, so that outsiders cannot enumerate group membership or history.

### Domain Migration
- As an operator, I want to move my Wicket server from an old domain to a new domain and announce the move to my contacts, so that nobody has to re-link from scratch.
- As an owner, I want my contacts, conversations, and message history to stay intact after either I or a contact moves to a new domain.
- As an owner, I want my server to accept messages addressed to the old domain during a grace period, so that messages in transit during a move are not lost.
- As a contact, I want a domain change to be accepted only when proven by the contact's existing identity and verified at the new domain, so that nobody can redirect a contact.
- As an owner, I want a smooth way to sign in on the new domain after moving.

### Next-Generation Group Membership
- As a group member, I want Wicket's group membership model to scale gracefully to larger and more concurrent groups with strong forward secrecy and post-compromise security, without losing self-hosted simplicity.
