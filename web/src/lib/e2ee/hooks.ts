import { useEffect, useRef, useState } from "react";
import type {
  Contact,
  Conversation,
  GroupInvite,
  Message,
} from "../../gen/wicket/v1/client_pb";
import { useE2EE } from "./context";
import {
  DECRYPTING_PREVIEW,
  ENCRYPTED_PREVIEW_LOCKED,
  HISTORY_DECRYPT_CHUNK_SIZE,
  UNDECRYPTABLE_TEXT,
} from "./manager";

function sameStringMap(
  a: ReadonlyMap<string, string>,
  b: ReadonlyMap<string, string>,
): boolean {
  if (a.size !== b.size) {
    return false;
  }
  for (const [k, v] of a) {
    if (b.get(k) !== v) {
      return false;
    }
  }
  return true;
}

function updateMapIfChanged(
  setter: React.Dispatch<React.SetStateAction<Map<string, string>>>,
  next: Map<string, string>,
): void {
  setter((prev) => (sameStringMap(prev, next) ? prev : next));
}

export function useDecryptedMessages(
  messages: readonly Message[],
  chunkSize = HISTORY_DECRYPT_CHUNK_SIZE,
): ReadonlyMap<string, string> {
  const { manager, status, version } = useE2EE();
  const [texts, setTexts] = useState<Map<string, string>>(() => new Map());
  const messagesRef = useRef(messages);
  messagesRef.current = messages;

  const sig = messages
    .map(
      (m) =>
        `${m.conversationId}:${m.id}:${m.vaultCiphertext.byteLength}:${m.transitPayload?.ciphertext.byteLength ?? 0}:${m.isSystem ? 1 : 0}`,
    )
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const currentMessages = messagesRef.current;
    if (!sig || currentMessages.length === 0 || version < 0) {
      updateMapIfChanged(setTexts, new Map());
      return;
    }

    const initial = new Map<string, string>();
    const pending: Message[] = [];
    for (const msg of currentMessages) {
      if (msg.isSystem) {
        continue;
      }
      const cached = manager.getCachedMessageText(msg.conversationId, msg.id);
      if (cached !== undefined) {
        initial.set(msg.id, cached);
      } else if (status !== "unlocked") {
        initial.set(msg.id, ENCRYPTED_PREVIEW_LOCKED);
      } else {
        pending.push(msg);
      }
    }
    updateMapIfChanged(setTexts, initial);

    if (pending.length === 0 || status !== "unlocked") {
      return;
    }

    void manager
      .decryptMessagesChunked(pending, chunkSize, (partial) => {
        if (cancelled) {
          return;
        }
        setTexts((prev) => {
          let changed = false;
          const next = new Map(prev);
          for (const [id, text] of partial) {
            if (next.get(id) !== text) {
              next.set(id, text);
              changed = true;
            }
          }
          return changed ? next : prev;
        });
      })
      .catch(() => {});

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, version, chunkSize]);

  return texts;
}

export function useDecryptedGroupNames(
  conversations: readonly Conversation[],
): ReadonlyMap<string, string> {
  const { manager, status, version } = useE2EE();
  const [names, setNames] = useState<Map<string, string>>(() => new Map());
  const conversationsRef = useRef(conversations);
  conversationsRef.current = conversations;

  const sig = conversations
    .filter((c) => c.kind === "group")
    .map((c) => `${c.id}:${c.encryptedName.byteLength}`)
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const groups = conversationsRef.current.filter((c) => c.kind === "group");
    if (!sig || groups.length === 0 || version < 0) {
      updateMapIfChanged(setNames, new Map());
      return;
    }

    const seeded = new Map<string, string>();
    const pending: Conversation[] = [];
    for (const g of groups) {
      const cached = manager.getCachedGroupName(g.id);
      if (cached !== undefined) {
        seeded.set(g.id, cached);
      } else if (status === "unlocked" && g.encryptedName.byteLength > 0) {
        pending.push(g);
      }
    }
    updateMapIfChanged(setNames, seeded);

    if (pending.length === 0 || status !== "unlocked") {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const g of pending) {
        try {
          const decrypted = await manager.decryptGroupNameBlob(
            g.id,
            g.encryptedName,
          );
          if (decrypted !== null) {
            next.set(g.id, decrypted);
          }
        } catch {
          // Skip undecryptable group name without rejecting the loop.
        }
      }
      if (!cancelled) {
        updateMapIfChanged(setNames, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, version]);

  return names;
}

export function useDecryptedInviteNames(
  invites: readonly GroupInvite[],
  contacts: readonly Contact[],
): ReadonlyMap<string, string> {
  const { manager, status, version } = useE2EE();
  const [names, setNames] = useState<Map<string, string>>(() => new Map());
  const invitesRef = useRef(invites);
  const contactsRef = useRef(contacts);
  invitesRef.current = invites;
  contactsRef.current = contacts;

  const sig = invites
    .map(
      (i) =>
        `${i.inviteId}:${i.groupId}:${i.encryptedName.byteLength}:${i.encryptedMetadataKey?.ciphertext.byteLength ?? 0}`,
    )
    .join("|");
  const contactsSig = contacts.map((c) => c.id).join("|");

  useEffect(() => {
    let cancelled = false;
    const currentInvites = invitesRef.current;
    if (!sig || currentInvites.length === 0 || version < 0) {
      updateMapIfChanged(setNames, new Map());
      return;
    }
    const currentContacts = contactsSig ? contactsRef.current : [];

    const seeded = new Map<string, string>();
    const pending: GroupInvite[] = [];
    for (const inv of currentInvites) {
      const cached = manager.getCachedGroupName(inv.groupId);
      if (cached !== undefined) {
        seeded.set(inv.inviteId, cached);
      } else if (status === "unlocked") {
        pending.push(inv);
      }
    }
    updateMapIfChanged(setNames, seeded);

    if (pending.length === 0 || status !== "unlocked") {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const inv of pending) {
        try {
          const decrypted = await manager.decryptGroupInviteMetadata(
            inv,
            currentContacts,
          );
          if (decrypted !== null) {
            next.set(inv.inviteId, decrypted);
          }
        } catch {
          // Skip undecryptable invite metadata without rejecting the loop.
        }
      }
      if (!cancelled) {
        updateMapIfChanged(setNames, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, contactsSig, status, version]);

  return names;
}

export function useDecryptedContactNames(
  contacts: readonly {
    id: string;
    displayName: string;
    encryptedNickname: Uint8Array;
  }[],
): ReadonlyMap<string, string> {
  const { manager, status, version } = useE2EE();
  const [names, setNames] = useState<Map<string, string>>(() => new Map());
  const contactsRef = useRef(contacts);
  contactsRef.current = contacts;

  const sig = contacts
    .map((c) => `${c.id}:${c.displayName}:${c.encryptedNickname.byteLength}`)
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const currentContacts = contactsRef.current;
    if (!sig || currentContacts.length === 0 || version < 0) {
      updateMapIfChanged(setNames, new Map());
      return;
    }

    const seeded = new Map<string, string>();
    const pending: (typeof currentContacts)[number][] = [];
    for (const c of currentContacts) {
      if (!c.id) {
        continue;
      }
      const cached = manager.getCachedContactNickname(c.id);
      if (cached !== undefined) {
        seeded.set(c.id, cached);
      } else if (status === "unlocked" && c.encryptedNickname.byteLength > 0) {
        pending.push(c);
      } else {
        seeded.set(c.id, c.displayName);
      }
    }
    updateMapIfChanged(setNames, seeded);

    if (pending.length === 0 || status !== "unlocked") {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const c of pending) {
        try {
          const label = await manager.decryptNickname(c);
          next.set(c.id, label);
        } catch {
          next.set(c.id, c.displayName);
        }
      }
      if (!cancelled) {
        updateMapIfChanged(setNames, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, version]);

  return names;
}

export function useDecryptedSystemEventNames(
  groupId: string,
  messages: readonly Message[],
): ReadonlyMap<string, string> {
  const { manager, status, version } = useE2EE();
  const [names, setNames] = useState<Map<string, string>>(() => new Map());
  const messagesRef = useRef(messages);
  messagesRef.current = messages;

  const sig = messages
    .filter(
      (m) =>
        m.systemEvent?.type === "GROUP_RENAMED" &&
        m.systemEvent.encryptedNewName.byteLength > 0,
    )
    .map((m) => `${m.id}:${m.systemEvent?.encryptedNewName.byteLength ?? 0}`)
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const renameMsgs = messagesRef.current.filter(
      (m) =>
        m.systemEvent?.type === "GROUP_RENAMED" &&
        m.systemEvent.encryptedNewName.byteLength > 0,
    );
    if (
      !sig ||
      renameMsgs.length === 0 ||
      status !== "unlocked" ||
      version < 0
    ) {
      updateMapIfChanged(setNames, new Map());
      return;
    }

    void (async () => {
      const next = new Map<string, string>();
      for (const m of renameMsgs) {
        const blob = m.systemEvent?.encryptedNewName;
        if (!blob) {
          continue;
        }
        try {
          const decrypted = await manager.decryptGroupNameBlob(groupId, blob);
          if (decrypted !== null) {
            next.set(m.id, decrypted);
          }
        } catch {
          // Skip undecryptable rename event without rejecting the loop.
        }
      }
      if (!cancelled) {
        updateMapIfChanged(setNames, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [groupId, manager, sig, status, version]);

  return names;
}

export function getDisplayTextOrFallback(
  textMap: ReadonlyMap<string, string>,
  messageId: string,
  unlocked: boolean,
  isUndecryptable = false,
): string {
  const value = textMap.get(messageId);
  if (value !== undefined) {
    return value;
  }
  if (!unlocked) {
    return ENCRYPTED_PREVIEW_LOCKED;
  }
  return isUndecryptable ? UNDECRYPTABLE_TEXT : DECRYPTING_PREVIEW;
}
