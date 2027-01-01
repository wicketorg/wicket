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

const EMPTY_STRING_MAP: ReadonlyMap<string, string> = new Map();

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

function setMapIfChanged(
  setter: React.Dispatch<React.SetStateAction<ReadonlyMap<string, string>>>,
  next: ReadonlyMap<string, string>,
): void {
  setter((prev) => (sameStringMap(prev, next) ? prev : next));
}

function mergeMapIfChanged(
  setter: React.Dispatch<React.SetStateAction<ReadonlyMap<string, string>>>,
  updates: ReadonlyMap<string, string>,
): void {
  setter((prev) => {
    let changed = false;
    const merged = new Map(prev);
    for (const [k, v] of updates) {
      if (merged.get(k) !== v) {
        merged.set(k, v);
        changed = true;
      }
    }
    return changed ? merged : prev;
  });
}

export function useDecryptedMessages(
  messages: readonly Message[],
  chunkSize = HISTORY_DECRYPT_CHUNK_SIZE,
): ReadonlyMap<string, string> {
  const { manager, status, scopeVersions } = useE2EE();
  const scopeVersion = scopeVersions.messages;
  const [values, setValues] = useState<ReadonlyMap<string, string>>(
    () => EMPTY_STRING_MAP,
  );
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
    if (!sig || currentMessages.length === 0 || scopeVersion < 0) {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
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

    setMapIfChanged(setValues, initial);
    if (status !== "unlocked" || pending.length === 0) {
      return;
    }

    void manager
      .decryptMessagesChunked(pending, chunkSize, (partial) => {
        if (cancelled) {
          return;
        }
        mergeMapIfChanged(setValues, partial);
      })
      .then((finalResults) => {
        if (cancelled) {
          return;
        }
        mergeMapIfChanged(setValues, finalResults);
      })
      .catch(() => {});

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, scopeVersion, chunkSize]);

  return values;
}

export function useDecryptedGroupNames(
  conversations: readonly Conversation[],
): ReadonlyMap<string, string> {
  const { manager, status, scopeVersions } = useE2EE();
  const scopeVersion = scopeVersions.groupNames;
  const [values, setValues] = useState<ReadonlyMap<string, string>>(
    () => EMPTY_STRING_MAP,
  );
  const conversationsRef = useRef(conversations);
  conversationsRef.current = conversations;

  const sig = conversations
    .filter((c) => c.kind === "group")
    .map((c) => `${c.id}:${c.encryptedName.byteLength}`)
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const groups = conversationsRef.current.filter((c) => c.kind === "group");
    if (!sig || groups.length === 0 || scopeVersion < 0) {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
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

    setMapIfChanged(setValues, seeded);
    if (status !== "unlocked" || pending.length === 0) {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const g of pending) {
        if (cancelled) {
          return;
        }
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
        setMapIfChanged(setValues, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, scopeVersion]);

  return values;
}

export function useDecryptedInviteNames(
  invites: readonly GroupInvite[],
  contacts: readonly Contact[],
): ReadonlyMap<string, string> {
  const { manager, status, scopeVersions } = useE2EE();
  const scopeVersion = scopeVersions.groupNames;
  const [values, setValues] = useState<ReadonlyMap<string, string>>(
    () => EMPTY_STRING_MAP,
  );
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
    if (!sig || currentInvites.length === 0 || scopeVersion < 0) {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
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

    setMapIfChanged(setValues, seeded);
    if (status !== "unlocked" || pending.length === 0) {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const inv of pending) {
        if (cancelled) {
          return;
        }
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
        setMapIfChanged(setValues, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, contactsSig, status, scopeVersion]);

  return values;
}

export function useDecryptedContactNames(
  contacts: readonly {
    id: string;
    displayName: string;
    encryptedNickname: Uint8Array;
  }[],
): ReadonlyMap<string, string> {
  const { manager, status, scopeVersions } = useE2EE();
  const scopeVersion = scopeVersions.contactNicknames;
  const [values, setValues] = useState<ReadonlyMap<string, string>>(
    () => EMPTY_STRING_MAP,
  );
  const contactsRef = useRef(contacts);
  contactsRef.current = contacts;

  const sig = contacts
    .map((c) => `${c.id}:${c.displayName}:${c.encryptedNickname.byteLength}`)
    .join("|");

  useEffect(() => {
    let cancelled = false;
    const currentContacts = contactsRef.current;
    if (!sig || currentContacts.length === 0 || scopeVersion < 0) {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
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

    setMapIfChanged(setValues, seeded);
    if (status !== "unlocked" || pending.length === 0) {
      return;
    }

    void (async () => {
      const next = new Map(seeded);
      for (const c of pending) {
        if (cancelled) {
          return;
        }
        try {
          const label = await manager.decryptNickname(c);
          next.set(c.id, label);
        } catch {
          next.set(c.id, c.displayName);
        }
      }
      if (!cancelled) {
        setMapIfChanged(setValues, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [manager, sig, status, scopeVersion]);

  return values;
}

export function useDecryptedSystemEventNames(
  groupId: string,
  messages: readonly Message[],
): ReadonlyMap<string, string> {
  const { manager, status, scopeVersions } = useE2EE();
  const scopeVersion = scopeVersions.groupNames;
  const [values, setValues] = useState<ReadonlyMap<string, string>>(
    () => EMPTY_STRING_MAP,
  );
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
    if (!sig || renameMsgs.length === 0 || scopeVersion < 0) {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
      return;
    }
    if (status !== "unlocked") {
      setMapIfChanged(setValues, EMPTY_STRING_MAP);
      return;
    }

    void (async () => {
      const next = new Map<string, string>();
      for (const m of renameMsgs) {
        if (cancelled) {
          return;
        }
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
        setMapIfChanged(setValues, next);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [groupId, manager, sig, status, scopeVersion]);

  return values;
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
