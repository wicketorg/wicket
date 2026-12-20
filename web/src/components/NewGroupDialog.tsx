import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatServerHost } from "../lib/errors";
import { getGroupNameCollisionWarning } from "../lib/identity";
import { getUtf8ByteLength } from "../lib/messages";
import { Avatar } from "./Avatar";
import { CloseIcon } from "./Icons";

export const MAX_GROUP_NAME_BYTES = 120;

export interface NewGroupDialogProps {
  open: boolean;
  onClose: () => void;
}

export function NewGroupDialog({ open, onClose }: NewGroupDialogProps) {
  if (!open) {
    return null;
  }
  return <NewGroupDialogContent onClose={onClose} />;
}

function NewGroupDialogContent({ onClose }: { onClose: () => void }) {
  const { client } = useWicketClients();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const titleId = useId();
  const nameInputId = useId();
  const nameInputRef = useRef<HTMLInputElement | null>(null);

  const [name, setName] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const isPendingRef = useRef(false);

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const createMutation = useMutation({
    mutationFn: (vars: { name: string; contactIds: string[] }) =>
      client.createGroup(vars),
    onSuccess: (resp) => {
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.conversations });
      onClose();
      if (resp.conversation?.id) {
        void navigate(`/chat/${encodeURIComponent(resp.conversation.id)}`);
      }
    },
    onError: (err) => {
      setFormError(formatConnectError(err, "Could not create group."));
    },
  });

  useEffect(() => {
    isPendingRef.current = createMutation.isPending;
  }, [createMutation.isPending]);

  useEffect(() => {
    const previousFocus = document.activeElement;
    nameInputRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !isPendingRef.current) {
        onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      if (previousFocus instanceof HTMLElement && previousFocus.isConnected) {
        previousFocus.focus();
      }
    };
  }, [onClose]);

  const handleClose = () => {
    if (createMutation.isPending) {
      return;
    }
    onClose();
  };

  const contacts = contactsQuery.data?.contacts ?? [];
  const otherGroupNames = (conversationsQuery.data?.conversations ?? [])
    .filter((c) => c.kind === "group")
    .map((c) => c.name);
  const contactNames = contacts.map((c) => c.displayName);
  const trimmedName = name.trim();
  const nameBytes = getUtf8ByteLength(trimmedName);
  const isNameOverLimit = nameBytes > MAX_GROUP_NAME_BYTES;
  const nameCollisionWarning = getGroupNameCollisionWarning(
    trimmedName,
    contactNames,
    otherGroupNames,
  );

  const toggleContact = (contactId: string) => {
    setSelectedIds((prev) =>
      prev.includes(contactId)
        ? prev.filter((id) => id !== contactId)
        : [...prev, contactId],
    );
    if (formError) {
      setFormError(null);
    }
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (createMutation.isPending) {
      return;
    }
    if (trimmedName.length === 0) {
      setFormError("Enter a group name.");
      return;
    }
    if (isNameOverLimit) {
      setFormError(`Group name must be ${MAX_GROUP_NAME_BYTES} bytes or less.`);
      return;
    }
    if (selectedIds.length === 0) {
      setFormError("Select at least one contact.");
      return;
    }
    setFormError(null);
    createMutation.mutate({ name: trimmedName, contactIds: selectedIds });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button
        type="button"
        tabIndex={-1}
        aria-label="Close dialog"
        onClick={handleClose}
        className="fixed inset-0 bg-black/40"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="relative z-10 w-full max-w-md rounded-2xl border border-wk-line bg-wk-bg p-5 shadow-xl"
      >
        <div className="flex items-center justify-between gap-2">
          <h2 id={titleId} className="text-lg font-semibold text-wk-text">
            New group
          </h2>
          <button
            type="button"
            onClick={handleClose}
            disabled={createMutation.isPending}
            aria-label="Close"
            className="inline-flex h-11 w-11 min-h-11 min-w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
          >
            <CloseIcon />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4" noValidate>
          <div>
            <label
              htmlFor={nameInputId}
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              Group name
            </label>
            <input
              ref={nameInputRef}
              id={nameInputId}
              name="groupName"
              type="text"
              autoComplete="off"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (formError) {
                  setFormError(null);
                }
              }}
              disabled={createMutation.isPending}
              placeholder="e.g. Weekend trip"
              className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2.5 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
            {isNameOverLimit ? (
              <p className="mt-1 text-xs text-red-700 dark:text-red-400">
                Group name must be {MAX_GROUP_NAME_BYTES} bytes or less.
              </p>
            ) : nameCollisionWarning ? (
              <p className="mt-1 text-xs text-amber-800 dark:text-amber-300">
                {nameCollisionWarning}
              </p>
            ) : null}
          </div>

          <fieldset className="space-y-2">
            <legend className="text-sm font-medium text-wk-text">
              Add contacts
            </legend>
            {contactsQuery.isLoading ? (
              <p role="status" className="text-sm text-wk-muted">
                Loading contacts…
              </p>
            ) : contactsQuery.isError ? (
              <p
                role="alert"
                className="text-sm text-red-700 dark:text-red-400"
              >
                {formatConnectError(
                  contactsQuery.error,
                  "Could not load contacts.",
                )}
              </p>
            ) : contacts.length === 0 ? (
              <p className="rounded-xl border border-wk-line bg-wk-side/60 p-3 text-sm text-wk-muted">
                You have no contacts yet.{" "}
                <Link
                  to="/contacts"
                  onClick={onClose}
                  className="font-medium text-wk-accent-text underline underline-offset-2"
                >
                  Add a contact
                </Link>{" "}
                first.
              </p>
            ) : (
              <div className="max-h-56 space-y-1 overflow-y-auto rounded-xl border border-wk-line bg-wk-side/40 p-1.5">
                {contacts.map((contact) => {
                  const host = formatServerHost(contact.baseUrl);
                  const checked = selectedIds.includes(contact.id);
                  return (
                    <label
                      key={contact.id}
                      className="flex min-h-11 cursor-pointer items-center gap-3 rounded-lg px-2.5 py-2 transition-colors hover:bg-wk-raised/70"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={createMutation.isPending}
                        onChange={() => toggleContact(contact.id)}
                        className="h-4 w-4 shrink-0 accent-[var(--wk-accent)]"
                      />
                      <Avatar name={contact.displayName} size="sm" />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm font-medium text-wk-text">
                          <bdi>{contact.displayName}</bdi>
                        </span>
                        {host ? (
                          <span
                            translate="no"
                            className="block truncate font-mono text-xs text-wk-muted"
                          >
                            {host}
                          </span>
                        ) : null}
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </fieldset>

          {formError ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {formError}
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={createMutation.isPending}
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={
                createMutation.isPending ||
                contacts.length === 0 ||
                isNameOverLimit
              }
              className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
            >
              {createMutation.isPending ? "Creating…" : "Create group"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
