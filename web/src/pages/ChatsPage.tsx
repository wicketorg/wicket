import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { extractHost, useIsDesktop } from "../components/AppShell";
import { ConversationList } from "../components/ConversationList";
import { ContactsIcon, PlusIcon, SettingsIcon } from "../components/Icons";
import { NewGroupDialog } from "../components/NewGroupDialog";
import { WicketMark } from "../components/WicketMark";
import { queryKeys, useWicketClients } from "../lib/api";

export function ChatsPage() {
  const { client } = useWicketClients();
  const isDesktop = useIsDesktop();
  const [newGroupOpen, setNewGroupOpen] = useState(false);

  const profileQuery = useQuery({
    queryKey: queryKeys.profile,
    queryFn: () => client.getProfile({}),
  });

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const host = extractHost(profileQuery.data?.publicUrl);
  const hasNoConversations =
    !conversationsQuery.isLoading &&
    !conversationsQuery.isError &&
    (conversationsQuery.data?.conversations.length ?? 0) === 0;

  if (isDesktop) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center px-8 text-center">
        <WicketMark size={36} className="text-wk-muted/70" />
        <h1 className="mt-4 text-lg font-semibold text-wk-text">Chats</h1>
        <p className="mt-1.5 max-w-sm text-sm text-wk-muted">
          Select a conversation from the sidebar to read messages, or add a
          contact to start a new conversation.
        </p>
        {hasNoConversations ? (
          <Link
            to="/contacts"
            className="mt-5 inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
          >
            Add a contact
          </Link>
        ) : null}
      </div>
    );
  }

  return (
    <div className="flex min-h-dvh flex-1 flex-col bg-wk-side">
      <header className="sticky top-0 z-10 flex shrink-0 items-center justify-between bg-wk-side px-3 pt-[calc(1rem+env(safe-area-inset-top))] pb-2 pl-5">
        <div className="flex items-center gap-2.5">
          <WicketMark size={16} className="text-wk-text" />
          <h1 className="text-2xl font-semibold tracking-tight text-wk-text">
            Chats
          </h1>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            aria-label="New group"
            title="New group"
            onClick={() => setNewGroupOpen(true)}
            className="inline-flex h-11 w-11 min-h-11 min-w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
          >
            <PlusIcon />
          </button>
          <Link
            to="/settings"
            aria-label="Settings"
            title="Settings"
            className="inline-flex h-11 w-11 min-h-11 min-w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
          >
            <SettingsIcon />
          </Link>
          <Link
            to="/contacts"
            aria-label="Contacts"
            title="Contacts"
            className="inline-flex h-11 w-11 min-h-11 min-w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
          >
            <ContactsIcon />
          </Link>
        </div>
      </header>

      <div className="flex-1 px-2 py-1">
        <ConversationList />
      </div>

      <footer className="shrink-0 border-t border-wk-line px-5 pt-3.5 pb-[calc(0.875rem+env(safe-area-inset-bottom))]">
        <div className="flex items-center gap-2 text-xs text-wk-muted">
          <span
            aria-hidden="true"
            className="h-2 w-2 shrink-0 rounded-full bg-wk-ok"
          />
          <span className="min-w-0 truncate">
            Connected to{" "}
            <span translate="no" className="font-mono text-wk-text">
              {host}
            </span>
          </span>
        </div>
      </footer>

      <NewGroupDialog
        open={newGroupOpen}
        onClose={() => setNewGroupOpen(false)}
      />
    </div>
  );
}
