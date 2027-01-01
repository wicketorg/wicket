import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useState, useSyncExternalStore } from "react";
import { Link, NavLink, useMatch } from "react-router";
import { queryKeys, useWicketClients } from "../lib/api";
import { type EventStreamStatus, useEventStreamStatus } from "../lib/events";
import { Avatar } from "./Avatar";
import { ConversationList } from "./ConversationList";
import { BackIcon, ContactsIcon, PlusIcon, SettingsIcon } from "./Icons";
import { NewGroupDialog } from "./NewGroupDialog";
import { WicketMark } from "./WicketMark";

const DESKTOP_MEDIA_QUERY = "(min-width: 768px)";

function subscribeDesktopMedia(onStoreChange: () => void): () => void {
  if (
    typeof window === "undefined" ||
    typeof window.matchMedia !== "function"
  ) {
    return () => {};
  }
  const mql = window.matchMedia(DESKTOP_MEDIA_QUERY);
  mql.addEventListener("change", onStoreChange);
  return () => {
    mql.removeEventListener("change", onStoreChange);
  };
}

function getDesktopSnapshot(): boolean {
  if (
    typeof window === "undefined" ||
    typeof window.matchMedia !== "function"
  ) {
    return false;
  }
  return window.matchMedia(DESKTOP_MEDIA_QUERY).matches;
}

export function useIsDesktop(): boolean {
  return useSyncExternalStore(
    subscribeDesktopMedia,
    getDesktopSnapshot,
    () => false,
  );
}

export function extractHost(publicUrl?: string): string {
  if (publicUrl) {
    try {
      const parsed = new URL(publicUrl);
      if (parsed.host) {
        return parsed.host;
      }
    } catch {
      // Fall through to location host fallback.
    }
  }
  if (typeof window !== "undefined" && window.location?.host) {
    return window.location.host;
  }
  return "localhost";
}

const CONNECTION_DOT_CLASS: Record<EventStreamStatus, string> = {
  connected: "bg-wk-ok",
  connecting: "bg-amber-600 dark:bg-amber-400",
  reconnecting: "bg-amber-600 dark:bg-amber-400",
  offline: "bg-wk-muted",
  disabled: "bg-wk-muted",
  unauthenticated: "bg-wk-muted",
};

function ConnectionStatusLabel({
  status,
  host,
}: {
  status: EventStreamStatus;
  host: string;
}) {
  switch (status) {
    case "offline":
      return "Offline";
    case "disabled":
      return "Disconnected";
    case "unauthenticated":
      return "Session expired";
    case "connected":
      return (
        <>
          Connected to{" "}
          <span translate="no" className="font-mono text-wk-text">
            {host}
          </span>
        </>
      );
    case "connecting":
      return (
        <>
          Connecting to{" "}
          <span translate="no" className="font-mono text-wk-text">
            {host}
          </span>
          …
        </>
      );
    case "reconnecting":
      return (
        <>
          Reconnecting to{" "}
          <span translate="no" className="font-mono text-wk-text">
            {host}
          </span>
          …
        </>
      );
  }
}

export function ConnectionStatus({
  status,
  host,
}: {
  status: EventStreamStatus;
  host: string;
}) {
  return (
    <div
      role="status"
      className="flex items-center gap-2 text-xs text-wk-muted"
    >
      <span
        aria-hidden="true"
        className={`h-2 w-2 shrink-0 rounded-full ${CONNECTION_DOT_CLASS[status]}`}
      />
      <span className="min-w-0 truncate">
        <ConnectionStatusLabel status={status} host={host} />
      </span>
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { client } = useWicketClients();
  const eventStreamStatus = useEventStreamStatus();
  const isChatRoute = useMatch("/chat/:conversationId") !== null;
  const isChatsRoute = useMatch("/chats") !== null;
  const isDesktop = useIsDesktop();
  const [newGroupOpen, setNewGroupOpen] = useState(false);

  const profileQuery = useQuery({
    queryKey: queryKeys.profile,
    queryFn: () => client.getProfile({}),
  });

  const displayName = profileQuery.data?.displayName || "Account";
  const host = extractHost(profileQuery.data?.publicUrl);
  const showDesktopSidebar = !isChatsRoute || isDesktop;

  return (
    <div
      className={`flex flex-col bg-wk-bg text-wk-text md:h-dvh md:flex-row md:overflow-hidden ${
        isChatRoute ? "h-dvh overflow-hidden" : "min-h-dvh"
      }`}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-xl focus:bg-wk-own focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-wk-own-text focus:shadow-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
      >
        Skip to main content
      </a>

      {showDesktopSidebar ? (
        <aside className="hidden w-72 shrink-0 border-r border-wk-line bg-wk-side md:flex md:flex-col lg:w-80">
          <div className="flex items-center justify-between px-4 pt-4 pb-3">
            <Link
              to="/chats"
              className="inline-flex min-h-11 items-center gap-2.5 rounded-xl px-1 text-wk-text transition-opacity hover:opacity-85 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
            >
              <WicketMark size={18} />
              <span
                translate="no"
                className="font-mono text-xl font-semibold tracking-[-0.04em] text-wk-text"
              >
                wicket
              </span>
            </Link>
            <div className="flex items-center gap-1">
              <button
                type="button"
                aria-label="New group"
                title="New group"
                onClick={() => setNewGroupOpen(true)}
                className="inline-flex h-11 w-11 min-h-11 min-w-11 shrink-0 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised/70 hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
              >
                <PlusIcon />
              </button>
              <NavLink
                to="/contacts"
                aria-label="Contacts"
                title="Contacts"
                className={({ isActive }) =>
                  `inline-flex h-11 w-11 min-h-11 min-w-11 shrink-0 items-center justify-center rounded-xl transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side ${
                    isActive
                      ? "bg-wk-raised text-wk-text"
                      : "text-wk-muted hover:bg-wk-raised/70 hover:text-wk-text"
                  }`
                }
              >
                <ContactsIcon />
              </NavLink>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
            <ConversationList />
          </div>

          <div className="flex items-center gap-3 border-t border-wk-line px-4 py-3.5">
            <Avatar name={displayName} size="md" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-semibold text-wk-text">
                {displayName}
              </p>
              <div className="mt-0.5">
                <ConnectionStatus status={eventStreamStatus} host={host} />
              </div>
            </div>
            <NavLink
              to="/settings"
              aria-label="Settings"
              title="Settings"
              className={({ isActive }) =>
                `inline-flex h-11 w-11 min-h-11 min-w-11 shrink-0 items-center justify-center rounded-xl transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side ${
                  isActive
                    ? "bg-wk-raised text-wk-text"
                    : "text-wk-muted hover:bg-wk-raised/70 hover:text-wk-text"
                }`
              }
            >
              <SettingsIcon />
            </NavLink>
          </div>
        </aside>
      ) : null}

      {!isChatsRoute && !isChatRoute ? (
        <header className="sticky top-0 z-20 flex shrink-0 items-center border-b border-wk-line bg-wk-side px-2 pt-[calc(0.375rem+env(safe-area-inset-top))] pb-1.5 md:hidden">
          <Link
            to="/chats"
            className="inline-flex min-h-11 items-center gap-1.5 rounded-xl px-2.5 text-sm font-medium text-wk-accent-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
          >
            <BackIcon />
            <span>Back to chats</span>
          </Link>
        </header>
      ) : null}

      <main
        id="main-content"
        tabIndex={-1}
        className={
          isChatsRoute
            ? "flex min-h-0 min-w-0 flex-1 flex-col bg-wk-bg focus:outline-none md:overflow-y-auto"
            : isChatRoute
              ? "flex min-h-0 min-w-0 flex-1 flex-col bg-wk-bg focus:outline-none"
              : "min-w-0 flex-1 bg-wk-bg px-4 py-5 focus:outline-none md:overflow-y-auto md:px-8 md:py-8"
        }
      >
        {isChatsRoute || isChatRoute ? (
          children
        ) : (
          <div className="mx-auto w-full max-w-3xl">{children}</div>
        )}
      </main>

      <NewGroupDialog
        open={newGroupOpen}
        onClose={() => setNewGroupOpen(false)}
      />
    </div>
  );
}
