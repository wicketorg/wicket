---
status: active
---
# Frontend best practices

## Goal
Bring the Wicket React 19 PWA frontend into alignment with React best practices, React 19 composition patterns, and Web Interface Guidelines while mitigating runtime, layout, and test-regression risks.

Out of scope: Backend Go services, protobuf schemas, SQLite storage, and new third-party dependencies.

## Users

### Jobs to be done
- Wicket end users (desktop and mobile PWA): load the app quickly, scroll smoothly through long chat threads, keep drafts and scroll position intact, see native dark/light browser chrome, and confirm before destructive actions.
- Keyboard and screen-reader users: skip directly to main content, see visible focus indicators, hear non-redundant branding announcements, receive live chat updates, and jump straight to the first invalid form field on error.

### User stories
1. As a Wicket end user, I want the app to load only the code for the active route and recover if a stale tab hits a missing chunk, so that initial load is fast and deployments do not leave me stuck.
2. As a Wicket end user, I want long chat threads to scroll smoothly without layout jumps or forced scroll-to-bottom while reading history, so that reading and writing messages feels stable.
3. As a Wicket end user, I want my edited display name and chat state to stay consistent without stale flashes, so that edits and route switches feel predictable.
4. As a Wicket end user, I want native light/dark browser chrome and inline confirmation before revoking a pending invite, so that the PWA feels native and prevents accidental revocations.
5. As a keyboard or screen-reader user, I want a skip-to-main link, visible `:focus-visible` rings, non-redundant branding announcements, an `aria-live` message log, and inline validation that focuses the first invalid field, so that I can navigate and submit forms without friction.

### Experience
- Pending invite revocation uses inline confirmation (`Confirm revoke` / `Cancel`), matching contact removal and passkey deletion.
- Loading states and placeholders use the Unicode ellipsis (`…`).
- Browser chrome sets light and dark `<meta name="theme-color">` matching page backgrounds (`#f8fafc` and `#020617`).
- Initial setup shows inline field validation errors and moves focus to the first invalid field on submit, while keeping the form-level `role="alert"` for server and WebAuthn errors.

## Decisions

### Interfaces
```tsx
// React 19 context provider and consumer
<ApiContext value={clients}>{children}</ApiContext>
const clients = use(ApiContext);

// Keyed chat thread resets local state on conversation change without useEffect
function ChatPage() {
  const { conversationId = "" } = useParams();
  return <ChatThread key={conversationId} conversationId={conversationId} />;
}

// Route code-splitting with named exports and stale-chunk recovery
const ChatPage = lazy(() =>
  import("./pages/ChatPage").then((m) => ({ default: m.ChatPage })),
);

// Single boundary wraps all lazy routes across AuthGate and AuthenticatedApp
<RouteErrorBoundary fallback={/* error message + "Reload app" button */}>
  <Suspense fallback={/* accessible loading status */}>
    <AuthGate eventStreamOptions={eventStreamOptions} />
  </Suspense>
</RouteErrorBoundary>
```

Rejected: Resetting chat thread state in a `useEffect` on `conversationId`, because keying `<ChatThread>` avoids extra renders and stale state leaks.

### Data model
Not relevant: no protobuf schemas, SQLite tables, or persisted entities change.

### Data flow
- Settings display name: replace `useEffect` sync with nullable local `draftName` (`displayName = draftName ?? profileQuery.data?.displayName ?? ""`). On save success, update the React Query cache via `queryClient.setQueryData(queryKeys.profile, ...)` before resetting `draftName` to `null` and invalidating, preventing a brief flash of the stale name.
- Active chat peer lookup: use React Query `select` on the conversations and contacts queries to return the existing `Contact` object reference directly (no new object allocation), so unrelated list updates do not re-render the active chat.
- Event stream hook: move `onUnauthenticatedRef.current` and `waitRef.current` updates out of render into a `useEffect` declared before the stream `useEffect`.
- Chat auto-scroll: scroll to the bottom only on initial load, after the user sends a message, or when already near the bottom (`scrollHeight - scrollTop - clientHeight <= 96`, which also evaluates to `true` in `jsdom` where DOM metrics are `0`).

### Technology
Not relevant: no new libraries, frameworks, or build tools are introduced.

### Performance
- Hoist a single module-level `Intl.DateTimeFormat` instance for timestamp formatting.
- Apply `content-visibility: auto` with `contain-intrinsic-block-size: auto 72px` on chat message items so offscreen messages skip layout work while retaining measured height after render to avoid scroll jitter.
- Replace fixed viewport height math (`h-[calc(100dvh-9rem)]`) with a flex layout (`flex-1 min-h-0`) by applying `h-dvh overflow-hidden` in the app shell only on `/chat/:conversationId`, keeping standard `min-h-dvh` document scrolling on all other routes.

### Delivery
- Deploy order: Not relevant: frontend assets are embedded in the single Go binary with no backend or protocol changes.
- Flag: Not relevant: UI, accessibility, and performance refactor with no gradual rollout needed.
- Rollback: Revert the commit(s) or branch `fix/ui-best-practices` and rebuild the binary with `make build`.
- Repo rules: `AGENTS.md`. Delivery uses one commit per `(MR)` step on `fix/ui-best-practices`. Target environments: modern evergreen browsers and iOS/Android PWA standalone mode.

## Steps
- [x] 1. Core library and React 19 cleanups (MR)
  - Done when: API context uses `<ApiContext value={...}>` and `use(ApiContext)`; timestamp formatting uses one module-level `Intl.DateTimeFormat`; the event stream hook updates its refs in a `useEffect` declared before the stream `useEffect`; existing tests pass.
  - Checks: `make lint && make test`
- [x] 2. Global shell, theming, accessibility, and CSS foundations (MR)
  - Done when: light/dark `<meta name="theme-color">` (`#f8fafc` / `#020617`) and PWA manifest `theme_color` (`#f8fafc`) are set; base CSS sets `color-scheme: light dark`, `touch-action: manipulation`, and `.message-item` `content-visibility: auto`; shell adds a skip-to-main link, visible `:focus-visible` rings, non-redundant branding announcements (`aria-hidden` monogram and `translate="no"` brand name), and scroll padding for sticky bars (stories 4, 5).
  - Checks: `make lint && make test`
- [x] 3. Auth pages polish and inline validation (MR)
  - Done when: initial setup shows inline field validation errors and moves focus to the first invalid field on submit while keeping form-level `role="alert"` for server and WebAuthn errors; auth pages use consistent accessibility attributes (`aria-hidden` monograms, `text-balance`, `autoComplete="off"` on passkey label), `:focus-visible` rings, and Unicode ellipsis (`…`) (story 5).
  - Checks: `make lint && make test`
- [ ] 4. Contacts and Settings state and UX improvements (MR)
  - Done when: revoking a pending invite uses inline confirmation (`Confirm revoke` / `Cancel`); Settings display name uses nullable `draftName` and updates the React Query profile cache before clearing `draftName` on save so no stale name flashes; both pages add input `name`/`autoComplete`, `translate="no"` on URLs/codes/keys, `tabular-nums` on timestamps, `:focus-visible` rings, and Unicode ellipsis (`…`), with updated tests (stories 3, 4, 5).
  - Checks: `make lint && make test`
- [ ] 5. Chats and Chat thread architecture, rendering, and scroll (MR)
  - Needs: 1, 2
  - Done when: `ChatsPage` uses `role="status"` with `…`, `:focus-visible` rings, and `tabular-nums` timestamps; `ChatPage` keys `<ChatThread>` by `conversationId` without `useEffect` reset, selects existing `Contact` references via React Query `select`, applies `content-visibility: auto` with `contain-intrinsic-block-size: auto 72px` and an `aria-live` message log, uses route-scoped `h-dvh overflow-hidden` in the app shell with `flex-1 min-h-0` and `overscroll-contain` on the message pane, auto-scrolls only on initial load, after sending, or within 96 px of the bottom, and uses `name`/`autoComplete`, `translate="no"`, `tabular-nums`, `:focus-visible` rings, and `…` (stories 2, 3, 5).
  - Checks: `make lint && make test`
- [ ] 6. Route code-splitting and chunk-error recovery (MR)
  - Needs: 2, 3, 4, 5
  - Done when: all 6 pages load via `React.lazy()` inside `<Suspense>` with an accessible loading fallback; `RouteErrorBoundary` catches stale-tab chunk-load failures with a working "Reload app" action; production bundle builds cleanly (story 1).
  - Checks: `make lint && make test && make build`
- [ ] 7. Manual QA on desktop and mobile PWA (manual)
  - Needs: 6
  - Done when: verified on desktop browser and iOS/Android PWA standalone mode that dark/light theme-color matches backgrounds, keyboard navigation and skip link work, long chat threads scroll smoothly without jitter, chat input stays anchored without viewport overflow, and stale-chunk fallback reloads cleanly (stories 1, 2, 4, 5).
- [ ] 8. Finalize and delete delta plan (MR)
  - Needs: 1, 2, 3, 4, 5, 6, 7
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make lint && make test && make build`
