---
status: active
---
# Website

## Goal
Build and deploy the static marketing and documentation website for Wicket Chat at `https://wicket.chat` on Cloudflare Workers with Static Assets. The site incorporates all documentation in `docs/` (excluding `docs/deltas/`), supports mobile viewports, defaults to the system light/dark preference, and provides a manual theme toggle.

Outside reference: design handoff in `~/Downloads/wicket-chat-site-handoff/website/` (`index.html`, `docs.html`, `tutorial.html`, `README.md`, 4 Open Peeps SVG scenes in `assets/`, and `../tokens.css`). This plan wins on conflict.

Out of scope: hosted Wicket server services ("Software, not a service"), release or download automation (no release mentions), and press kit.

## Users

### Jobs to be done
- Prospective operator: understand Wicket's personal-server model, alpha status, and how to deploy or try it.
- Existing operator: find, search, and read Diataxis documentation on desktop or mobile.
- Contributor: read development and CI docs, source code links, code of conduct, security policy, and roadmap.

### User stories
1. As a prospective operator, I want to understand Wicket's personal-server model, alpha status, and how to deploy or start the tutorial from the home page, so that I can decide whether to run a server and get started.
2. As an existing operator, I want to browse documentation grouped by Diataxis section and jump between headings on a page, so that I can find the right guide or reference quickly.
3. As an existing operator, I want to search across all documentation pages, so that I can locate specific configuration, commands, or concepts without browsing every section.
4. As a mobile visitor, I want collapsible navigation for the site header and documentation menu, so that I can read and navigate comfortably on small screens.
5. As any visitor, I want the site to follow my OS light/dark preference on load without a flash of the wrong theme, and let me switch themes manually and keep my choice, so that reading is comfortable.
6. As a contributor, I want clear access to the source repository, development and CI docs, security policy, code of conduct, roadmap, and terms of service, so that I know how to contribute and report issues safely.

### Experience
- Core messaging: convey open-source personal servers ("one person, one server"), a visible alpha warning bar and section, and "Software, not a service". Never use "Sign up", "Log in", or "Create account". Primary CTAs are "Get Wicket", "Set up your server", and "Start the tutorial".
- Theme switching: default to `prefers-color-scheme` using an inline `<head>` script to prevent FOUC. The header toggle switches between light and dark and persists the choice in `localStorage` using `tokens.css` `[data-theme="light"|"dark"]`.
- Mobile (< ~760px): collapsible dropdown for the header menu (nav links and "Get Wicket", closes on Escape or outside click); collapsible "Documentation menu" panel on docs pages containing the Diataxis sidebar and "On this page" headings.
- Design tokens: single OKLCH hue (238 deg), Harbour `#23709B` accent, WCAG AA contrast, touch targets >= 44px, IBM Plex Sans and IBM Plex Mono typography.

## Decisions

### Interfaces

Site routes:

```text
/                        Home page
/docs/                   Diataxis documentation index
/docs/<section>/<slug>/  Rendered doc page (tutorials, how-to, reference, explanation)
/security/               Security policy
/roadmap/                Project roadmap
/code-of-conduct/        Code of conduct
/terms/                  Terms of service
```

Docs frontmatter schema:

```ts
const docFrontmatter = z.object({
  title: z.string(),
  description: z.string(),
  order: z.number().int().optional(),
});
```

- Markdown files in `docs/` may be adapted for web display (website display takes priority over raw repo readability).
- Relative `.md` links in `docs/` are rewritten at build time to `/docs/<section>/<slug>/`.
- Link resolution:
  - `[LICENCE]` -> `Apache 2.0` (`https://github.com/wicketchat/wicket/blob/main/LICENSE`)
  - `Source code` -> `https://github.com/wicketchat/wicket`
  - `Get Wicket` -> `/docs/how-to/deploy/`
  - `Start the tutorial` -> `/docs/tutorials/first-chat/`
  - `Contributing` -> `/docs/how-to/develop/`
  - Diataxis links -> `/docs/#<section>`
  - Drop all release mentions (`Releases`, `Release notes`, `[LATEST ALPHA VERSION]`) and omit `Press kit`.
- Project and legal page content sources:
  - Security policy: `security@relevatist.com` and GitHub Security Advisories.
  - Code of conduct: Contributor Covenant 3.0, enforcement contact `hello@relevatist.com`.
  - Roadmap: drafted from current repo alpha state and existing delta plans.
  - Terms of service: plain-language terms for `wicket.chat` covering "Software, not a service", Apache 2.0, names/logos (Apache 2.0 Section 6, unregistered), website acceptable use, privacy/Cloudflare Workers hosting, limitation of liability, severability, and governing law (Ontario, Canada).

Makefile targets:

```makefile
site-lint   # Biome and TypeScript checks in site/
site-build  # Static Astro build and search index in site/
site-dev    # Local Astro dev server
```

### Data model
Not relevant: static site built from repository Markdown and static assets, with no database or server-side state (theme preference is a single client-side localStorage key).

### Data flow
Not relevant: static HTML/CSS/JS served from Cloudflare Workers with Static Assets, with no backend API calls or inter-service data movement.

### Technology
- Top-level `site/` directory in this repository.
- Astro (static output) on Node 26 (pinned in `mise.toml`), strict TypeScript, Biome linting, `site/.npmrc` matching `web/.npmrc` (`min-release-age=7`, `ignore-scripts=true`), and passthrough image service (SVG illustrations only, no native image binaries).
- Direct build-time loading of `../docs/` covering all 10 Diataxis docs across `tutorials/`, `how-to/`, `reference/`, and `explanation/` (excluding `docs/deltas/` and `docs/README.md`).
- Pagefind post-build static search indexing doc bodies (`data-pagefind-body`), styled with `tokens.css`. Use MiniSearch over a build-time JSON index as a pure-JS fallback if Pagefind conflicts with `ignore-scripts=true`.
- Rejected: Starlight, VitePress, or Docusaurus, because they impose their own layout and CSS that conflict with the custom handoff design and `tokens.css`.
- Rejected: Separate repository, because keeping `site/` in this repo lets it build directly from `docs/` as a single source of truth.

### Performance
- Self-host `@fontsource/ibm-plex-sans` and `@fontsource/ibm-plex-mono` (weights 400, 500, 600), matching `web/`, with zero third-party network requests.
- Zero client JS by default; include only minimal inline JS for the FOUC-free theme toggle and mobile menus; lazy-load Pagefind assets only on search interaction.
- Keep all 4 handoff scene illustrations and inline brand icons as SVG.

### Delivery
- Deploy order: code steps 1-4 can be built on the feature branch first; complete the manual review of `/terms/` and `/roadmap/` (step 5) and Cloudflare Workers + GitHub Actions secrets setup (`wicket.chat` custom domain, `www.wicket.chat` -> `wicket.chat` redirect, `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`) (step 6) before merging the deploy workflow (step 4) to `main`. Independent of Wicket server releases.
- Flag: Not relevant: standalone static website with no runtime feature toggling.
- Rollback: Cloudflare Workers instant rollback to a previous deployment version, or `git revert` on `main` triggering a fresh deploy.
- Repo rules (`AGENTS.md`): "Commit-per-step workflow", "Strict linting", "npm security", "Documentation".
- CI and audit: add `site/` lint and build to `.github/workflows/ci.yml` (`check` job), add `osv-scanner` scan of `site/package-lock.json` to `make audit`, add `/site` to `.github/dependabot.yml`, and deploy `site/dist` via `wrangler deploy` (`site/wrangler.json`) from a SHA-pinned GitHub Actions workflow on `main`.

## Steps
- [x] 1. Scaffold `site/` Astro project, design tokens, theme toggle, shared layout, home page, and CI/Makefile checks (MR)
  - Done when: `site/` builds static output with zero lint or type errors; `/` renders the handoff home page with core messaging, self-hosted IBM Plex fonts, SVG illustrations, FOUC-free OS-default light/dark toggle, and collapsible mobile header menu; `make site-lint`, `make site-build`, CI `check`, `make audit`, and `.github/dependabot.yml` include `site/`; `AGENTS.md`, `docs/how-to/develop.md`, and `docs/reference/ci.md` are updated (stories 1, 4, 5).
  - Checks: `make gen && make lint && make test && make site-lint && make site-build && make audit`
- [x] 2. Documentation ingestion from `docs/`, Diataxis index, doc pages, mobile docs menu, and Pagefind search (MR)
  - Needs: 1
  - Done when: `/docs/` lists all 10 Diataxis docs grouped by section (excluding `docs/deltas/` and `docs/README.md`); each `/docs/<section>/<slug>/` page renders with rewritten internal `.md` links, desktop sidebar, "On this page" headings, and collapsible mobile "Documentation menu"; static search returns matches across doc bodies (stories 2, 3, 4).
  - Checks: `make gen && make lint && make test && make site-lint && make site-build && make audit`
- [x] 3. Project and legal pages: Security policy, Roadmap, Code of conduct, and Terms of service (MR)
  - Needs: 1, 2
  - Done when: `/security/`, `/roadmap/`, `/code-of-conduct/`, and `/terms/` render with agreed content (draft `/roadmap/` from current repo alpha state and existing delta plans, plain-language draft `/terms/` without a jurisdiction clause), follow the shared layout and theme tokens, and have no broken internal or footer links (story 6).
  - Checks: `make gen && make lint && make test && make site-lint && make site-build`
  - Note: Owner review of `/terms/` and `/roadmap/` is deferred to step 5 before publishing.
- [x] 4. Add Cloudflare Pages deploy workflow on `main` (MR)
  - Needs: 2, 3
  - Done when: a SHA-pinned GitHub Actions workflow builds `site/` and deploys `site/dist` to Cloudflare Pages via `wrangler pages deploy` on push to `main`; `docs/reference/ci.md` documents the deploy workflow and its secrets.
  - Checks: `make gen && make lint && make test && make site-lint && make site-build`
  - Note: Complete steps 5 and 6 before merging to `main` so the first deploy runs with approved copy and configured secrets. Switched from Cloudflare Pages to Cloudflare Workers with Static Assets (`site/wrangler.json`, `wrangler deploy`) per Cloudflare's 2026 recommendation.
- [x] 5. Review Terms of service and Roadmap before publishing (manual)
  - Needs: 3
  - Done when: owner has reviewed `/terms/` (adding governing jurisdiction if desired) and `/roadmap/` (adding any extra planned items) and confirmed both are ready to publish.
- [ ] 6. Provision Cloudflare Worker (`wicket-chat`), custom domain (`wicket.chat` and `www` redirect), and GitHub Actions secrets (manual)
  - Done when: `wicket-chat` Worker with Static Assets exists with `wicket.chat` custom domain and `www.wicket.chat` -> `wicket.chat` redirect configured, and `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) and `CLOUDFLARE_ACCOUNT_ID` are set in GitHub Actions secrets.
- [ ] 7. Verify live site at `https://wicket.chat` on desktop and mobile (manual)
  - Needs: 4 deployed, 5, 6
  - Done when: `https://wicket.chat` loads over HTTPS, `www.wicket.chat` redirects to `https://wicket.chat`, all routes and docs search work, light/dark toggle works without FOUC, and mobile menus work on small viewports (stories 1-6).
- [ ] 8. Delete this plan (MR)
  - Needs: 1, 2, 3, 4, 5, 6, 7
  - Done when: useful decisions moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test`
