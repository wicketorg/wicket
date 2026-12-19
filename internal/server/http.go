package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

const invitePageHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Wicket Invite</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8fafc;
      --card: #ffffff;
      --fg: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --accent: #0f766e;
      --accent-fg: #ffffff;
      --code-bg: #f1f5f9;
      --err-bg: #fef2f2;
      --err-fg: #991b1b;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f172a;
        --card: #1e293b;
        --fg: #f8fafc;
        --muted: #94a3b8;
        --border: #334155;
        --accent: #14b8a6;
        --accent-fg: #042f2e;
        --code-bg: #0f172a;
        --err-bg: #450a0a;
        --err-fg: #fecaca;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100dvh;
      display: grid;
      place-items: center;
      padding: 1.25rem;
      background: var(--bg);
      color: var(--fg);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    main {
      width: 100%;
      max-width: 30rem;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 1rem;
      padding: 1.5rem;
    }
    h1 {
      margin: 0 0 0.5rem;
      font-size: 1.35rem;
    }
    p {
      margin: 0 0 1rem;
      color: var(--muted);
    }
    .label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 0.35rem;
    }
    .code {
      display: block;
      width: 100%;
      padding: 0.75rem;
      margin-bottom: 0.75rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: var(--code-bg);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
      word-break: break-all;
      user-select: all;
    }
    .actions {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
      margin-bottom: 1rem;
    }
    button {
      appearance: none;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.65rem 1rem;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      background: transparent;
      color: var(--fg);
    }
    button.primary {
      background: var(--accent);
      color: var(--accent-fg);
      border-color: var(--accent);
    }
    .status {
      min-height: 1.25rem;
      font-size: 0.85rem;
      color: var(--muted);
      margin: 0;
    }
    .error {
      padding: 0.85rem;
      border-radius: 0.5rem;
      background: var(--err-bg);
      color: var(--err-fg);
    }
    .hidden { display: none; }
  </style>
</head>
<body>
  <main>
    <h1>Wicket Contact Invite</h1>
    <div id="valid" class="hidden">
      <p>Open your Wicket app, tap <strong>Add Contact</strong>, and paste this invite code or full link.</p>
      <span class="label">Invite code</span>
      <code id="invite-code" class="code"></code>
      <span class="label">Full link</span>
      <code id="invite-url" class="code"></code>
      <div class="actions">
        <button id="copy-code" class="primary" type="button">Copy invite code</button>
        <button id="copy-url" type="button">Copy full link</button>
      </div>
      <p id="copy-status" class="status" role="status" aria-live="polite"></p>
    </div>
    <div id="invalid" class="error hidden">
      This invite link is missing or malformed. Ask your contact to send the full Wicket invite link again.
    </div>
    <noscript>
      <p class="error">JavaScript is required to read the invite fragment from the URL. Copy the full address bar URL and paste it into Add Contact in Wicket.</p>
    </noscript>
  </main>
  <script>
    (function () {
      var fragment = window.location.hash ? window.location.hash.slice(1) : "";
      var pattern = /^[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/;
      var validEl = document.getElementById("valid");
      var invalidEl = document.getElementById("invalid");

      if (!pattern.test(fragment)) {
        invalidEl.classList.remove("hidden");
        return;
      }

      var rawCode = window.location.host + "#" + fragment;
      var fullUrl = "https://" + window.location.host + "/invite#" + fragment;
      document.getElementById("invite-code").textContent = rawCode;
      document.getElementById("invite-url").textContent = fullUrl;
      validEl.classList.remove("hidden");

      var statusEl = document.getElementById("copy-status");
      function copyText(value, label) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(value).then(
            function () { statusEl.textContent = label + " copied."; },
            function () { fallbackCopy(value, label); }
          );
          return;
        }
        fallbackCopy(value, label);
      }
      function fallbackCopy(value, label) {
        var area = document.createElement("textarea");
        area.value = value;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try {
          var ok = document.execCommand("copy");
          if (ok) {
            statusEl.textContent = label + " copied.";
          } else {
            statusEl.textContent = "Copy failed. Select the code above and copy it manually.";
          }
        } catch (e) {
          statusEl.textContent = "Copy failed. Select the code above and copy it manually.";
        }
        document.body.removeChild(area);
      }

      document.getElementById("copy-code").addEventListener("click", function () {
        copyText(rawCode, "Invite code");
      });
      document.getElementById("copy-url").addEventListener("click", function () {
        copyText(fullUrl, "Invite link");
      });
    })();
  </script>
</body>
</html>
`

func handleInvitePage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(invitePageHTML))
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func newSPAHandler(staticFS fs.FS) http.Handler {
	indexHTML, _ := fs.ReadFile(staticFS, "index.html")
	fileServer := http.FileServerFS(staticFS)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never swallow Connect/gRPC RPC paths under /wicket.v1.*
		if strings.HasPrefix(r.URL.Path, "/wicket.v1.") {
			http.NotFound(w, r)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cleanPath := path.Clean("/" + r.URL.Path)
		relPath := strings.TrimPrefix(cleanPath, "/")

		if relPath != "" && relPath != "index.html" && fs.ValidPath(relPath) {
			info, err := fs.Stat(staticFS, relPath)
			if err == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
			// Missing static assets under /assets/ should 404 instead of serving index.html.
			if strings.HasPrefix(relPath, "assets/") {
				http.NotFound(w, r)
				return
			}
		}

		if len(indexHTML) == 0 {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})
}
