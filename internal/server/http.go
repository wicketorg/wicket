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
  <meta name="theme-color" content="#F2F6F9" media="(prefers-color-scheme: light)">
  <meta name="theme-color" content="#0C151B" media="(prefers-color-scheme: dark)">
  <title>Wicket Invite</title>
  <style>
    :root {
      color-scheme: light dark;
      --wk-bg: #FFFFFF;
      --wk-side: #F2F6F9;
      --wk-raised: #E5ECF1;
      --wk-line: #D1D9DF;
      --wk-text: #121C23;
      --wk-muted: #566670;
      --wk-accent: #23709B;
      --wk-accent-text: #084868;
      --wk-own: #23709B;
      --wk-own-text: #FFFFFF;
      --wk-soft: #C9E2F3;
      --wk-soft-text: #084868;
      --wk-ok: #3B834E;
      --wk-err-bg: #FEF2F2;
      --wk-err-text: #991B1B;
      --wk-err-line: #FECACA;
      --page-bg: var(--wk-side);
      --card-bg: var(--wk-bg);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --wk-bg: #0C151B;
        --wk-side: #121C23;
        --wk-raised: #1C2830;
        --wk-line: #2B3740;
        --wk-text: #EAEFF3;
        --wk-muted: #A0ADB6;
        --wk-accent: #72B3DD;
        --wk-accent-text: #8CC6EC;
        --wk-own: #23709B;
        --wk-own-text: #FFFFFF;
        --wk-soft: #173649;
        --wk-soft-text: #BADDF5;
        --wk-ok: #73C385;
        --wk-err-bg: #3B1219;
        --wk-err-text: #FECACA;
        --wk-err-line: #7F1D1D;
        --page-bg: var(--wk-bg);
        --card-bg: var(--wk-side);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100dvh;
      display: grid;
      place-items: center;
      padding: 1.25rem;
      background: var(--page-bg);
      color: var(--wk-text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    main {
      width: 100%;
      max-width: 30rem;
      background: var(--card-bg);
      border: 1px solid var(--wk-line);
      border-radius: 16px;
      padding: 1.5rem;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 0.625rem;
      margin-bottom: 1.25rem;
      color: var(--wk-text);
    }
    .brand svg {
      display: block;
      flex-shrink: 0;
    }
    .wordmark {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 1.125rem;
      font-weight: 600;
      letter-spacing: -0.04em;
      line-height: 1;
      color: var(--wk-text);
    }
    h1 {
      margin: 0 0 0.5rem;
      font-size: 1.35rem;
      color: var(--wk-text);
    }
    p {
      margin: 0 0 1rem;
      color: var(--wk-muted);
    }
    p strong {
      color: var(--wk-text);
    }
    .label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--wk-muted);
      margin-bottom: 0.35rem;
    }
    .code {
      display: block;
      width: 100%;
      padding: 0.75rem;
      margin-bottom: 0.75rem;
      border: 1px solid var(--wk-line);
      border-radius: 12px;
      background: var(--wk-raised);
      color: var(--wk-text);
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
      min-height: 44px;
      border: 1px solid var(--wk-line);
      border-radius: 12px;
      padding: 0.65rem 1rem;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      background: transparent;
      color: var(--wk-text);
    }
    button:hover {
      background: var(--wk-raised);
    }
    button.primary {
      background: var(--wk-own);
      color: var(--wk-own-text);
      border-color: var(--wk-own);
    }
    button.primary:hover {
      filter: brightness(1.08);
    }
    button:focus-visible {
      outline: 2px solid var(--wk-accent);
      outline-offset: 2px;
    }
    .status {
      min-height: 1.25rem;
      font-size: 0.85rem;
      color: var(--wk-muted);
      margin: 0;
    }
    .error {
      padding: 0.85rem;
      border: 1px solid var(--wk-err-line);
      border-radius: 12px;
      background: var(--wk-err-bg);
      color: var(--wk-err-text);
    }
    .hidden { display: none; }
  </style>
</head>
<body>
  <main>
    <div class="brand">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 97.440 62.340" width="37.51" height="24" aria-hidden="true">
        <g transform="translate(6.720 6.720) scale(1.00000) translate(-8.000 -25.550)" fill="currentColor">
          <path d="M52.89 52.91 L50.00 46.36 L47.11 52.91 L40.28 52.91 L39.96 52.92 L39.64 52.96 L39.32 53.01 L39.01 53.08 L38.70 53.18 L38.40 53.29 L38.11 53.42 L37.83 53.57 L37.55 53.74 L37.29 53.93 L37.04 54.13 L36.81 54.35 L36.59 54.59 L36.38 54.84 L36.20 55.10 L36.03 55.37 L35.87 55.66 L35.74 55.95 L35.63 56.25 L35.53 56.56 L35.46 56.87 L35.41 57.19 L35.38 57.51 L35.37 57.83 L35.37 69.54 L35.38 69.86 L35.41 70.18 L35.46 70.50 L35.53 70.81 L35.63 71.12 L35.74 71.42 L35.87 71.71 L36.03 72.00 L36.20 72.27 L36.38 72.53 L36.59 72.78 L36.81 73.01 L37.04 73.23 L37.29 73.44 L37.55 73.62 L37.83 73.79 L38.11 73.95 L38.40 74.08 L38.70 74.19 L39.01 74.29 L39.32 74.36 L39.64 74.41 L39.96 74.44 L40.28 74.45 L59.72 74.45 L60.04 74.44 L60.36 74.41 L60.68 74.36 L60.99 74.29 L61.30 74.19 L61.60 74.08 L61.89 73.95 L62.17 73.79 L62.45 73.62 L62.71 73.44 L62.96 73.23 L63.19 73.01 L63.41 72.78 L63.62 72.53 L63.80 72.27 L63.97 72.00 L64.13 71.71 L64.26 71.42 L64.37 71.12 L64.47 70.81 L64.54 70.50 L64.59 70.18 L64.62 69.86 L64.63 69.54 L64.63 57.83 L64.62 57.51 L64.59 57.19 L64.54 56.87 L64.47 56.56 L64.37 56.25 L64.26 55.95 L64.13 55.66 L63.97 55.37 L63.80 55.10 L63.62 54.84 L63.41 54.59 L63.19 54.35 L62.96 54.13 L62.71 53.93 L62.45 53.74 L62.17 53.57 L61.89 53.42 L61.60 53.29 L61.30 53.18 L60.99 53.08 L60.68 53.01 L60.36 52.96 L60.04 52.92 L59.72 52.91 L52.89 52.91 Z"/>
          <path d="M12.92 25.55 L12.59 25.56 L12.27 25.59 L11.96 25.64 L11.64 25.71 L11.34 25.81 L11.04 25.92 L10.74 26.05 L10.46 26.21 L10.19 26.38 L9.92 26.56 L9.67 26.77 L9.44 26.99 L9.22 27.22 L9.02 27.47 L8.83 27.73 L8.66 28.00 L8.51 28.29 L8.37 28.58 L8.26 28.88 L8.17 29.19 L8.09 29.50 L8.04 29.82 L8.01 30.14 L8.00 30.46 L8.00 42.17 L8.01 42.49 L8.04 42.81 L8.09 43.13 L8.17 43.44 L8.26 43.75 L8.37 44.05 L8.51 44.34 L8.66 44.63 L8.83 44.90 L9.02 45.16 L9.22 45.41 L9.44 45.65 L9.67 45.87 L9.92 46.07 L10.19 46.26 L10.46 46.43 L10.74 46.58 L11.04 46.71 L11.34 46.82 L11.64 46.92 L11.96 46.99 L12.27 47.04 L12.59 47.08 L12.92 47.09 L26.99 47.09 L32.35 47.09 L44.08 47.09 L37.27 40.89 L37.27 30.46 L37.25 30.14 L37.22 29.82 L37.17 29.50 L37.10 29.19 L37.00 28.88 L36.89 28.58 L36.76 28.29 L36.61 28.00 L36.44 27.73 L36.25 27.47 L36.05 27.22 L35.83 26.99 L35.59 26.77 L35.34 26.56 L35.08 26.38 L34.81 26.21 L34.52 26.05 L34.23 25.92 L33.93 25.81 L33.62 25.71 L33.31 25.64 L32.99 25.59 L32.67 25.56 L32.35 25.55 L12.92 25.55 Z"/>
          <path d="M67.65 25.55 L67.33 25.56 L67.01 25.59 L66.69 25.64 L66.38 25.71 L66.07 25.81 L65.77 25.92 L65.48 26.05 L65.19 26.21 L64.92 26.38 L64.66 26.56 L64.41 26.77 L64.17 26.99 L63.95 27.22 L63.75 27.47 L63.56 27.73 L63.39 28.00 L63.24 28.29 L63.11 28.58 L63.00 28.88 L62.90 29.19 L62.83 29.50 L62.78 29.82 L62.75 30.14 L62.73 30.46 L62.73 40.89 L55.92 47.09 L67.65 47.09 L73.01 47.09 L87.08 47.09 L87.41 47.08 L87.73 47.04 L88.04 46.99 L88.36 46.92 L88.66 46.82 L88.96 46.71 L89.26 46.58 L89.54 46.43 L89.81 46.26 L90.08 46.07 L90.33 45.87 L90.56 45.65 L90.78 45.41 L90.98 45.16 L91.17 44.90 L91.34 44.63 L91.49 44.34 L91.63 44.05 L91.74 43.75 L91.83 43.44 L91.91 43.13 L91.96 42.81 L91.99 42.49 L92.00 42.17 L92.00 30.46 L91.99 30.14 L91.96 29.82 L91.91 29.50 L91.83 29.19 L91.74 28.88 L91.63 28.58 L91.49 28.29 L91.34 28.00 L91.17 27.73 L90.98 27.47 L90.78 27.22 L90.56 26.99 L90.33 26.77 L90.08 26.56 L89.81 26.38 L89.54 26.21 L89.26 26.05 L88.96 25.92 L88.66 25.81 L88.36 25.71 L88.04 25.64 L87.73 25.59 L87.41 25.56 L87.08 25.55 L67.65 25.55 Z"/>
        </g>
      </svg>
      <span class="wordmark" translate="no">wicket</span>
    </div>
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
