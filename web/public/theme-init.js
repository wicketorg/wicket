try {
  const t = localStorage.getItem("wicket-theme");
  if (t === "light" || t === "dark") {
    document.documentElement.dataset.theme = t;
  }
} catch {
  // Storage can be blocked; keep the system theme.
}
