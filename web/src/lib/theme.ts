export type ThemePreference = "system" | "light" | "dark";

export const THEME_STORAGE_KEY = "wicket-theme";

function isStoredTheme(value: string | null): value is "light" | "dark" {
  return value === "light" || value === "dark";
}

export function getThemePreference(): ThemePreference {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isStoredTheme(stored) ? stored : "system";
  } catch {
    return "system";
  }
}

export function applyThemePreference(pref: ThemePreference): void {
  if (pref === "light" || pref === "dark") {
    document.documentElement.dataset.theme = pref;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

export function setThemePreference(pref: ThemePreference): void {
  try {
    if (pref === "light" || pref === "dark") {
      window.localStorage.setItem(THEME_STORAGE_KEY, pref);
    } else {
      window.localStorage.removeItem(THEME_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors (e.g. private browsing or disabled storage).
  }
  applyThemePreference(pref);
}
