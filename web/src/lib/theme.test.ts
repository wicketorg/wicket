import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  applyThemePreference,
  getThemePreference,
  setThemePreference,
  THEME_STORAGE_KEY,
} from "./theme";

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? (store.get(key) ?? null) : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

describe("theme", () => {
  let originalDescriptor: PropertyDescriptor | undefined;
  let storage: Storage;

  beforeEach(() => {
    originalDescriptor = Object.getOwnPropertyDescriptor(
      window,
      "localStorage",
    );
    storage = createMemoryStorage();
    Object.defineProperty(window, "localStorage", {
      value: storage,
      configurable: true,
      writable: true,
    });
    delete document.documentElement.dataset.theme;
  });

  afterEach(() => {
    delete document.documentElement.dataset.theme;
    if (originalDescriptor) {
      Object.defineProperty(window, "localStorage", originalDescriptor);
    }
  });

  it("defaults to system when storage is empty", () => {
    expect(getThemePreference()).toBe("system");
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });

  it("persists and applies light theme", () => {
    setThemePreference("light");

    expect(storage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(getThemePreference()).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("persists and applies dark theme", () => {
    setThemePreference("dark");

    expect(storage.getItem(THEME_STORAGE_KEY)).toBe("dark");
    expect(getThemePreference()).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("clears storage and removes data-theme when reset to system", () => {
    setThemePreference("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");

    setThemePreference("system");

    expect(storage.getItem(THEME_STORAGE_KEY)).toBeNull();
    expect(getThemePreference()).toBe("system");
    expect(document.documentElement.hasAttribute("data-theme")).toBe(false);
  });

  it("applies theme attribute without modifying storage", () => {
    applyThemePreference("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(storage.getItem(THEME_STORAGE_KEY)).toBeNull();

    applyThemePreference("system");
    expect(document.documentElement.hasAttribute("data-theme")).toBe(false);
  });

  it("falls back to system for invalid or corrupt stored values", () => {
    storage.setItem(THEME_STORAGE_KEY, "midnight");
    expect(getThemePreference()).toBe("system");

    storage.setItem(THEME_STORAGE_KEY, "");
    expect(getThemePreference()).toBe("system");
  });

  it("handles localStorage errors gracefully", () => {
    Object.defineProperty(window, "localStorage", {
      get() {
        throw new Error("storage unavailable");
      },
      configurable: true,
    });

    expect(getThemePreference()).toBe("system");

    expect(() => setThemePreference("dark")).not.toThrow();
    expect(document.documentElement.dataset.theme).toBe("dark");

    expect(() => setThemePreference("system")).not.toThrow();
    expect(document.documentElement.hasAttribute("data-theme")).toBe(false);
  });
});
