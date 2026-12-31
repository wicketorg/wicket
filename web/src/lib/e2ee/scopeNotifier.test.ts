// @vitest-environment node
import { create } from "@bufbuild/protobuf";
import { describe, expect, it, vi } from "vitest";
import { GetKeyVaultResponseSchema } from "../../gen/wicket/v1/client_pb";
import { ALL_INVALIDATION_SCOPES, ScopeNotifier } from "./scopeNotifier";

describe("ScopeNotifier", () => {
  it("preserves snapshot and scopeVersions reference stability between emits", () => {
    const notifier = new ScopeNotifier({ phase: "checking" });
    const first = notifier.getSnapshot();
    expect(notifier.getSnapshot()).toBe(first);
    expect(first).toEqual({
      vaultState: { phase: "checking" },
      vault: null,
      decryptErrorCount: 0,
      version: 0,
      scopeVersions: {
        messages: 0,
        groupNames: 0,
        contactNicknames: 0,
      },
    });

    const vault = create(GetKeyVaultResponseSchema, { exists: true });
    notifier.emit({ phase: "unlocked" }, vault);
    const second = notifier.getSnapshot();
    expect(second).not.toBe(first);
    expect(notifier.getSnapshot()).toBe(second);
    expect(second.version).toBe(1);
    expect(second.vault).toBe(vault);
    // Omitting scopes preserves the existing scopeVersions reference.
    expect(second.scopeVersions).toBe(first.scopeVersions);

    notifier.emit({ phase: "unlocked" }, vault, { scopes: [] });
    const third = notifier.getSnapshot();
    expect(third.version).toBe(2);
    expect(third.scopeVersions).toBe(first.scopeVersions);
  });

  it("increments only requested invalidation scopes and respects bumpVersion: false", () => {
    const notifier = new ScopeNotifier({ phase: "unlocked" });

    notifier.emit({ phase: "unlocked" }, null, { scopes: ["messages"] });
    expect(notifier.getSnapshot().version).toBe(1);
    expect(notifier.getSnapshot().scopeVersions).toEqual({
      messages: 1,
      groupNames: 0,
      contactNicknames: 0,
    });

    notifier.emit({ phase: "unlocked" }, null, {
      bumpVersion: false,
      scopes: ["group_names", "contact_nicknames"],
    });
    expect(notifier.getSnapshot().version).toBe(1);
    expect(notifier.getSnapshot().scopeVersions).toEqual({
      messages: 1,
      groupNames: 1,
      contactNicknames: 1,
    });

    notifier.emit({ phase: "locked", pairing: { phase: "idle" } }, null, {
      scopes: ALL_INVALIDATION_SCOPES,
    });
    expect(notifier.getSnapshot().version).toBe(2);
    expect(notifier.getSnapshot().scopeVersions).toEqual({
      messages: 2,
      groupNames: 2,
      contactNicknames: 2,
    });
  });

  it("notifies active subscribers on emit, ignores them on updateSnapshot, and supports idempotent unsubscribe", () => {
    const notifier = new ScopeNotifier({ phase: "checking" });
    const listenerA = vi.fn();
    const listenerB = vi.fn();

    const unsubA = notifier.subscribe(listenerA);
    notifier.subscribe(listenerB);

    notifier.updateSnapshot({ phase: "unlocked" }, null);
    expect(listenerA).not.toHaveBeenCalled();
    expect(listenerB).not.toHaveBeenCalled();
    expect(notifier.getSnapshot().vaultState).toEqual({ phase: "unlocked" });
    expect(notifier.getSnapshot().version).toBe(1);

    notifier.emit({ phase: "unlocked" }, null);
    expect(listenerA).toHaveBeenCalledTimes(1);
    expect(listenerB).toHaveBeenCalledTimes(1);

    unsubA();
    unsubA();
    notifier.emit({ phase: "locked", pairing: { phase: "idle" } }, null);
    expect(listenerA).toHaveBeenCalledTimes(1);
    expect(listenerB).toHaveBeenCalledTimes(2);
  });

  it("recordDecryptError increments decryptErrorCount and notifies without bumping version or scopes", () => {
    const notifier = new ScopeNotifier({ phase: "unlocked" });
    const listener = vi.fn();
    notifier.subscribe(listener);

    const beforeScopes = notifier.getSnapshot().scopeVersions;
    notifier.recordDecryptError({ phase: "unlocked" }, null);
    notifier.recordDecryptError({ phase: "unlocked" }, null);

    expect(notifier.getDecryptErrorCount()).toBe(2);
    expect(notifier.getSnapshot().decryptErrorCount).toBe(2);
    expect(notifier.getSnapshot().version).toBe(0);
    expect(notifier.getSnapshot().scopeVersions).toBe(beforeScopes);
    expect(listener).toHaveBeenCalledTimes(2);
  });
});
