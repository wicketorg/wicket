import { describe, expect, it, vi } from "vitest";
import { loadCryptoCoreWasm } from "./wasmLoader";

describe("loadCryptoCoreWasm", () => {
  it("loads and runs the compiled crypto-core WASM module", async () => {
    const wasm = await loadCryptoCoreWasm();
    expect(wasm.protocolVersion()).toBe(1);
    expect(wasm.isSupportedVersion(1)).toBe(true);
    expect(wasm.isSupportedVersion(0)).toBe(false);
    expect(wasm.isSupportedVersion(2)).toBe(false);
  });

  it("caches the initialized module promise", async () => {
    const [first, second] = await Promise.all([
      loadCryptoCoreWasm(),
      loadCryptoCoreWasm(),
    ]);
    expect(first).toBe(second);
  });

  it("resets the cached promise after an init failure and retries cleanly", async () => {
    vi.resetModules();
    const initError = new Error("transient init failure");
    const initMock = vi
      .fn<() => Promise<void>>()
      .mockRejectedValueOnce(initError)
      .mockResolvedValueOnce(undefined);
    vi.doMock("./wasm/wicket_crypto_core.js", async (importOriginal) => ({
      ...(await importOriginal<
        typeof import("./wasm/wicket_crypto_core.js")
      >()),
      default: initMock,
      protocol_version: () => 1,
      is_supported_version: (v: number) => v === 1,
    }));
    try {
      const mod = await import("./wasmLoader");
      await expect(mod.loadCryptoCoreWasm()).rejects.toThrow(initError);
      const wasm = await mod.loadCryptoCoreWasm();
      expect(initMock).toHaveBeenCalledTimes(2);
      expect(wasm.protocolVersion()).toBe(1);
      expect(wasm.isSupportedVersion(1)).toBe(true);
    } finally {
      vi.doUnmock("./wasm/wicket_crypto_core.js");
      vi.resetModules();
    }
  });
});
