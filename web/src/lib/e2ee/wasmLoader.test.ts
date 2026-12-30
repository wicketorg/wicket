import { describe, expect, it, vi } from "vitest";
import {
  getCryptoCoreWasm,
  getWasmLoaderState,
  isCryptoCoreWasmReady,
  loadCryptoCoreWasm,
} from "./wasmLoader";

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("loadCryptoCoreWasm", () => {
  it("loads and runs the compiled crypto-core WASM module", async () => {
    const wasm = await loadCryptoCoreWasm();
    expect(wasm.protocolVersion()).toBe(1);
    expect(wasm.isSupportedVersion(1)).toBe(true);
    expect(wasm.isSupportedVersion(0)).toBe(false);
    expect(wasm.isSupportedVersion(2)).toBe(false);
    expect(isCryptoCoreWasmReady()).toBe(true);
    const state = getWasmLoaderState();
    expect(state.phase).toBe("ready");
    if (state.phase === "ready") {
      expect(state.wasm).toBe(wasm);
    }
    expect(getCryptoCoreWasm()).toBe(wasm);
  });

  it("caches the initialized module promise", async () => {
    const [first, second] = await Promise.all([
      loadCryptoCoreWasm(),
      loadCryptoCoreWasm(),
    ]);
    expect(first).toBe(second);
  });

  it("tracks unloaded -> loading -> failed -> loading -> ready transitions and retries cleanly", async () => {
    vi.resetModules();
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const initError = new Error("transient init failure");
    const firstStarted = createDeferred<void>();
    const firstAttempt = createDeferred<void>();
    const secondStarted = createDeferred<void>();
    const secondAttempt = createDeferred<void>();

    const initMock = vi
      .fn<() => Promise<void>>()
      .mockImplementationOnce(() => {
        firstStarted.resolve();
        return firstAttempt.promise;
      })
      .mockImplementationOnce(() => {
        secondStarted.resolve();
        return secondAttempt.promise;
      });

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

      // Initial state: unloaded
      expect(mod.getWasmLoaderState()).toEqual({ phase: "unloaded" });
      expect(mod.isCryptoCoreWasmReady()).toBe(false);
      expect(() => mod.getCryptoCoreWasm()).toThrow(/state: unloaded/);

      // Start loading: transitions to loading and deduplicates concurrent callers
      const p1 = mod.loadCryptoCoreWasm();
      const p2 = mod.loadCryptoCoreWasm();
      expect(p1).toBe(p2);
      expect(mod.getWasmLoaderState().phase).toBe("loading");
      expect(mod.isCryptoCoreWasmReady()).toBe(false);
      expect(() => mod.getCryptoCoreWasm()).toThrow(/state: loading/);

      // Fail first attempt: transitions to failed, logs warning, preserves error
      await firstStarted.promise;
      firstAttempt.reject(initError);
      await expect(p1).rejects.toThrow(initError);
      const failedState = mod.getWasmLoaderState();
      expect(failedState).toEqual({ phase: "failed", error: initError });
      expect(mod.isCryptoCoreWasmReady()).toBe(false);
      expect(() => mod.getCryptoCoreWasm()).toThrow(/state: failed/);
      expect(warnSpy).toHaveBeenCalledTimes(1);

      // Retry from failed: transitions to loading -> ready
      const retryPromise = mod.loadCryptoCoreWasm();
      expect(mod.getWasmLoaderState().phase).toBe("loading");
      await secondStarted.promise;
      secondAttempt.resolve();
      const wasm = await retryPromise;

      expect(initMock).toHaveBeenCalledTimes(2);
      expect(mod.isCryptoCoreWasmReady()).toBe(true);
      const readyState = mod.getWasmLoaderState();
      expect(readyState.phase).toBe("ready");
      if (readyState.phase === "ready") {
        expect(readyState.wasm).toBe(wasm);
      }
      expect(mod.getCryptoCoreWasm()).toBe(wasm);
      expect(wasm.protocolVersion()).toBe(1);
      expect(wasm.isSupportedVersion(1)).toBe(true);
    } finally {
      warnSpy.mockRestore();
      vi.doUnmock("./wasm/wicket_crypto_core.js");
      vi.resetModules();
    }
  });
});
