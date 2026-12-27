import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeAll } from "vitest";
import { loadCryptoCoreWasm } from "../lib/e2ee/wasmLoader";

beforeAll(async () => {
  await loadCryptoCoreWasm();
});

afterEach(() => {
  cleanup();
});
