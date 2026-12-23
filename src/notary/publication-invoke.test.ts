import { expect, it, vi } from "vitest";
import { NOTARY_DEADLINE_MS } from "./invoke.js";
import { observeNotaryPublication, PublicationCheckTimeout } from "./publication-invoke.js";

it.each(["credentials", "invoke"] as const)("bounds %s under one overall timeout", async (stalled) => {
  vi.useFakeTimers();
  try {
    const identity = { accessKeyId: "fixture", secretAccessKey: "fixture" };
    let finishCredentials: (value: typeof identity) => void = () => undefined;
    const delayed = new Promise<typeof identity>((resolve) => {
      finishCredentials = resolve;
    });
    const invoke = vi.fn(() => new Promise<never>(() => undefined));
    const ref = { seq: 1, body_sha256: "a".repeat(64) };
    const result = observeNotaryPublication(
      ref,
      "us-east-1",
      () => (stalled === "credentials" ? delayed : Promise.resolve(identity)),
      () => invoke,
    ).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(NOTARY_DEADLINE_MS);
    expect(await result).toBeInstanceOf(PublicationCheckTimeout);
    finishCredentials(identity);
    await Promise.resolve();
    expect(invoke).toHaveBeenCalledTimes(stalled === "credentials" ? 0 : 1);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});
