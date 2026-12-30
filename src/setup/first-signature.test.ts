import { afterEach, describe, expect, it, vi } from "vitest";
import * as pairing from "../authority/genesis-pairing.js";
import { MIN_SIGN_BY_LEFT_MS } from "../notary/place.js";
import { type FirstSignaturePort, pairFirstSignature } from "./first-signature.js";

// The terminal's last moment to confirm. The notary refuses a record with less than 15 seconds left to its sign-by
// time, so a confirmation taken later than that could only be refused, and read as a registration that did not match.

const T0 = Date.UTC(2026, 9, 5, 12, 0, 0);
const SIGN_BY = T0 + 60_000;
const CUTOFF = SIGN_BY - 15_000;
const at = { deadline: SIGN_BY } as pairing.PairingInstall;

afterEach(() => vi.restoreAllMocks());

function terminal(over: Partial<FirstSignaturePort> = {}) {
  const clock = { t: T0 };
  vi.spyOn(pairing, "reviewPairing").mockReturnValue({
    digest: "digest",
    reading: ["reading"],
    words: "words",
    signBy: SIGN_BY,
    record: "record",
    body: "body",
  });
  const submit = vi.fn<FirstSignaturePort["submit"]>(async () => "refused");
  const confirm = vi.fn<FirstSignaturePort["confirm"]>(async () => true);
  const port: FirstSignaturePort = {
    challenge: "challenge",
    candidate: async () => new Uint8Array(1),
    confirm,
    submit,
    recordedHash: async () => null,
    sleep: async () => undefined,
    now: () => clock.t,
    ...over,
  };
  return { clock, submit, confirm, run: () => pairFirstSignature(at, "code", port) };
}

describe("the last moment to confirm the first signature", () => {
  it("is the notary's own: its least time left before the sign-by time", async () => {
    expect(MIN_SIGN_BY_LEFT_MS).toBe(15_000);
    const t = terminal();
    await t.run();
    expect(t.confirm).toHaveBeenCalledExactlyOnceWith("words", CUTOFF, ["reading"]);
  });

  it.each([
    [CUTOFF, 1],
    [CUTOFF + 1, 0],
    [SIGN_BY - 1, 0],
  ])("confirmed at %d, submits %d times", async (when, times) => {
    const t = terminal();
    t.confirm.mockImplementation(() => {
      t.clock.t = when;
      return Promise.resolve(true);
    });
    expect(await t.run()).toBe(times === 1 ? "refused" : "closed");
    expect(t.submit).toHaveBeenCalledTimes(times);
  });

  it("does not ask when the signature arrives after it", async () => {
    const t = terminal();
    t.clock.t = CUTOFF + 1;
    expect(await t.run()).toBe("closed");
    expect(t.confirm).not.toHaveBeenCalled();
    expect(t.submit).not.toHaveBeenCalled();
  });

  it("reads a refusal that comes back after it as time run out, not as a mismatch", async () => {
    const t = terminal();
    t.submit.mockImplementation(() => {
      t.clock.t = CUTOFF + 1;
      return Promise.resolve("refused");
    });
    expect(await t.run()).toBe("closed");
    t.clock.t = T0;
    t.submit.mockImplementation(async () => "refused");
    expect(await t.run()).toBe("refused");
  });
});
