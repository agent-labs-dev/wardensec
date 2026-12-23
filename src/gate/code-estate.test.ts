import { describe, expect, it } from "vitest";
import { codeRecordKey, codeRecordText } from "../release/stock.js";
import { sha256, verifiedWith } from "../setup/__fixtures__/verified.js";
import { CODE_ESTATE, codeEstate } from "./code-estate.js";

// the gate's estate reads of the three code versions come from A03's code record, the same record setup's hub act
// derives them from, and only for zips whose recorded hash is the verified release's line.

const enc = (s: string) => new TextEncoder().encode(s);
const NOTARY = enc("notary");
const ADVISORIES = enc("advisories");
const base = verifiedWith({
  "wardensec-notary.zip": { bytes: NOTARY, delivery: ["bucket"] },
  "wardensec-advisories.zip": { bytes: ADVISORIES, delivery: ["bucket"] },
});
// Only the two zips are bucket-delivered here; the release ships no checks function.
const release = {
  ...base,
  manifest: {
    ...base.manifest,
    files: Object.fromEntries(
      Object.entries(base.manifest.files)
        .filter(([n]) => n !== "wardensec-checks.zip")
        .map(([n, f]) => [
          n,
          n.endsWith(".zip") && !n.includes("notary") && !n.includes("advisories")
            ? { ...f, delivery: ["registry" as const] }
            : f,
        ]),
    ),
  },
};
const store = (text: string | null) => ({
  get: (key: string) =>
    Promise.resolve(key === codeRecordKey(release.release_sha256) && text !== null ? enc(text) : null),
});

describe("codeEstate", () => {
  it("reads each version from the record, and empty for a zip the release does not ship", async () => {
    const text = codeRecordText([
      { zip: "wardensec-notary.zip", sha256: sha256(NOTARY), version: "vN.1" },
      { zip: "wardensec-advisories.zip", sha256: sha256(ADVISORIES), version: "vA+2/x=" },
    ]);
    expect(await codeEstate(store(text), release)).toEqual({
      "gate.notaryCodeVersion": { ok: true, value: "vN.1" },
      "gate.checksCodeVersion": { ok: true, value: "" },
      "gate.advisoriesCodeVersion": { ok: true, value: "vA+2/x=" },
    });
  });

  it("is not read, never guessed, when the record is missing, malformed or names other bytes", async () => {
    const other = codeRecordText([
      { zip: "wardensec-notary.zip", sha256: "0".repeat(64), version: "vN.1" },
      { zip: "wardensec-advisories.zip", sha256: sha256(ADVISORIES), version: "vA" },
    ]);
    for (const text of [null, "code x\n", other]) {
      const r = await codeEstate(store(text), release);
      for (const k of Object.keys(CODE_ESTATE)) expect(r[k as keyof typeof CODE_ESTATE].ok).toBe(false);
    }
  });
});
