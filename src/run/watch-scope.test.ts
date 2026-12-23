import { describe, expect, it } from "vitest";
import { evidenceGap } from "../authority/evidence.js";
import { gateMail } from "../notify/deliver.js";
import { neverPostBytes } from "../notify/gate.js";
import { sweep } from "../redact/redact.js";
import { frameMail, wrapWords } from "../witness/courier/mail.js";
import { pageHashPrefix, type StaleWatch, watchScopeWords } from "./watch-scope.js";

const DIGITS_FIRST = `123456789012345a${"b".repeat(48)}`;
const ALL_DIGITS = `${"1234567890".repeat(6)}1234`;
const HEX_NORMAL = `241c3d2fdc85ffff${"0".repeat(48)}`;
const GATE_OPTIONS = { packs: ["core"] as const, canaries: [] as const };

function stale(hash: string, key: string, seq = 2): StaleWatch {
  return {
    projection: {
      ledger: {} as never,
      channels: {} as never,
      verifiedAt: Date.UTC(2026, 9, 8, 12, 2),
      head: { seq, hash },
      signerFingerprint: null,
      notifyFingerprints: [],
    },
    evidence: [evidenceGap("release text", key)],
    bucket: "wardensec-authority-111122223333-abcd2345-g01",
    later: 2,
  };
}

function gatePage(words: readonly string[]) {
  const mail = frameMail(
    { subject: "Full scan complete: Watch coverage is stale", lines: words.flatMap((line) => wrapWords(line)) },
    { install_seal: null },
  );
  const text = [mail.subject, ...mail.lines].join("\n");
  return {
    text,
    violations: neverPostBytes(text, [], { ...GATE_OPTIONS, allowed_links: [] }),
    gated: gateMail(mail, "run", GATE_OPTIONS),
  };
}

describe("the page's words for stale Watch coverage", () => {
  it("passes the mail gate when the hash starts with twelve digits", () => {
    const words = watchScopeWords(stale(DIGITS_FIRST, `sha256/${DIGITS_FIRST}`), true);
    expect(words[0]).toContain("from record 2 (1234_5678_9012) at");
    const { violations, gated } = gatePage(words);
    expect(violations).toEqual([]);
    expect(gated.ok).toBe(true);
  });

  it("passes the mail gate for a 64-digit hash with no letter", () => {
    const words = watchScopeWords(stale(ALL_DIGITS, `sha256/${ALL_DIGITS}`), true);
    expect(words[0]).toContain("from record 2 (1234_5678_9012) at");
    const { violations, gated } = gatePage(words);
    expect(violations).toEqual([]);
    expect(gated.ok).toBe(true);
  });

  it("replaces a real account id at the start of a hex run and passes the mail gate", () => {
    const account = "111122223333";
    for (const key of [
      `${account}${"a".repeat(20)}`,
      `${account}${"a".repeat(52)}`,
      `${account}/sha256/${HEX_NORMAL}`,
    ]) {
      const words = watchScopeWords(stale(DIGITS_FIRST, key), true);
      const line = words.find((word) => word.startsWith("Could not read")) ?? "";
      expect(line).toContain("account");
      expect(line).not.toContain(account);
      expect(line).not.toContain("1111_2222_3333");
      const { violations, gated } = gatePage(words);
      expect(violations).toEqual([]);
      expect(gated.ok).toBe(true);
    }
  });

  it("shows a hash key in the grouped short form on a page", () => {
    const words = watchScopeWords(stale(DIGITS_FIRST, `sha256/${HEX_NORMAL}`), true);
    const line = words.find((word) => word.startsWith("Could not read")) ?? "";
    expect(line).toContain("sha256/241c_3d2f_dc85...");
    expect(line).not.toContain(HEX_NORMAL);
  });

  it("keeps the short form out of the phone sweep even beside a record number", () => {
    // Baseline: an unbroken 8-digit hash joins "record 2" into a 9-digit phone match.
    expect(sweep("from record 2 (12345678) at", { packs: ["core"] }).counts).toEqual({ phone: 1 });
    for (const [seq, hash] of [
      [2, "12345678"],
      [234, "123456789012"],
      [2, ALL_DIGITS],
    ] as const) {
      const words = watchScopeWords(stale(hash, `sha256/${HEX_NORMAL}`, seq), true);
      const { violations, gated } = gatePage(words);
      expect(violations).toEqual([]);
      expect(gated.ok).toBe(true);
    }
  });

  it.each([
    ["241c3d2fdc85ffff", "241c_3d2f_dc85"],
    ["123456789012e000", "1234_5678_9012"],
    ["0123456789ab0000", "0123_4567_89ab"],
    ["12345678", "1234_5678"],
  ])("shortens %s to %s without a 9-digit run", (hash, shown) => {
    const short = pageHashPrefix(hash);
    expect(short).toBe(shown);
    expect(short).not.toMatch(/[0-9]{9}/);
  });
});
