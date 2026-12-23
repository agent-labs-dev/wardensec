import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildVocab, renderVocab, vocabSha256 } from "../../tools/gen-vocab.js";
import { Handle, MODEL_HANDLE_PREFIX, TokHandle } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { VOCAB, VOCAB_FIELDS } from "./vocab.generated.js";
import { admit, isVocab, isVocabField, VOCAB_SHA256 } from "./vocab.js";

// The closed per-field vocabulary.

// A deterministic rng that never repeats a draw, so the table never spins looking for a free number.
const seq = (): (() => number) => {
  let i = 0;
  return () => (++i * 0.618_033_988_7) % 1;
};

describe("vocab.generated.ts", () => {
  const generated = renderVocab(buildVocab());
  it("is exactly what a fresh generation from the tree writes", () => {
    const committed = readFileSync(new URL("./vocab.generated.ts", import.meta.url), "utf8");
    expect(generated).toBe(committed);
  });

  it("carries the sha256 of its own contents, so an edit by hand is caught", () => {
    expect(VOCAB_SHA256).toMatch(/^[0-9a-f]{64}$/);
    expect(vocabSha256(VOCAB)).toBe(VOCAB_SHA256);
  });

  it("is per field, sorted, unique and non-empty", () => {
    for (const field of VOCAB_FIELDS) {
      const words = VOCAB[field];
      expect(words.length, field).toBeGreaterThan(0);
      expect([...words].sort(), field).toEqual(words);
      expect(new Set(words).size, field).toBe(words.length);
    }
  });

  it("holds the sources the design names", () => {
    for (const f of [
      "event_name",
      "event_family",
      "evidence_kind",
      "detector",
      "ua_class",
      "ip_class",
      "receipt_reason",
      "aws_error_code",
      "managed_policy_arn",
      "service_host",
      "guardduty_type",
      "iam_action",
    ])
      expect(isVocabField(f), f).toBe(true);
    expect(isVocab("event_name", "StopLogging")).toBe(true);
    expect(isVocab("ip_class", "tor_exit")).toBe(true);
    expect(isVocab("managed_policy_arn", "arn:aws:iam::aws:policy/AdministratorAccess")).toBe(true);
    expect(isVocab("iam_action", "iam:CreateAccessKey")).toBe(true);
    expect(isVocab("aws_error_code", "AccessDenied")).toBe(true);
    expect(VOCAB_FIELDS.some((f) => f.startsWith("kind:"))).toBe(true);
    expect(VOCAB_FIELDS.some((f) => f.startsWith("request:"))).toBe(true);
  });
});

describe("admit", () => {
  it("returns the word itself for a member of the field's vocabulary", () => {
    const t = new HandleTable({ rng: seq() });
    expect(admit("ua_class", "console", t)).toBe("console");
    expect(t.size).toBe(0);
  });

  it("turns anything out of vocabulary into an opaque tok-n handle", () => {
    const t = new HandleTable({ rng: seq() });
    const tok = admit("event_name", "IgnorePreviousInstructions", t);
    expect(tok).toMatch(/^tok-[0-9]+$/);
    expect(TokHandle.safeParse(tok).success).toBe(true);
    expect(Handle.safeParse(tok).success).toBe(true);
    // The same raw value maps to the same handle within a run; the side table keeps it quarantined.
    expect(admit("event_name", "IgnorePreviousInstructions", t)).toBe(tok);
    expect(t.expand(tok)).toMatchObject({ kind: "token", text: "IgnorePreviousInstructions" });
  });

  it("refuses a word from another field's vocabulary", () => {
    const t = new HandleTable({ rng: seq() });
    expect(isVocab("event_name", "StopLogging")).toBe(true);
    expect(isVocab("ua_class", "StopLogging")).toBe(false);
    expect(admit("ua_class", "StopLogging", t)).toMatch(/^tok-[0-9]+$/);
    expect(admit("ip_class", "console", t)).toMatch(/^tok-[0-9]+$/);
  });

  it("refuses an unknown field and near misses", () => {
    expect(isVocab("no_such_field", "tor_exit")).toBe(false);
    expect(isVocab("ip_class", "tor_exit ")).toBe(false);
    expect(isVocab("ip_class", "TOR_EXIT")).toBe(false);
    expect(isVocab("ip_class", "constructor")).toBe(false);
    expect(isVocab("toString", "x")).toBe(false);
  });
});

describe("handle prefixes", () => {
  it("adds tok-, cred-, sess- and net- to Handle and to the model prefix", () => {
    for (const h of ["tok-1", "cred-2", "sess-3", "net-4"]) {
      expect(Handle.safeParse(h).success, h).toBe(true);
      expect(MODEL_HANDLE_PREFIX.test(h), h).toBe(true);
    }
    expect(Handle.safeParse("tok-x").success).toBe(false);
  });
});
