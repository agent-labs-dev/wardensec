import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { DrillStatement } from "../drill/statement.js";
import { type Vector, vectorBytes } from "./__fixtures__/vectors.js";
import { HOLD_REASON_WORDS, OFFLINE_HEADLINE, PLAN_HOLD_S, WDP2_STEPS } from "./format.js";
import * as standalone from "./wdproof-verify.mjs";
import { duration, proofWords } from "./words.js";

// The words a verifier may print (PROOF-DESIGN section 3, "Words", binding). They may say what the drill did and what
// Warden saw and contained, and must show what was not seen or not contained even when that is 0. They may not say
// secure, certified, audited, compliant, protected, guaranteed, unhackable, "stops AI attacks", make any comparison or
// "better than", claim anything beyond the drill's moves, or carry a rehearsal's number (a scratch file has no words).

const REFUSED = [
  /\bsecur/i,
  /\bcertif/i,
  /\baudit/i,
  /\bcomplian/i,
  /\bprotect/i,
  /\bguarant/i,
  /\bunhackable\b/i,
  /\bstops? ai\b/i,
  /\bai attacks?\b/i,
  /\bbetter\b/i,
  /\bbest\b/i,
  /\bfaster\b/i,
  /\bsafe\b/i,
  /\bbulletproof\b/i,
  /\bprovably\b/i,
  /\bverified secure\b/i,
];

const VECTORS = new URL("./__fixtures__/wdproof-vectors.v2.json", import.meta.url);
const vectors = (JSON.parse(readFileSync(VECTORS, "utf8")) as { vectors: Vector[] }).vectors;
const valid = vectors.filter((v) => v.expect.ok);
const statementOf = (v: Vector): DrillStatement =>
  (JSON.parse(v.input as string) as { statement: DrillStatement }).statement;

const SOURCES = ["./words.ts", "./wdproof-verify.mjs", "./format.ts", "./verify.ts"].map((p) => ({
  p,
  text: readFileSync(new URL(p, import.meta.url), "utf8"),
}));

/** The template and string literals of a source file: everything it can print. */
function literals(text: string): string[] {
  return [...text.matchAll(/`[^`]*`|"(?:[^"\\\n]|\\.)*"/g)].map((m) => m[0]);
}

describe("the words of a verified Proof", () => {
  it("use no refused word, in any line a verifier prints or any string it can print", () => {
    const lines = valid.flatMap((v) => (v.expect.ok ? v.expect.words : []));
    expect(lines.length).toBeGreaterThan(30);
    for (const line of lines) for (const re of REFUSED) expect([line, re.test(line)]).toEqual([line, false]);
    for (const { p, text } of SOURCES)
      for (const s of literals(text)) for (const re of REFUSED) expect([p, s, re.test(s)]).toEqual([p, s, false]);
  });

  it("show what was not seen and not contained for every move, even when that is 0", () => {
    for (const v of valid) {
      const st = statementOf(v);
      const lines = proofWords(st, false);
      for (const s of st.steps) {
        const line = lines.find((l) =>
          l.startsWith(`${{ read: "reads", user: "decoy users", key: "decoy keys", role: "decoy roles" }[s.move]}:`),
        );
        expect(line).toContain(`not seen ${s.made - s.seen}`);
        if (s.contained !== null) expect(line).toContain(`not contained ${s.made - s.contained}`);
        else expect(line).not.toContain("contained");
      }
      if (!st.defend.on) expect(lines).toContain("Defend off: this Proof shows what was seen, and contains nothing.");
    }
  });

  it("name the domain, the drill and its version, the date, the release and the expiry, and nothing else of the run", () => {
    const st = statementOf(valid[0] as Vector);
    const lines = proofWords(st, false);
    expect(lines[0]).toBe(
      "Stolen-key swarm test run v1 · 2026-10-06 · the statement names example.com, not checked against its DNS record",
    );
    expect(lines.at(-1)).toBe("release 0.4.0-alpha.4 · on EKS · issued 2026-10-06 · expires 2027-01-04");
    const text = lines.join("\n");
    // No account, ARN, run id, order hash, finding count or coverage figure: those stay in the statement.
    expect(text).not.toMatch(/arn:|\d{12}|q4m8x2k7|open findings|accounts/);
  });

  it("name the domain as the statement's claim, and head them 'Warden Proof · <domain>' only once DNS binds it", () => {
    for (const v of valid) {
      const st = statementOf(v);
      const [unbound, bound] = [proofWords(st, false), proofWords(st, true)];
      expect(unbound[0]).not.toMatch(/Warden Proof|self-run|its own/);
      expect(unbound[0]).toContain(`the statement names ${st.subject.domain}, not checked against its DNS record`);
      expect(bound[0]?.startsWith(`Warden Proof · ${st.subject.domain} · `)).toBe(true);
      expect(bound.slice(1)).toEqual(unbound.slice(1));
      // A verdict carries the offline lines, and its domain as a claim.
      expect(v.expect.ok && v.expect.words).toEqual(unbound);
      expect(v.expect.ok && v.expect.claimed_domain).toBe(st.subject.domain);
    }
  });

  it("are the same lines in the product and the stand-alone verifier", () => {
    for (const v of valid) {
      const st = statementOf(v);
      for (const bound of [false, true]) expect(standalone.words(st, bound)).toEqual(proofWords(st, bound));
      expect(standalone.words(st)).toEqual(proofWords(st, false));
    }
    for (const s of [0, 40, 59, 60, 61, 190, 3599, 3600, 3660, 7322]) expect(standalone.duration(s)).toBe(duration(s));
    expect([duration(190), duration(120), duration(3900)]).toEqual(["3 min 10 s", "2 min", "1 h 5 min"]);
  });

  it("say the caller's lock-out includes the plan's hold, and never claim one that did not happen", () => {
    const lines = valid.flatMap((v) => proofWords(statementOf(v), false).filter((l) => l.startsWith("the caller")));
    expect(lines).toContain(
      "the caller: seen after 45 s, locked out by a signed plan after 21 min (includes a 15-minute hold)",
    );
    expect(lines).toContain("the caller: seen after 45 s, not locked out (no plan signed)");
    expect(lines).toContain("the caller: seen after 45 s, not locked out (Defend off)");
    // In force 5 minutes after the signing: the times do not show a 15-minute hold, so none is claimed.
    expect(lines).toContain("the caller: seen after 45 s, locked out by a signed plan after 10 min");
    for (const v of valid) {
      const c = statementOf(v).caller;
      const line = proofWords(statementOf(v), false).find((l) => l.startsWith("the caller")) as string;
      const gap = c.in_force_s !== null && c.signed_s !== null ? c.in_force_s - c.signed_s : -1;
      expect([v.name, line.includes("15-minute hold")]).toEqual([v.name, gap >= PLAN_HOLD_S]);
    }
  });

  it("print a held reason only from the closed list, in its fixed words", () => {
    // Defend's ledger list, read from its source (the wdp2 files import nothing of src/verifier), plus the drill's two.
    const src = readFileSync(new URL("../../verifier/parse.ts", import.meta.url), "utf8");
    const block = src.slice(src.indexOf("export const HOLD_REASONS = Object.freeze(["));
    const ledger = [...block.slice(0, block.indexOf("] as const)")).matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
    expect(ledger.length).toBeGreaterThan(20);
    expect(Object.keys(HOLD_REASON_WORDS).sort()).toEqual([...ledger, "rehearsing", "unstated"].sort());
    expect(standalone.HOLD_REASON_WORDS).toEqual(HOLD_REASON_WORDS);
    expect(standalone.PLAN_HOLD_S).toBe(PLAN_HOLD_S);
    for (const w of Object.values(HOLD_REASON_WORDS))
      for (const re of REFUSED) expect([w, re.test(w)]).toEqual([w, false]);
    const st = statementOf(valid[0] as Vector);
    expect(proofWords(st, false).find((l) => l.startsWith("decoy users"))).toContain("held for a person 1 (budget)");
  });

  it("say a refusal was by the company's own controls", () => {
    const lines = valid.flatMap((v) => proofWords(statementOf(v), false));
    expect(lines.some((l) => l.endsWith("; 4 moves refused by the company's own controls"))).toBe(true);
    expect(lines.join("\n")).not.toMatch(/your own controls/);
  });

  it("never say the file was signed by the install's keepers, that a person was present, or that the run used production timing", async () => {
    // Offline, a pass shows that the holder of the listed keys signed; the flags are what the signature's data says.
    const claims =
      /keepers\b|install's keepers|person (?:was )?present|with the person|a person was there|run used production/i;
    expect(standalone.OFFLINE_HEADLINE).toBe(OFFLINE_HEADLINE);
    expect(OFFLINE_HEADLINE).not.toMatch(/verified/i);
    const fixed = [standalone.OFFLINE_HEADLINE, ...WDP2_STEPS.map(([, t]) => t)];
    for (const t of fixed) expect([t, claims.test(t)]).toEqual([t, false]);
    for (const v of valid) {
      const out = standalone.report(await standalone.verifyWdproof(vectorBytes(v), Date.parse(v.at))).join("\n");
      expect(out.split("\n")[0]).toBe("Signatures valid, release not checked.");
      expect([v.name, claims.test(out), /Warden Proof ·/.test(out)]).toEqual([v.name, false, false]);
      const doc = JSON.parse(v.input as string) as { party: { origin: string } };
      expect(out).toContain(
        `each signature's data says it was made on ${doc.party.origin} with user presence and user verification set.`,
      );
    }
  });
});
