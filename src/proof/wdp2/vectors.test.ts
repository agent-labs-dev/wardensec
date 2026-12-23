import { createHash, createPrivateKey, createPublicKey, verify as cryptoVerify, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { SCRIPT, scriptCounts, scriptSha256 } from "../drill/script.js";
import { type DrillStatement, SCRATCH_SCHEMA, STATEMENT_SCHEMA } from "../drill/statement.js";
import {
  buildVectors,
  type Expect,
  FORGED,
  KEYS,
  type Vector,
  vectorBytes,
  ZERO_SIGNATURE,
} from "./__fixtures__/vectors.js";
import { ed25519PointIsUsable, SMALL_ORDER_Y } from "./ed25519.js";
import {
  DISCLOSURE,
  KNOWN_DRILLS,
  MAX_STATEMENT_CHARS,
  MAX_VALIDITY_S,
  MAX_WDPROOF2_BYTES,
  MIN_ORDER_LEAD_S,
  WDP2_CODES,
  WDP2_FORMAT,
  WDP2_STEPS,
} from "./format.js";
import { PROOF_RECORD_NOTE } from "./note.js";
import { verifyWdproof2Signatures } from "./verify.js";
import * as standalone from "./wdproof-verify.mjs";

// The shared vector file: what the builder makes, byte for byte; every vector gives its verdict in the product
// verifier and in the stand-alone verifier, the same code on every one; every code but the browser's own has a file
// that fails exactly there; and the two verifiers share their codes, steps, sentences and the drills they know.

const VECTORS = new URL("./__fixtures__/wdproof-vectors.v2.json", import.meta.url);

const expectOf = (v: ReturnType<typeof verifyWdproof2Signatures>): Expect =>
  v.ok
    ? {
        ok: true,
        statement_sha256: v.statement_sha256,
        keys: v.keys,
        claimed_domain: v.claimed_domain,
        dns: v.dns,
        words: v.words,
      }
    : { ok: false, code: v.code, record: v.record };

const previous = existsSync(VECTORS) ? readFileSync(VECTORS, "utf8") : null;
const built = `${JSON.stringify(
  buildVectors((bytes, at) => expectOf(verifyWdproof2Signatures(bytes, Date.parse(at))), previous),
  null,
  2,
)}\n`;
if (process.env.UPDATE_PROOF_VECTORS === "1" && previous !== built) writeFileSync(VECTORS, built);

interface VectorFile {
  readonly codes: unknown;
  readonly steps: unknown;
  readonly max_wdproof_bytes: number;
  readonly max_statement_chars: number;
  readonly vectors: readonly Vector[];
}

function file(): VectorFile {
  const parsed = parseStrict(readFileSync(VECTORS, "utf8"));
  if (!parsed.ok) throw new Error("the vector file does not parse");
  return parsed.value as unknown as VectorFile;
}

describe("the WDP2 vector file", () => {
  it("is exactly what the builder makes (regenerate with UPDATE_PROOF_VECTORS=1)", () => {
    expect(readFileSync(VECTORS, "utf8")).toBe(built);
  });

  it("lists the codes, steps and size limit the verifiers use", () => {
    const f = file();
    expect(f.codes).toEqual(WDP2_CODES);
    expect(f.steps).toEqual(WDP2_STEPS);
    expect(f.max_wdproof_bytes).toBe(MAX_WDPROOF2_BYTES);
    expect(f.max_statement_chars).toBe(MAX_STATEMENT_CHARS);
    expect(standalone.MAX_STATEMENT_CHARS).toBe(MAX_STATEMENT_CHARS);
  });

  it("gives every vector its verdict in the product verifier", () => {
    for (const v of file().vectors) {
      const got = expectOf(verifyWdproof2Signatures(vectorBytes(v), Date.parse(v.at)));
      expect({ name: v.name, ...got }).toEqual({ name: v.name, ...v.expect });
    }
  });

  it("gives every vector the same verdict in the stand-alone verifier", async () => {
    for (const v of file().vectors) {
      const s = await standalone.verifyWdproof(vectorBytes(v), Date.parse(v.at));
      const p = verifyWdproof2Signatures(vectorBytes(v), Date.parse(v.at));
      // A vector's `ok` is the signature-level verdict; the stand-alone file reports it as outcome "partial" with
      // `ok: false`, since it never checks the release.
      const got =
        s.outcome === "partial"
          ? {
              ok: true,
              statement_sha256: s.statement_sha256,
              keys: s.keys,
              claimed_domain: s.claimed_domain,
              dns: s.dns,
              words: s.words,
            }
          : { ok: false, code: s.code, record: s.record };
      expect({ name: v.name, ...got }).toEqual({ name: v.name, ...v.expect });
      // The whole verdict, not only the code: what each says it checked, and what it could not check offline.
      if (s.outcome === "partial" && p.ok) {
        expect(s.checked).toEqual(p.checked);
        expect(s.online).toEqual(p.online);
        expect([s.shows, p.shows]).toEqual([DISCLOSURE, DISCLOSURE]);
        expect(s.statement).toEqual(p.statement);
      } else if (s.outcome === "not_verified" && !p.ok) {
        expect([s.sentence, s.checked]).toEqual([p.sentence, p.checked]);
      }
    }
  });

  it("has valid files for EKS and ECS, Defend on and off, something not seen, something held, each algorithm", () => {
    const valid = file().vectors.filter((v) => v.expect.ok);
    const sts = valid.map((v) => (JSON.parse(v.input as string) as { statement: DrillStatement }).statement);
    expect(new Set(sts.map((s) => s.hosting))).toEqual(new Set(["eks", "ecs"]));
    expect(new Set(sts.map((s) => s.defend.on))).toEqual(new Set([true, false]));
    const steps = sts.flatMap((s) => s.steps);
    expect(steps.some((s) => s.seen < s.made)).toBe(true);
    expect(steps.some((s) => (s.held_for_a_person ?? 0) > 0)).toBe(true);
    const algs = new Set(valid.flatMap((v) => (v.expect.ok ? v.expect.keys.map((k) => k.alg) : [])));
    expect(algs).toEqual(new Set([-7, -8, -257]));
    expect(valid.some((v) => v.expect.ok && new Set(v.expect.keys.map((k) => k.keeper)).size === 2)).toBe(true);
  });

  it("fails at every code but the browser's own, each through a file built to fail exactly there", () => {
    const failing = file().vectors.filter((v) => !v.expect.ok);
    const codes = new Set(failing.map((v) => (v.expect.ok ? "" : v.expect.code)));
    expect([...codes].sort()).toEqual(
      WDP2_CODES.map(([c]) => c)
        .filter((c) => c !== "cannot_check_here")
        .sort(),
    );
    // A file that fails at a step passed every step before it: the verdict says so, and the codes before it are absent.
    for (const v of failing) {
      const r = verifyWdproof2Signatures(vectorBytes(v), Date.parse(v.at));
      if (r.ok) throw new Error(v.name);
      const at = WDP2_STEPS.findIndex(([s]) => s === WDP2_CODES.find(([c]) => c === r.code)?.[1]);
      expect(r.checked.length).toBe(at);
    }
  });

  it("names the scratch schema plainly, and never words for it", async () => {
    const v = file().vectors.find((x) => !x.expect.ok && x.expect.code === "scratch") as Vector;
    const p = verifyWdproof2Signatures(vectorBytes(v), Date.parse(v.at));
    const s = await standalone.verifyWdproof(vectorBytes(v), Date.parse(v.at));
    expect([p.ok, s.ok, s.outcome]).toEqual([false, false, "not_verified"]);
    for (const r of [p, s]) {
      if (r.ok || !("sentence" in r)) throw new Error("a rehearsal file must be refused with a sentence");
      expect(r.sentence).toBe(
        "The statement says it is a rehearsal under shortened test timing: it is not a Proof and may never be published.",
      );
      expect(Object.hasOwn(r, "words")).toBe(false);
    }
    expect(standalone.report(s)[0]).toMatch(/^Not verified: The statement says it is a rehearsal .* \[scratch\]$/);
  });
});

describe("the two verifiers share one definition", () => {
  it("the same codes, steps, sentences, limits and known drills", () => {
    expect(standalone.CODES).toEqual(WDP2_CODES);
    expect(standalone.STEPS).toEqual(WDP2_STEPS);
    expect(standalone.FORMAT).toBe(WDP2_FORMAT);
    expect(standalone.MAX_WDPROOF_BYTES).toBe(MAX_WDPROOF2_BYTES);
    expect(standalone.MAX_VALIDITY_S).toBe(MAX_VALIDITY_S);
    expect(standalone.MIN_ORDER_LEAD_S).toBe(MIN_ORDER_LEAD_S);
    expect(standalone.RECORD_NOTE).toBe(PROOF_RECORD_NOTE);
    expect(standalone.DISCLOSURE).toBe(DISCLOSURE);
    expect(standalone.SCHEMA).toBe(STATEMENT_SCHEMA);
    expect(standalone.SCRATCH_SCHEMA).toBe(SCRATCH_SCHEMA);
    expect(standalone.KNOWN_DRILLS).toEqual(KNOWN_DRILLS);
  });

  it("knows the drill by the script's own hash and counts", () => {
    const [known] = KNOWN_DRILLS;
    expect(known?.script).toBe(SCRIPT.script);
    expect(known?.version).toBe(SCRIPT.version);
    expect(known?.sha256).toBe(scriptSha256());
    expect(known?.sessions).toBe(SCRIPT.sessions);
    const { read, user, key, role } = scriptCounts();
    expect([known?.reads, known?.users, known?.keys, known?.roles]).toEqual([read, user, key, role]);
  });
});

describe("Ed25519 points", () => {
  const point = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, "hex"));
  const le = (n: bigint): string => {
    const out = Buffer.alloc(32);
    for (let i = 0; i < 32; i += 1) out[i] = Number((n >> BigInt(8 * i)) & 255n);
    return out.toString("hex");
  };
  const P = 2n ** 255n - 19n;

  it("the eight small-order encodings, their sign-bit spellings and every y at or above p are refused, in both", () => {
    const smallOrder = [
      `01${"00".repeat(31)}`,
      `ec${"ff".repeat(30)}7f`,
      "00".repeat(32),
      `${"00".repeat(31)}80`,
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    expect(SMALL_ORDER_Y.map(le).sort()).toEqual(
      [smallOrder[0], smallOrder[1], smallOrder[2], smallOrder[4], smallOrder[6]].sort(),
    );
    const refused = [
      ...smallOrder,
      `01${"00".repeat(30)}80`,
      `ec${"ff".repeat(30)}ff`,
      ...Array.from({ length: 19 }, (_, i) => le(P + BigInt(i))),
      ...Array.from({ length: 19 }, (_, i) => le(P + BigInt(i) + 2n ** 255n)),
    ];
    for (const h of refused)
      expect([h, ed25519PointIsUsable(point(h)), standalone.ed25519PointIsUsable(point(h))]).toEqual([h, false, false]);
  });

  it("every genuine key is usable, in both", () => {
    for (let i = 0; i < 200; i += 1) {
      const seed = createHash("sha256").update(`point ${i}`).update(randomBytes(4)).digest();
      const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
      const spki = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" })).export({
        type: "spki",
        format: "der",
      });
      const p = new Uint8Array(spki.subarray(12));
      expect([ed25519PointIsUsable(p), standalone.ed25519PointIsUsable(p)]).toEqual([true, true]);
    }
    const listedKey = new Uint8Array(Buffer.from(KEYS.ed25519.spki, "base64url").subarray(12));
    expect(ed25519PointIsUsable(listedKey)).toBe(true);
  });

  it("the platform alone accepts a zero signature under the identity key's spellings: the refusal is what stops it", () => {
    for (const k of [FORGED.identity, FORGED.identityAbove, FORGED.identitySign]) {
      const v = file().vectors.find((x) => (x.input ?? "").includes(k.credential_id)) as Vector;
      const doc = JSON.parse(v.input as string) as {
        order: { sig: { authenticator_data: string; client_data_json: string } };
      };
      expect(v.expect).toEqual({ ok: false, code: "bad_key", record: "order" });
      const data = Buffer.concat([
        Buffer.from(doc.order.sig.authenticator_data, "base64url"),
        createHash("sha256").update(Buffer.from(doc.order.sig.client_data_json, "base64url")).digest(),
      ]);
      const pub = createPublicKey({ key: Buffer.from(k.spki, "base64url"), format: "der", type: "spki" });
      expect([k.name, cryptoVerify(null, data, pub, ZERO_SIGNATURE)]).toEqual([k.name, true]);
    }
  });
});

describe("the records' free text", () => {
  it("is closed: one fixed note, in a module that imports nothing", () => {
    expect(PROOF_RECORD_NOTE).toBe("Warden test run");
    const src = readFileSync(new URL("./note.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/^\s*import\s/m);
    for (const v of file().vectors.filter((x) => x.expect.ok)) {
      const doc = JSON.parse(v.input as string) as { order: { body_c14n: string }; seal: { body_c14n: string } };
      for (const r of [doc.order, doc.seal])
        expect((JSON.parse(r.body_c14n) as { note: string }).note).toBe(PROOF_RECORD_NOTE);
    }
  });

  it("a pass says what the file shows of the install; a refusal does not", async () => {
    expect(DISCLOSURE).toBe(
      "This file shows AWS account ids, the Region, the install and approver ids and the signing host.",
    );
    for (const v of file().vectors.slice(0, 12)) {
      const lines = standalone.report(await standalone.verifyWdproof(vectorBytes(v), Date.parse(v.at)));
      expect([v.name, lines[1] === DISCLOSURE]).toEqual([v.name, v.expect.ok]);
    }
  });
});

describe("signature spellings", () => {
  it("accept both values of ECDSA s: WebAuthn does not ask authenticators for low s, and the hashes fix what is proved", () => {
    const vs = file().vectors;
    const base = vs[0] as Vector;
    const other = vs.find((v) => v.name.startsWith("valid: the order's ECDSA signature with s replaced")) as Vector;
    const sigOf = (v: Vector) =>
      (JSON.parse(v.input as string) as { order: { sig: { signature: string } } }).order.sig.signature;
    expect(sigOf(other)).not.toBe(sigOf(base));
    // A second spelling of one signature changes the file's bytes, not the statement, order or seal it proves.
    expect(other.expect).toEqual(base.expect);
  });
});
