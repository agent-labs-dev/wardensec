import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import {
  type GenesisFacts,
  ownerChannel,
  ownerCommitment,
  ownerFingerprint,
  SETUP_CODE,
  setupCommitment,
} from "../authority/kernel/genesis.js";
import { SEAL_WORDS, seal, sealText } from "../authority/kernel/seal.js";
import { AwsCallError } from "../install/aws-call.js";
import { hex, keeperId, SETUP_CODE as LEDGER_CODE, Ledger, newKey } from "../testing/authority-ledger.js";
import { memoryIo } from "./__fixtures__/acts.js";
import type { SetupAws } from "./aws.js";
import { SETUP_USAGE, setupDispatch } from "./dispatch.js";
import {
  a09bCommitment,
  a09Commitment,
  authorityBucketName,
  codeFromWords,
  codeWords,
  compareReadback,
  credentialStep,
  drawSetupCode,
  GENESIS_PATHS,
  genesisReadback,
  MAX_GENESIS_CREDENTIALS,
  NOT_YOUR_GENESIS,
  readGenesisSha256,
  readPositionZero,
  SETUP_WORD_COUNT,
  setupCodeLines,
  showFoundingReceipt,
} from "./genesis.js";

// the setup code, its commitment, the genesis choices and the readback (flow G).

const fixed = (fill: number) => (n: number) => new Uint8Array(n).fill(fill);
const counting = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);

describe("the setup code", () => {
  it.each([undefined, "owner@example.test"])("draws 256 bits for a new setup code with owner %s", (owner) => {
    const sizes: number[] = [];
    const d = drawSetupCode((n) => {
      sizes.push(n);
      return counting(n);
    }, owner);
    expect(sizes).toEqual([32]);
    expect(d.code).toMatch(/^v2_[A-Z2-7]{51}[AQ]$/);
    expect(d.words).toHaveLength(27);
    expect(codeFromWords(d.words.join(" "))).toMatchObject({ ok: true, code: d.code });
    expect(() => drawSetupCode(() => new Uint8Array(15), owner)).toThrow();
  });

  it("commits the new code under the first signature domain", () => {
    const d = drawSetupCode(counting);
    expect(d.code).toMatch(SETUP_CODE);
    expect(d.commitment).toBe(setupCommitment(d.code));
    expect(d.commitment).toBe(hex(`wardensec.genesis.v1\u0000${d.code}`));
    expect(() => drawSetupCode(() => new Uint8Array(14))).toThrow();
  });

  it("is shown as twenty-six seal words and a checksum word, and the words give the code back", () => {
    const d = drawSetupCode(counting);
    expect(d.words).toHaveLength(SETUP_WORD_COUNT);
    for (const w of d.words) expect(SEAL_WORDS).toContain(w);
    expect(codeWords(d.code)).toEqual(d.words);
    const back = codeFromWords(d.words.join(" "));
    expect(back).toEqual({ ok: true, code: d.code, commitment: d.commitment });
    // Spacing, case and separators people use when copying do not matter.
    expect(codeFromWords(`  ${d.words.join(",  ").toUpperCase()} `)).toMatchObject({ ok: true, code: d.code });
  });

  it("refuses words that are too few, off the list, or fail the checksum", () => {
    const d = drawSetupCode(counting);
    expect(codeFromWords(d.words.slice(0, 12).join(" "))).toMatchObject({
      ok: false,
      why: expect.stringMatching(/13 words/),
    });
    const typo = [...d.words];
    typo[3] = "zzzz";
    expect(codeFromWords(typo.join(" "))).toMatchObject({ ok: false, why: expect.stringMatching(/Word 4/) });
    const swapped = [...d.words];
    [swapped[0], swapped[1]] = [swapped[1] as string, swapped[0] as string];
    if (swapped[0] !== swapped[1]) {
      expect(codeFromWords(swapped.join(" "))).toMatchObject({ ok: false, why: expect.stringMatching(/last word/) });
    }
  });

  it("round-trips every code a draw can make, on many draws", () => {
    for (let s = 0; s < 256; s += 1) {
      const d = drawSetupCode((n) => Uint8Array.from({ length: n }, (_, i) => (s * 131 + i * 17 + i * i * 3) & 255));
      expect(codeFromWords(d.words.join(" "))).toMatchObject({ ok: true, code: d.code });
    }
    expect(drawSetupCode(fixed(0)).code).toBe("v2_" + "A".repeat(52));
  });

  it("prints the words and the commitment once, never the code", () => {
    const d = drawSetupCode(counting);
    const text = setupCodeLines(d).join("\n");
    for (const w of d.words) expect(text).toContain(w);
    expect(text).toContain(`--parameter GenesisCommitment=${d.commitment}`);
    expect(text).not.toContain(d.code);
    expect(text).toMatch(/Keep these setup words private/);
  });

  it("draws this account's owner-bound setup code without credentials", async () => {
    const owner = "you@example.test";
    const files = memoryIo();
    files.write(
      "/journal/answers.json",
      JSON.stringify({
        v: 2,
        region: "us-east-1",
        cluster: "demo-cluster",
        zone: "warden.example.test",
        firstOperatorEmail: owner,
        stateRetentionDays: "30",
        whereDnsLives: "elsewhere",
        watchScope: "this-account",
      }),
    );
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDispatch(["setup", "code", "--journal", "/journal"], {
      files,
      env: {},
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: true,
      stdoutIsTTY: true,
      drawBytes: counting,
      loader: () => Promise.reject(new Error("no AWS for setup code")),
    });
    expect(code).toBe(0);
    expect(err.join("")).toBe("");
    const d = drawSetupCode(counting, owner);
    expect(out.join("")).not.toContain(d.words.join(" "));
    expect(out.join("")).toContain("Your setup words are saved privately at ");
    expect(out.join("")).toContain(d.commitment);
    const saved = [...files.files.values()].join("\n");
    expect(saved).toContain(d.words.join(" "));
    expect(SETUP_USAGE).toMatch(/\n {2}code +draw the setup code/);
  });
});

describe("the commitment's life on the hub", () => {
  const LIVE = "a".repeat(64);
  const NEW = "b".repeat(64);

  it("A06 keeps the live value, takes a typed first one, and sends a change to A06b", () => {
    expect(a09Commitment({ carried: LIVE, typed: undefined })).toMatchObject({ kind: "keep", value: LIVE });
    expect(a09Commitment({ carried: LIVE, typed: LIVE })).toMatchObject({ kind: "keep", value: LIVE });
    expect(a09Commitment({ carried: LIVE, typed: NEW })).toMatchObject({ kind: "refuse", evenTyped: true });
    expect(a09Commitment({ carried: null, typed: NEW })).toMatchObject({ kind: "typed" });
    expect(a09Commitment({ carried: null, typed: undefined })).toMatchObject({ kind: "refuse", evenTyped: false });
    expect(a09Commitment({ carried: "unread", typed: undefined })).toMatchObject({ kind: "refuse" });
    expect(a09Commitment({ carried: null, typed: "B".repeat(64) })).toMatchObject({ kind: "refuse", evenTyped: true });
  });

  it("sends a first commitment to `warden setup go` and a new one to `warden setup code`, both saving words privately", () => {
    const first = a09Commitment({ carried: null, typed: undefined });
    expect(first.why).toContain("run `warden setup go`");
    expect(first.why).toContain("saves the setup words to a private file");
    expect(first.why).not.toContain("`warden setup code`");
    const malformed = a09Commitment({ carried: null, typed: "B".repeat(64) });
    expect(malformed.why).toContain("run `warden setup go`");
    expect(malformed.why).toContain("saves the setup words to a private file");
    const replace = a09bCommitment({ carried: LIVE, typed: undefined, positionZero: "absent" });
    expect(replace.why).toContain("run `warden setup code`, keep the private words file it saves");
    expect(replace.why).not.toContain("`warden setup go`");
  });

  it("A06b replaces it only while position 0 is provably empty", () => {
    const base = { carried: LIVE, typed: NEW } as const;
    expect(a09bCommitment({ ...base, positionZero: "absent" })).toMatchObject({ kind: "typed" });
    for (const positionZero of ["present", null, { unread: "refused" }] as const) {
      expect(a09bCommitment({ ...base, positionZero })).toMatchObject({ kind: "refuse", evenTyped: true });
    }
    expect(a09bCommitment({ ...base, positionZero: "present" })).toMatchObject({
      why: expect.stringMatching(/remove Warden and reinstall it.*ten years.*warden footprint --after-uninstall/),
    });
    expect(a09bCommitment({ carried: LIVE, typed: LIVE, positionZero: "absent" })).toMatchObject({ kind: "refuse" });
    expect(a09bCommitment({ carried: null, typed: NEW, positionZero: "absent" })).toMatchObject({ kind: "refuse" });
    expect(a09bCommitment({ carried: LIVE, typed: undefined, positionZero: "absent" })).toMatchObject({
      kind: "refuse",
      evenTyped: false,
    });
  });

  it("reads position 0 with one GetObject on the generation's bucket, owner-checked", async () => {
    const calls: unknown[] = [];
    const aws = (answer: "ok" | string) =>
      ({
        call: (service: string, action: string, input: unknown) => {
          calls.push([service, action, input]);
          return answer === "ok"
            ? Promise.resolve({ Body: null })
            : Promise.reject(new AwsCallError(service, action, answer, 404));
        },
      }) as unknown as SetupAws;
    const bucket = authorityBucketName("111122223333", "abcdefgh", "02");
    expect(bucket).toBe("wardensec-authority-111122223333-abcdefgh-g02");
    expect(await readPositionZero(aws("ok"), bucket, "111122223333")).toBe("present");
    expect(calls[0]).toEqual([
      "s3",
      "GetObject",
      { Bucket: bucket, Key: "r/000000000000.json", ExpectedBucketOwner: "111122223333" },
    ]);
    expect(await readPositionZero(aws("NoSuchKey"), bucket, "111122223333")).toBe("absent");
    expect(await readPositionZero(aws("NoSuchBucket"), bucket, "111122223333")).toBe("absent");
    expect(await readPositionZero(aws("AccessDenied"), bucket, "111122223333")).toMatchObject({ unread: /refused/ });
    expect(await readPositionZero(aws("SlowDown"), bucket, "111122223333")).toMatchObject({ unread: /failed/ });
  });
});

describe("the first-signature record's hash (DF-S35)", () => {
  it("is the SHA-256 of position 0 as stored, read owner-checked; absent and refused say so", async () => {
    const bytes = new TextEncoder().encode('{"genesis":true}');
    const calls: unknown[] = [];
    const aws = (answer: "ok" | string) =>
      ({
        call: (service: string, action: string, input: unknown) => {
          calls.push([service, action, input]);
          return answer === "ok"
            ? Promise.resolve({ Body: { transformToByteArray: () => Promise.resolve(bytes) } })
            : Promise.reject(new AwsCallError(service, action, answer, answer === "AccessDenied" ? 403 : 404));
        },
      }) as unknown as SetupAws;
    const bucket = authorityBucketName("111122223333", "abcdefgh", "01");
    expect(await readGenesisSha256(aws("ok"), bucket, "111122223333")).toEqual({
      sha256: createHash("sha256").update(bytes).digest("hex"),
    });
    expect(calls[0]).toEqual([
      "s3",
      "GetObject",
      { Bucket: bucket, Key: "r/000000000000.json", ExpectedBucketOwner: "111122223333" },
    ]);
    expect(await readGenesisSha256(aws("NoSuchKey"), bucket, "111122223333")).toBe("absent");
    expect(await readGenesisSha256(aws("AccessDenied"), bucket, "111122223333")).toMatchObject({ unread: /refused/ });
  });
});

describe("the first signature choices", () => {
  it("defaults to the browser and offers the bench as the stricter option", () => {
    expect(GENESIS_PATHS.filter((p) => p.default).map((p) => p.id)).toEqual(["browser"]);
    const bench = GENESIS_PATHS.find((p) => p.id === "bench");
    expect(bench?.words).toMatch(/optional, stricter/);
  });

  it("takes one passkey, offers a spare with a visible Skip, and stops at three", () => {
    expect(credentialStep(0)).toMatchObject({ step: "create", words: expect.stringMatching(/One is enough/) });
    expect(credentialStep(1)).toMatchObject({ step: "offer_spare", skip: "Skip" });
    expect(credentialStep(1).words).toMatch(/another device/);
    expect(credentialStep(2).step).toBe("another_or_done");
    expect(credentialStep(MAX_GENESIS_CREDENTIALS).step).toBe("done");
    expect(() => credentialStep(4)).toThrow(RangeError);
    expect(() => credentialStep(-1)).toThrow(RangeError);
  });
});

describe("the readback (flow G step 8)", () => {
  function founded(keys = [newKey(keeperId(1), true), newKey(keeperId(1))]) {
    const L = new Ledger();
    // genesis proposes no quorum table, so every configured quorum it signs is 1.
    L.genesis(keys, { quiet: 1, access: 1, root: 1, defend: 1 }, { signing: { notice_hold: true } });
    return { L, keys, state: fold(L.input(), L.now()) };
  }

  it("shows the landed words-based founding only once and names recovery", () => {
    const { state, L } = founded();
    const bytes = L.hub[0]?.bytes;
    if (!bytes) throw new Error("missing fixture genesis");
    const commitment = state.genesis?.commitment ?? "";
    let claimed = false;
    const lines: string[] = [];
    const show = (expected: string) =>
      showFoundingReceipt(
        state,
        expected,
        bytes,
        (text) => lines.push(text),
        () => {
          if (claimed) return false;
          claimed = true;
          return true;
        },
      );
    expect(show("another install")).toBe(false);
    expect(show(commitment)).toBe(true);
    expect(show(commitment)).toBe(true);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("Founding record stored on ");
    expect(lines[0]).toContain("First approver: AB");
    expect(lines[0]).toMatch(/ten years.*warden footprint --after-uninstall/);
    expect(lines[0]).toContain("ask the account administrator to remove Warden and reinstall it");
  });

  it("names the install fingerprint, each first signature key's class, model and fingerprint, and the founder", () => {
    const { state, keys } = founded();
    const r = genesisReadback(state);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.seal).toBe(sealText(seal(state.install?.genesis_hash) as NonNullable<ReturnType<typeof seal>>));
    expect(r.lines[0]).toBe(`Install fingerprint: ${r.seal}`);
    expect(r.keys.map((k) => k.fingerprint)).toEqual(keys.map((k) => hex(Buffer.from(k.spki, "base64url"))));
    expect(r.keys.map((k) => k.key_class)).toEqual(["synced", "device_bound"]);
    expect(r.lines.join("\n")).toMatch(/Passkey 1: Synced passkey/);
    expect(r.lines.join("\n")).toMatch(/First approver: AB/);
  });

  it("lists every choice the first signature carried, one line per signed field but the code's commitment", () => {
    const { state } = founded();
    const r = genesisReadback(state);
    if (!r.ok) throw new Error(r.why);
    const facts = state.genesis as GenesisFacts;
    // Neither the commitment nor the owner channel (the owner address's own line) is a choice of its own.
    expect(r.carried).toHaveLength(Object.keys(facts).length - 2);
    const text = r.carried.join("\n");
    expect(text).toMatch(/Approvals needed: quiet 1, access 1, who decides 1, Defend 1/);
    expect(text).toMatch(/Watchdog: not carried/);
    expect(text).toMatch(/Clusters: All of them/);
    expect(text).toMatch(/Hold a change until its notice is delivered: yes/);
    expect(text).toMatch(/Recovery waits: 7 days/);
    expect(text).toContain(facts.authority_bucket);
    expect(text).not.toContain(facts.commitment);
    for (const c of r.carried) expect(r.lines).toContain(`  ${c}`);
  });

  it("has nothing to read back before the first signature, or from a fold that did not verify", () => {
    const L = new Ledger();
    expect(genesisReadback(fold(L.input(), L.now()))).toMatchObject({
      ok: false,
      why: expect.stringMatching(/no first signature/),
    });
    const { L: L2 } = founded();
    const degraded = fold(L2.input({ commitments: { genesis: "f".repeat(64), recovery: null } }), L2.now());
    expect(degraded.degraded).not.toBeNull();
    expect(genesisReadback(degraded)).toMatchObject({ ok: false, why: expect.stringMatching(/did not verify/) });
  });

  it("the bench refuses to continue unless position 0 holds exactly the keys it created", () => {
    const { state } = founded();
    const r = genesisReadback(state);
    if (!r.ok) throw new Error(r.why);
    const mine = r.keys.map((k) => k.fingerprint);
    expect(compareReadback(r, [...mine].reverse())).toEqual({ ok: true });
    expect(
      compareReadback(
        r,
        mine.map((f) => f.toUpperCase()),
      ),
    ).toEqual({ ok: true });
    expect(compareReadback(r, mine.slice(0, 1))).toEqual({ ok: false, why: NOT_YOUR_GENESIS });
    expect(compareReadback(r, [...mine, "0".repeat(64)])).toEqual({ ok: false, why: NOT_YOUR_GENESIS });
    expect(compareReadback(r, ["0".repeat(64), mine[1] as string])).toEqual({ ok: false, why: NOT_YOUR_GENESIS });
    expect(NOT_YOUR_GENESIS).toMatch(/ten years.*warden footprint --after-uninstall/);
    expect(NOT_YOUR_GENESIS).toContain("Ask the account administrator to remove Warden and reinstall it.");
  });
});

// (4.13 rule 3): the launcher writes the owner address's fingerprint beside the setup words, in the one commitment the
// hub carries; the address itself never leaves the process.
describe("the owner address in the commitment", () => {
  const bytes = fixed(7);

  it("binds the owner fingerprint into the commitment, and keeps only hashes", () => {
    const d = drawSetupCode(bytes, "Founder@Example.test");
    expect(d.owner_fp).toBe(ownerFingerprint(d.code, "founder@example.test"));
    expect(d.commitment).toBe(ownerCommitment(d.code, d.owner_fp));
    expect(d.commitment).not.toBe(setupCommitment(d.code));
    expect(d.owner_channel).toEqual(ownerChannel(d.code));
    expect(JSON.stringify(d)).not.toMatch(/example\.test/i);
    expect(setupCodeLines(d).join("\n")).toMatch(/binds the owner address/);
  });

  it("draws the old commitment when no address is given", () => {
    const d = drawSetupCode(bytes);
    expect(d.commitment).toBe(setupCommitment(d.code));
    expect(d.owner_fp).toBeNull();
    expect(setupCodeLines(d).join("\n")).not.toMatch(/owner address/);
  });

  it("refuses anything but one address", () => {
    expect(() => drawSetupCode(bytes, "a@b.example, c@d.example")).toThrow(/one e-mail address/);
  });

  it("reads back whether the owner address was bound and every setting chosen at setup", () => {
    const L = new Ledger();
    const fp = ownerFingerprint(LEDGER_CODE, "founder@example.test") as string;
    L.genesis([newKey(keeperId(1))], undefined, {
      setup: { code: LEDGER_CODE, owner_fp: fp },
      policy: [{ key: "digest.max_items", op: "set", value: 10 }],
    });
    const state = fold(
      L.input({ commitments: { genesis: ownerCommitment(LEDGER_CODE, fp), recovery: null } }),
      L.now(),
    );
    const r = genesisReadback(state);
    if (!r.ok) throw new Error(r.why);
    const text = r.carried.join("\n");
    expect(text).toMatch(/Owner address: bound at setup/);
    expect(text).toMatch(/Settings chosen at setup: digest\.max_items set 10/);
  });
});
