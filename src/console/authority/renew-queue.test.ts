import { describe, expect, it } from "vitest";
import { readBody } from "../../authority/kernel/body.js";
import { describeWarrant } from "../../authority/kernel/describe.js";
import { parseEnvelope, recordKey } from "../../authority/kernel/record.js";
import { seal } from "../../authority/kernel/seal.js";
import { finding } from "../../model/__fixtures__/samples.js";
import { type Finding, findingIdFor } from "../../model/index.js";
import { admit } from "../../notary/admit.js";
import { occupiedPositions, place, storedBytes } from "../../notary/place.js";
import { assertion, hex, type Key, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { ALICE, BOB, consoleHarness } from "../__fixtures__/signing.js";
import { bodiesOf, K1, run } from "../pages/__fixtures__/authority.js";
import { SignOutcomes } from "./decide.js";
import { type BoardBasis, draftAcceptClass, draftEnd, draftNextRenewStep, draftSuppress } from "./exceptions.js";
import { openRenewQueue, RENEW_QUEUE_TTL_MS, sealRenewQueue } from "./renew-queue.js";

// Verbatim bulk-renewal queue tests:
// Every drafted body is signed and landed VERBATIM through the real notary place/admit/storedBytes machinery —
// there is NO re-linking helper anywhere in this file.

const AHASH = "a".repeat(64);
const SIGNER_ORIGIN = "https://sign.wd.example.test";

function makeFinding(n: number, ruleId = "V-013a"): Finding {
  const fp = n.toString(16).padStart(64, "0");
  return {
    ...finding(),
    finding_id: findingIdFor(fp),
    fingerprint: fp,
    rule_id: ruleId,
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    facts: { hop: n },
  };
}

function basisOf(findings: readonly Finding[]): BoardBasis {
  return {
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    report_hash: "e".repeat(64),
    findings,
  };
}

interface VerbatimNotary {
  readonly landedShas: string[];
  readonly calls: number;
  readonly invoke: (payload: {
    readonly op: "submit";
    readonly record: string;
    readonly door?: string;
  }) => Promise<unknown>;
}

/**
 * Real verbatim notary over a test Ledger: parses the signed envelope verbatim, places it via `place()` (refusing
 * `re_sign` if `prev` does not match the real `head.seq`/`head.hash`), admits it via `admit()`, and writes the exact
 * `storedBytes` to `L.hub`. Never strips headers or re-links.
 */
function makeVerbatimNotary(L: Ledger, nowOffsetMs = () => 30_000): VerbatimNotary {
  const landedShas: string[] = [];
  let calls = 0;
  return {
    landedShas,
    get calls() {
      return calls;
    },
    invoke: (payload) => {
      calls += 1;
      // Renewal queue tokens must NEVER be forwarded as `door` to the notary.
      expect(payload.door).toBeUndefined();
      const raw = Buffer.from(payload.record, "utf8");
      const env = parseEnvelope(raw, { source: "mailbox" });
      if (!env.ok) return Promise.resolve({ status: 400, outcome: "refused", reason: env.stray });
      const body = readBody(env.record.body_c14n);
      if (!body.ok) return Promise.resolve({ status: 422, outcome: "refused", reason: body.reason });
      const lm = L.t + nowOffsetMs();
      const before = run(L, lm - L.t);
      const placement = place(before.head, occupiedPositions(L.hub), body.header.link);
      if (!placement.ok) return Promise.resolve({ status: 409, outcome: "refused", reason: placement.reason });
      const stored = storedBytes(env.record, placement.seq);
      const adm = admit(L.input(), { seq: placement.seq, stored, lm }, L.now(lm - L.t));
      if (!adm.ok) return Promise.resolve({ status: 422, outcome: "refused", reason: adm.reason });
      L.hub.push({
        key: recordKey(placement.seq),
        version_id: `v-${adm.record_hash.slice(0, 12)}`,
        lm,
        size: stored.length,
        etag: `"${adm.record_hash.slice(0, 32)}"`,
        storage_class: "STANDARD",
        bytes: new Uint8Array(stored),
        delete_marker: false,
      });
      L.t = Math.max(L.t, lm);
      landedShas.push(hex(env.record.body_c14n));
      return Promise.resolve({ status: 200, outcome: "landed", seq: placement.seq, record_hash: adm.record_hash });
    },
  };
}

interface HandedLink {
  readonly body: string;
  readonly facts: Parameters<typeof describeWarrant>[1];
  readonly return: string;
  readonly intent: string;
  readonly door?: string;
}

function extractSignerLinks(htmlBody: string): HandedLink[] {
  return [...htmlBody.matchAll(/href="(https:\/\/[^"]+\/warrant#([^"]+))"/g)].map((m) => {
    const frag = m[2] ?? "";
    return JSON.parse(Buffer.from(frag, "base64url").toString("utf8")) as HandedLink;
  });
}

function signVerbatimEnvelope(bodyC14n: string, key: Key): string {
  return JSON.stringify({ v: 2, body_c14n: bodyC14n, sig: assertion(key, bodyC14n) });
}

/** Seed N expiring exceptions (mix of suppress and accept_class) via verbatim landing. */
async function seedExpiring(count: number) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const notary = makeVerbatimNotary(L);
  const findings = Array.from({ length: count }, (_, i) => makeFinding(i + 1, i % 3 === 2 ? "V-006" : "V-013a"));
  const b = basisOf(findings);

  for (let i = 0; i < count; i++) {
    const f = findings[i] as Finding;
    const state = run(L);
    const now = new Date(L.t + 10_000);
    const out =
      i % 3 === 2
        ? draftAcceptClass(state, { finding: f, basis: b, days: 10, note: `Seed pass ${i + 1}`, actor: K1 }, now)
        : draftSuppress(
            state,
            { finding: f, ahash: AHASH, basis: b, days: 10, note: `Seed pass ${i + 1}`, actor: K1 },
            now,
          );
    if (!out.ok) throw new Error(`seed failed at ${i}: ${out.refusal}`);
    const res = (await notary.invoke({
      op: "submit",
      record: signVerbatimEnvelope(out.exception.draft.text, a),
    })) as { outcome: string; reason?: string };
    expect(res.outcome, `seed ${i} refused: ${res.reason}`).toBe("landed");
    L.wait(MIN);
  }
  // Wait out the lock so all N seeded exceptions are applied and live.
  L.wait(13 * 3600_000);
  const seeded = run(L);
  expect(seeded.exceptions).toHaveLength(count);
  return { L, a, findings, basis: b, seqs: seeded.exceptions.map((x) => x.seq) };
}

async function setupConsole(L: Ledger, findings: readonly Finding[], notary: VerbatimNotary) {
  const h = await consoleHarness(findings);
  h.clock.now = new Date(L.t + 10_000);
  const authority = {
    fold: () => Promise.resolve(run(L, Math.max(0, h.clock.now.getTime() - L.t))),
    invoke: notary.invoke,
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
    body: bodiesOf(L),
  };
  h.deps.authority = authority;
  const setInvoke = (fn: VerbatimNotary["invoke"]) => {
    h.deps.authority = { ...authority, invoke: fn };
  };
  return { h, setInvoke };
}

describe("sequential bulk renewal queue (verbatim landing)", () => {
  it("shows a queued expiry only after drafting it across UTC midnight", async () => {
    const { L, a, findings, seqs } = await seedExpiring(2);
    const midnight = new Date(L.t).setUTCHours(24, 0, 0, 0);
    const before = midnight - 10_000;
    const after = midnight + 10_000;
    const renewalMs = 30 * 24 * 60 * MIN;
    const expiry = (at: number) => new Date(at + renewalMs).toISOString().replace(".000Z", "Z");
    const notary = makeVerbatimNotary(L, () => Math.max(after + 1000, L.t + 1000) - L.t);
    const { h } = await setupConsole(L, findings, notary);
    h.clock.now = new Date(before);
    const findingsRes = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = findingsRes.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const intent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";
    const review = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent,
      renew_seq: seqs.map(String),
      note: "Quarterly review",
      days: "30",
    });
    expect(review.status).toBe(200);
    const [first] = extractSignerLinks(review.body);
    if (!first) throw new Error("expected the first signer link");
    expect(JSON.parse(first.body)).toMatchObject({ expires: expiry(before) });
    const queued = review.body.split('data-renew-step="2"')[1]?.split("</li>")[0];
    expect(queued).toContain("The new expiry is set when this renewal is drafted.");
    expect(queued).not.toContain(expiry(before).slice(0, 10));
    expect(queued).not.toContain(expiry(after).slice(0, 10));

    h.clock.now = new Date(after);
    const continued = await h.post(
      ALICE,
      first.return,
      { intent: first.intent, record: signVerbatimEnvelope(first.body, a), door: first.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(continued.status).toBe(200);
    const [second] = extractSignerLinks(continued.body);
    if (!second) throw new Error("expected the second signer link");
    const expires = expiry(after);
    expect(JSON.parse(second.body)).toMatchObject({ expires });
    expect(continued.body).toContain(`until ${expires.slice(0, 10)}.`);
    const warrant = describeWarrant(second.body, second.facts);
    if (!warrant.ok) throw new Error(warrant.reason);
    const day = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeZone: "UTC" }).format(Date.parse(expires));
    expect(warrant.warrant.rows).toContainEqual({
      label: "Ends",
      value: `${day}, ${expires.slice(11, 16)} UTC`,
    });

    const landed = await h.post(
      ALICE,
      second.return,
      { intent: second.intent, record: signVerbatimEnvelope(second.body, a), door: second.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(landed.status).toBe(200);
    expect(landed.body).toContain("2 of 2 renewed");
    L.wait(13 * 60 * MIN);
    expect(run(L).exceptions).toContainEqual(expect.objectContaining({ expires_ms: Date.parse(expires) }));
  });

  for (const count of [1, 2, 7] as const) {
    it(`lands every drafted renewal verbatim and applies all ${count} in order`, async () => {
      const { L, a, findings, seqs } = await seedExpiring(count);
      const notary = makeVerbatimNotary(L);
      const { h } = await setupConsole(L, findings, notary);

      const findingsRes = await h.get(ALICE, "/findings?state=suppressed");
      expect(findingsRes.status).toBe(200);
      const bulkSection = findingsRes.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
      const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";
      expect(formIntent).toBeTruthy();

      const reviewRes = await h.post(ALICE, "/authority/exceptions/renew-selected", {
        intent: formIntent,
        renew_seq: seqs.map(String),
        note: "Quarterly review",
        days: "30",
      });
      expect(reviewRes.status).toBe(200);
      // One review page listing every selected exception in full, in exact order, with honest copy.
      for (const seq of seqs) expect(reviewRes.body).toContain(`data-renew-item="${seq}"`);
      expect(reviewRes.body).toContain(`${count} passkey ${count === 1 ? "confirmation" : "confirmations"}`);
      expect(reviewRes.body).not.toMatch(/all[- ]or[- ]none/i);

      // Starting drafts ONLY item 1 — never items 2..N.
      let links = extractSignerLinks(reviewRes.body);
      expect(links).toHaveLength(1);
      if (count > 1) {
        expect(reviewRes.body).toContain("data-renew-queued");
      }

      let lastRes = reviewRes;
      for (let step = 1; step <= count; step++) {
        const handed = links[0];
        if (!handed) throw new Error(`missing signer link at step ${step}`);
        expect(handed.door).toMatch(/^[A-Za-z0-9_-]{40,800}$/);

        // Sign the drafted body VERBATIM and submit to the decide route with origin = signing host.
        const signedRecord = signVerbatimEnvelope(handed.body, a);
        lastRes = await h.post(
          ALICE,
          handed.return,
          { intent: handed.intent, record: signedRecord, door: handed.door ?? "" },
          SIGNER_ORIGIN,
        );
        expect(lastRes.status, `step ${step} of ${count}`).toBe(200);
        expect(lastRes.body).toContain(`${step} of ${count} renewed`);
        const receipt = /Its check words: <span class="mono">([^<]+)<\/span>/.exec(lastRes.body)?.[1];
        const head = run(L).head;
        expect(receipt).toBeTruthy();
        expect(receipt).toBe(seal(head?.hash ?? "")?.words.join(" "));
        expect(receipt).not.toBe(seal(hex(handed.body))?.words.join(" "));

        // Advance console clock slightly to stay aligned with L.t after landing.
        L.wait(MIN);
        h.clock.now = new Date(L.t + 10_000);

        if (step < count) {
          links = extractSignerLinks(lastRes.body);
          expect(links).toHaveLength(1);
          // Next item's `prev` MUST name the real stored head (seq + hash) just landed!
          const nextBody = JSON.parse(links[0]?.body ?? "{}") as { link?: { prev?: { seq: number; hash: string } } };
          const currentHead = run(L).head;
          expect(nextBody.link?.prev).toEqual(currentHead);
        } else {
          expect(lastRes.body).toContain("data-renew-complete");
          expect(extractSignerLinks(lastRes.body)).toHaveLength(0);
        }
      }

      expect(notary.landedShas).toHaveLength(count);
      // Wait out lock and verify every single verbatim record applied in order with zero refusals.
      L.wait(13 * 3600_000);
      const after = run(L);
      const verdicts = notary.landedShas.map((sha) => ({
        status: after.decisions.find((d) => d.body_sha256 === sha)?.status ?? null,
        refused: after.refused.find((r) => r.body_sha256 === sha)?.reason ?? null,
      }));
      expect(verdicts).toEqual(Array.from({ length: count }, () => ({ status: "applied", refused: null })));
    });
  }

  it("handles a foreign record landing between steps 2 and 3 in a 7-item batch: steps 3 to 7 still apply", async () => {
    const { L, a, findings, seqs } = await seedExpiring(7);
    const foreignFinding = makeFinding(99, "V-013a");
    const foreignBasis = basisOf([...findings, foreignFinding]);
    const notary = makeVerbatimNotary(L);
    const { h, setInvoke } = await setupConsole(L, findings, notary);

    const findingsRes = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = findingsRes.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";

    let page = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: formIntent,
      renew_seq: seqs.map(String),
      note: "Batch with concurrent head move",
      days: "30",
    });
    expect(page.status).toBe(200);

    let foreignSeq = -1;
    let foreignHash = "";

    for (let step = 1; step <= 7; step++) {
      const handed = extractSignerLinks(page.body)[0];
      if (!handed) throw new Error(`missing link at step ${step}`);

      if (step === 2) {
        // Right after step 2 lands, a foreign record lands BEFORE the console re-folds to draft step 3.
        const origInvoke = notary.invoke;
        let injected = false;
        setInvoke(async (payload) => {
          const out = await origInvoke(payload);
          if (!injected) {
            injected = true;
            const mid = run(L);
            const foreignDraft = draftSuppress(
              mid,
              {
                finding: foreignFinding,
                ahash: AHASH,
                basis: foreignBasis,
                days: 15,
                note: "Foreign record between steps 2 and 3",
                actor: K1,
              },
              new Date(L.t + 10_000),
            );
            if (!foreignDraft.ok) throw new Error(`foreign draft failed: ${foreignDraft.refusal}`);
            const foreignRes = (await origInvoke({
              op: "submit",
              record: signVerbatimEnvelope(foreignDraft.exception.draft.text, a),
            })) as { outcome: string; seq?: number; record_hash?: string; reason?: string };
            expect(foreignRes.outcome, `foreign refused: ${foreignRes.reason}`).toBe("landed");
            foreignSeq = foreignRes.seq as number;
            foreignHash = foreignRes.record_hash as string;
            L.wait(MIN);
            h.clock.now = new Date(L.t + 10_000);
          }
          return out;
        });
      } else if (step === 3) {
        // Restore normal invoke; verify step 3 was drafted directly against the foreign record's head!
        setInvoke(notary.invoke);
        const step3Body = JSON.parse(handed.body) as { link?: { prev?: { seq: number; hash: string } } };
        expect(step3Body.link?.prev).toEqual({ seq: foreignSeq, hash: foreignHash });
      }

      page = await h.post(
        ALICE,
        handed.return,
        { intent: handed.intent, record: signVerbatimEnvelope(handed.body, a), door: handed.door ?? "" },
        SIGNER_ORIGIN,
      );
      expect(page.status).toBe(200);
      expect(page.body).toContain(`${step} of 7 renewed`);
      L.wait(MIN);
      h.clock.now = new Date(L.t + 10_000);
    }

    expect(foreignSeq).toBeGreaterThan(0);
    // 7 renewals + 1 foreign record = 8 landed records, all applied verbatim with zero refusals.
    expect(notary.landedShas).toHaveLength(8);
    L.wait(13 * 3600_000);
    const after = run(L);
    for (const sha of notary.landedShas) {
      expect(after.refused.find((r) => r.body_sha256 === sha)).toBeUndefined();
      expect(after.decisions.find((d) => d.body_sha256 === sha)?.status).toBe("applied");
    }
  });

  it("skips an item withdrawn meanwhile with its reason and continues to the next item", async () => {
    const { L, a, findings, seqs } = await seedExpiring(3);
    const [seq1, seq2, seq3] = seqs;
    if (seq1 === undefined || seq2 === undefined || seq3 === undefined) throw new Error("expected 3 seqs");
    const notary = makeVerbatimNotary(L);
    const { h, setInvoke } = await setupConsole(L, findings, notary);

    const findingsRes = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = findingsRes.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";

    const reviewRes = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: formIntent,
      renew_seq: [String(seq1), String(seq2), String(seq3)],
      note: "Skip withdrawn item test",
      days: "30",
    });
    const step1 = extractSignerLinks(reviewRes.body)[0];
    if (!step1) throw new Error("expected step 1 link");

    // Between step 1 landing and step 2 drafting, another keeper ends exception #seq2 with a signed `revoke`.
    const origInvoke = notary.invoke;
    let revokedSeq2 = false;
    setInvoke(async (payload) => {
      const out = await origInvoke(payload);
      if (!revokedSeq2) {
        revokedSeq2 = true;
        const midState = run(L);
        const x2 = midState.exceptions.find((x) => x.seq === seq2);
        if (!x2) throw new Error("expected x2 live before revoke");
        const x2Body = await bodiesOf(L)(x2.body_sha256);
        const endDraft = draftEnd(
          midState,
          { seq: seq2, body_c14n: x2Body, note: "Withdrawn meanwhile", actor: K1 },
          new Date(L.t + 20_000),
        );
        if (!endDraft.ok) throw new Error(endDraft.refusal);
        const revRes = (await origInvoke({
          op: "submit",
          record: signVerbatimEnvelope(endDraft.exception.draft.text, a),
        })) as { outcome: string };
        expect(revRes.outcome).toBe("landed");
        L.wait(MIN);
        h.clock.now = new Date(L.t + 10_000);
      }
      return out;
    });

    const afterStep1 = await h.post(
      ALICE,
      step1.return,
      { intent: step1.intent, record: signVerbatimEnvelope(step1.body, a), door: step1.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(afterStep1.status).toBe(200);
    expect(afterStep1.body).toContain("1 of 3 renewed");
    // Item 2 was withdrawn meanwhile -> skipped with reason shown, never drafted; step advances straight to item 3!
    expect(afterStep1.body).toContain("data-renew-skipped");
    expect(afterStep1.body).toContain(`data-renew-skipped-seq="${seq2}"`);
    expect(afterStep1.body).toContain('data-renew-skipped-reason="withdrawn"');
    expect(afterStep1.body).toContain("ended or withdrawn before this step");
    expect(afterStep1.body).toContain(`data-renew-item="${seq3}"`);

    const step3 = extractSignerLinks(afterStep1.body)[0];
    if (!step3) throw new Error("expected step 3 link");
    setInvoke(notary.invoke);
    const afterStep3 = await h.post(
      ALICE,
      step3.return,
      { intent: step3.intent, record: signVerbatimEnvelope(step3.body, a), door: step3.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(afterStep3.status).toBe(200);
    expect(afterStep3.body).toContain("data-renew-complete");
    expect(afterStep3.body).toContain("2 of 3 renewed");
    expect(afterStep3.body).toContain(`data-renew-skipped-seq="${seq2}"`);

    // Only seq1 and seq3 were renewed (plus the revoke); seq2 was never drafted for renewal.
    L.wait(13 * 3600_000);
    const after = run(L);
    expect(after.refused).toHaveLength(0);
    expect(notary.landedShas).toHaveLength(3); // seq1 renewal + seq2 revoke + seq3 renewal
  });

  it("skips an item that expired meanwhile with reason expired", async () => {
    const { L, basis, seqs } = await seedExpiring(2);
    const [seq1, seq2] = seqs;
    if (seq1 === undefined || seq2 === undefined) throw new Error("expected 2 seqs");
    // Advance time past the 10-day expiry of seq1 and seq2.
    L.wait(11 * 86_400_000);
    const expiredState = run(L);
    const step = draftNextRenewStep(
      expiredState,
      { remainingSeqs: [seq1, seq2], basis, days: 30, note: "Late step", actor: K1 },
      new Date(L.t + 10_000),
    );
    expect(step).toEqual({
      ok: true,
      next: null,
      remainingSeqs: [],
      skipped: [
        { seq: seq1, reason: "expired" },
        { seq: seq2, reason: "expired" },
      ],
    });
  });

  it("refuses any tampered, stripped, wrong-user, wrong-record, or expired queue token before reaching the notary", async () => {
    const { L, a, findings, seqs } = await seedExpiring(2);
    const notary = makeVerbatimNotary(L);
    const { h } = await setupConsole(L, findings, notary);

    const findingsRes = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = findingsRes.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";
    const reviewRes = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: formIntent,
      renew_seq: seqs.map(String),
      note: "Tamper check",
      days: "30",
    });
    const handed = extractSignerLinks(reviewRes.body)[0];
    if (!handed?.door) throw new Error("expected step 1 link with door");

    const signedRecord = signVerbatimEnvelope(handed.body, a);

    // 1. Flip one character of `door` (tampered MAC/payload) -> refused before notary.
    const flipped = (handed.door[0] === "A" ? "B" : "A") + handed.door.slice(1);
    const resFlipped = await h.post(
      ALICE,
      handed.return,
      { intent: handed.intent, record: signedRecord, door: flipped },
      SIGNER_ORIGIN,
    );
    expect(resFlipped.status).toBeGreaterThanOrEqual(400);
    expect(notary.calls).toBe(0);

    // 2. Forge a modified JSON payload (e.g. changing days from 30 to 90) keeping the original MAC -> refused.
    const rawBuf = Buffer.from(handed.door, "base64url");
    const mac = rawBuf.subarray(0, 32);
    const forgedPayload = Buffer.from(rawBuf.subarray(32).toString("utf8").replace('"d":30', '"d":90'), "utf8");
    const forgedDoor = Buffer.concat([mac, forgedPayload]).toString("base64url");
    const resForged = await h.post(
      ALICE,
      handed.return,
      { intent: handed.intent, record: signedRecord, door: forgedDoor },
      SIGNER_ORIGIN,
    );
    expect(resForged.status).toBeGreaterThanOrEqual(400);
    expect(notary.calls).toBe(0);

    // 3. Strip `door` from a queued step -> intent was bound to door, so refused before notary.
    const resStripped = await h.post(
      ALICE,
      handed.return,
      { intent: handed.intent, record: signedRecord },
      SIGNER_ORIGIN,
    );
    expect(resStripped.status).toBeGreaterThanOrEqual(400);
    expect(notary.calls).toBe(0);

    // 4. Another user (BOB) submits ALICE's queue token -> refused before notary.
    const resOtherUser = await h.post(
      BOB,
      handed.return,
      { intent: handed.intent, record: signedRecord, door: handed.door },
      SIGNER_ORIGIN,
    );
    expect(resOtherUser.status).toBeGreaterThanOrEqual(400);
    expect(notary.calls).toBe(0);

    // 5. Direct unit checks on openRenewQueue: tampered note, wrong body hash, wrong identity, expired token all return null.
    const bodySha = hex(handed.body);
    const nowMs = h.clock.now.getTime();
    const aliceKey = `sub-${ALICE}`;
    const bobKey = `sub-${BOB}`;
    expect(openRenewQueue(h.deps.intents, handed.door, aliceKey, bodySha, "Tamper check", nowMs)).not.toBeNull();
    expect(openRenewQueue(h.deps.intents, handed.door, aliceKey, bodySha, "Altered note", nowMs)).toBeNull();
    expect(openRenewQueue(h.deps.intents, handed.door, aliceKey, "f".repeat(64), "Tamper check", nowMs)).toBeNull();
    expect(openRenewQueue(h.deps.intents, handed.door, bobKey, bodySha, "Tamper check", nowMs)).toBeNull();
    expect(
      openRenewQueue(h.deps.intents, handed.door, aliceKey, bodySha, "Tamper check", nowMs + RENEW_QUEUE_TTL_MS + 1000),
    ).toBeNull();
    expect(
      sealRenewQueue(h.deps.intents, aliceKey, bodySha, "Tamper check", {
        total: 2,
        done: 0,
        currentSeq: 1,
        remaining: [1], // duplicate seq rejected
        skipped: [],
        days: 30,
        exp: nowMs + RENEW_QUEUE_TTL_MS,
      }),
    ).toBeNull();
  });

  it("closing the browser at 3 of 7 leaves 3 renewed and 4 selectable on Findings from ledger truth", async () => {
    const { L, a, findings, seqs } = await seedExpiring(7);
    const notary = makeVerbatimNotary(L);
    const { h } = await setupConsole(L, findings, notary);

    const startFindings = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = startFindings.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";

    let page = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: formIntent,
      renew_seq: seqs.map(String),
      note: "Partial run",
      days: "30",
    });

    // Sign and land 3 of 7, then "close the browser".
    for (let step = 1; step <= 3; step++) {
      const handed = extractSignerLinks(page.body)[0];
      if (!handed) throw new Error(`expected link at step ${step}`);
      page = await h.post(
        ALICE,
        handed.return,
        { intent: handed.intent, record: signVerbatimEnvelope(handed.body, a), door: handed.door ?? "" },
        SIGNER_ORIGIN,
      );
      expect(page.status).toBe(200);
      expect(page.body).toContain(`${step} of 7 renewed`);
      L.wait(MIN);
      h.clock.now = new Date(L.t + 10_000);
    }

    // Return to Findings immediately (while the 3 renewals are still in their lock window!):
    // Ledger truth shows 3 already renewed and offers to continue with ONLY the remaining 4!
    const resumedPending = await h.get(ALICE, "/findings?state=suppressed");
    expect(resumedPending.status).toBe(200);
    expect(resumedPending.body).toContain("data-renew-continue");
    expect(resumedPending.body).toContain(
      "3 already renewed in the signed record; continue with the remaining 4 expiring exceptions below.",
    );
    for (const seq of seqs.slice(0, 3)) {
      expect(resumedPending.body).not.toContain(`name="renew_seq" value="${seq}"`);
    }
    for (const seq of seqs.slice(3)) {
      expect(resumedPending.body).toContain(`name="renew_seq" value="${seq}"`);
    }

    // Also verify after the lock matures (applied in state.exceptions): exact same ledger truth!
    L.wait(13 * 3600_000);
    h.clock.now = new Date(L.t + 10_000);
    const resumedApplied = await h.get(ALICE, "/findings?state=suppressed");
    expect(resumedApplied.body).toContain(
      "3 already renewed in the signed record; continue with the remaining 4 expiring exceptions below.",
    );
    for (const seq of seqs.slice(0, 3)) {
      expect(resumedApplied.body).not.toContain(`name="renew_seq" value="${seq}"`);
    }
    for (const seq of seqs.slice(3)) {
      expect(resumedApplied.body).toContain(`name="renew_seq" value="${seq}"`);
    }
  });

  it("stops the queue with the kernel reason when a step is refused, leaving earlier renewals recorded and others selectable", async () => {
    const { L, a, findings, seqs } = await seedExpiring(3);
    const notary = makeVerbatimNotary(L);
    const { h, setInvoke } = await setupConsole(L, findings, notary);

    const startFindings = await h.get(ALICE, "/findings?state=suppressed");
    const bulkSection = startFindings.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const formIntent = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";

    const reviewRes = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: formIntent,
      renew_seq: seqs.map(String),
      note: "Kernel refusal test",
      days: "30",
    });
    const step1 = extractSignerLinks(reviewRes.body)[0];
    if (!step1) throw new Error("expected step 1");

    const after1 = await h.post(
      ALICE,
      step1.return,
      { intent: step1.intent, record: signVerbatimEnvelope(step1.body, a), door: step1.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(after1.status).toBe(200);
    const step2 = extractSignerLinks(after1.body)[0];
    if (!step2) throw new Error("expected step 2");

    // Simulate a kernel refusal on step 2.
    setInvoke(() => Promise.resolve({ status: 422, outcome: "refused", reason: "expires_too_long" }));
    const after2 = await h.post(
      ALICE,
      step2.return,
      { intent: step2.intent, record: signVerbatimEnvelope(step2.body, a), door: step2.door ?? "" },
      SIGNER_ORIGIN,
    );
    expect(after2.status).toBe(422);
    expect(after2.body).toContain("expires_too_long");
    expect(after2.body).toContain(`exception #${seqs[1]}`);
    expect(after2.body).toContain("1 of 3 earlier renewals stay in the signed record");
    expect(after2.body).toContain("remaining exceptions stay selectable on Findings");
    expect(extractSignerLinks(after2.body)).toHaveLength(0);
  });
});
