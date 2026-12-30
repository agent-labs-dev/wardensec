import { mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PROOF_STATEMENT } from "../../authority/__fixtures__/warrant.js";
import { foldEvidence } from "../../authority/evidence.js";
import type { AuthorityKind } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { describeWarrant } from "../../authority/kernel/describe.js";
import type { EvidenceGap } from "../../authority/kernel/evidence-read.js";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { DrillStatement } from "../../authority/words/proof-statement.js";
import { parseArgv } from "../../cli/args.js";
import { insideWork, type PublicationPort, publicPreviewLines, runPublication } from "../../cli/publication.js";
import { findApproval, makeSigningLink } from "../../cli/publication-approval.js";
import { PUBLICATION_SERVICE_WORDS, PUBLICATION_WORDS, publicationDisclosure } from "../../cli/words.js";
import { sha256Hex } from "../../model/primitives.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { invokeNotaryPublication, observeNotaryPublication } from "../../notary/publication-invoke.js";
import { PROOF_RECORD_NOTE } from "../../proof/wdp2/note.js";
import { escHtml } from "../../render/dashboard.js";
import { openDraftWarrant } from "../../signer/__fixtures__/browser.js";
import {
  checkOfflineWarrant,
  checkWarrant,
  registerOfflineDraftWalk,
} from "../../signer/__fixtures__/draft-roundtrip.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { assertion, DAY, HOUR, iso, keeperId, Ledger, MIN, newKey, RP_ID } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { plainViolations } from "../words/plain.js";
import { PROOF_FORM_WORDS } from "../words/proof.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import {
  PROOF_FORM_FIELD,
  publishReady,
  readStatement,
  SCRATCH_SCHEMA,
  STATEMENT_SCHEMA,
  TEST_RUN_ORDER,
} from "./proof-forms.js";

// The verifier names no online check the publication commands do not know, so a test adds one to its real answer.
const verifier = vi.hoisted(() => ({ unknownCheck: false }));
vi.mock("../../proof/wdp2/wdproof-verify.mjs", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../proof/wdp2/wdproof-verify.mjs")>();
  const verifyWdproof = async (...args: Parameters<typeof real.verifyWdproof>) => {
    const verdict = await real.verifyWdproof(...args);
    return verifier.unknownCheck && verdict.outcome === "partial"
      ? { ...verdict, online: [...verdict.online, { check: "later", sentence: "A later check." }] }
      : verdict;
  };
  return { ...real, verifyWdproof };
});

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A stolen-key test run's four signed records, drafted through the console's one draft path (POST
// /authority/:kind/draft with the form's marker), each handed to the signer page, signed and recorded through the ledger
// writer, and the signing path's three refusals: a statement that does not match its order, a statement from a build
// with shortened waits, and a publication handed on before its wait is over.

const K1 = keeperId(1);
const H = (c: string) => c.repeat(64);
const VALID_STATEMENT = JSON.parse(PROOF_STATEMENT) as DrillStatement;
const SOLO = DAY + 10 * MIN;

async function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, { license: defendTestLicense(L.account, L.t - DAY) });
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
  h.clock.now = new Date(L.t);
  // A record's body by its hash, read from the bucket as the console's reader does.
  const body = (sha: string): Promise<string | null> => {
    for (const v of L.hub) {
      if (v.bytes === null) continue;
      try {
        const env = JSON.parse(Buffer.from(v.bytes).toString("utf8")) as { body_c14n?: unknown };
        if (typeof env.body_c14n === "string" && sha256Hex(env.body_c14n) === sha)
          return Promise.resolve(env.body_c14n);
      } catch {
        // not a record
      }
    }
    return Promise.resolve(null);
  };
  const authority: AuthorityConsoleDeps = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: (p) => notary(p),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    body,
  };
  h.deps.authority = authority;
  const wait = (ms: number) => {
    L.wait(ms);
    clock.t = L.t;
    h.clock.now = new Date(L.t);
  };
  const state = (): FoldState => fold(L.input(), L.now());
  return { L, a, h, clock, wait, state, notary };
}
type T = Awaited<ReturnType<typeof setup>>;

function linkOf(html: string): {
  body: string;
  intent: string;
  return: string;
  statement?: string;
  proofRecords?: string[];
} {
  const m = /href="https:\/\/sign\.wd\.example\.test\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

const post = (t: T, kind: string, fields: Record<string, string>) =>
  t.h.post(
    ALICE,
    `/authority/${kind}/draft`,
    { [PROOF_FORM_FIELD]: "1", note: "The test run.", ...fields },
    AUTHORITY_DRAFT_FORM,
  );

/** Draft, sign with the approver's passkey and hand the record to the ledger writer; the drafted body. */
async function signAndRecord(t: T, kind: AuthorityKind, fields: Record<string, string>): Promise<string> {
  const res = await post(t, kind, fields);
  expect(res.status, res.body).toBe(200);
  const signed = await checkWarrant(kind, res, t.L.t, t.a, "console.wd.example.test");
  const link = linkOf(res.body);
  expect(link.return).toBe(`/authority/${kind}/decide`);
  // A seal and a publication hand the signer the statement they sign by its hash; the other two carry none.
  expect(link.statement).toBe(fields.statement);
  const records = link.proofRecords ?? [];
  if (kind === "proof.seal") {
    expect(records.map(sha256Hex)).toEqual([JSON.parse(link.body).ref.body_sha256]);
  } else if (kind === "proof.publish") {
    expect(records.map(sha256Hex)).toEqual([
      JSON.parse(records[1] ?? "").ref.body_sha256,
      JSON.parse(link.body).ref.body_sha256,
    ]);
  } else {
    expect(records).toEqual([]);
  }
  // The note is the console's one fixed sentence, whatever the form posted ("The test run.").
  expect(JSON.parse(link.body).note).toBe(PROOF_RECORD_NOTE);
  // Taking a publication back changes its public page once the record is sent to the log, and says so.
  if (kind === "proof.withdraw") expect(res.body).toContain("its public page says so once this is sent to the log.");
  // A publication's review page says what the published file carries besides the results.
  if (kind === "proof.publish") {
    expect(res.body).toContain(
      escHtml(
        "the file also carries the signed order and statement records in full: your AWS account id, Region, install id, approvers' ids, signing host and note",
      ),
    );
  }
  const record = signed.record;
  t.clock.t = t.L.t + MIN;
  const out = await t.h.post(ALICE, link.return, { intent: link.intent, record });
  expect(out.status, out.body).toBe(200);
  expect(out.body).toContain("The ledger writer wrote this decision");
  t.wait(MIN);
  return link.body;
}

const orderForm = (t: T, over: Record<string, string> = {}): Record<string, string> => ({
  run_id: "r7k2m9qa",
  pack_sha256: VALID_STATEMENT.drill.sha256,
  boundary_sha256: H("6"),
  change_set_sha256: H("7"),
  account: t.L.account,
  region: "eu-west-1",
  not_before: iso(t.L.t + 25 * HOUR),
  expires: iso(t.L.t + 27 * HOUR),
  ...over,
});

/** A statement as the run builds it, measured in the given order's window. */
function statement(order: { body: string; run: string; not_before: string; expires: string }, over = {}): string {
  const first = Date.parse(order.not_before);
  return canon({
    ...VALID_STATEMENT,
    id: order.run,
    order: { record_sha256: sha256Hex(order.body), not_before: order.not_before, expires: order.expires },
    window: { first_move: iso(first), last_move: iso(first + MIN), ended: iso(first + 5 * MIN) },
    cleanup: { ...VALID_STATEMENT.cleanup, verified_at: iso(first + 6 * MIN) },
    validity: { issued: iso(first + 7 * MIN), expires: iso(first + 90 * DAY) },
    ...over,
  });
}

/** An order signed and in effect, its window open. */
async function appliedOrder(t: T, fields?: Record<string, string>) {
  const form = orderForm(t, fields);
  const body = await signAndRecord(t, "proof.order", form);
  t.wait(SOLO + 2 * HOUR);
  const o = t.state().proof_records.orders[0];
  if (o === undefined || o.seq === null) throw new Error("the order did not apply");
  return {
    body,
    seq: o.seq,
    run: form.run_id as string,
    not_before: form.not_before as string,
    expires: form.expires as string,
  };
}

describe("a test run's order through the draft route", () => {
  it("drafts the order with the kernel's class and the test run's fixed shape, and the signer shows the kernel's words", async () => {
    const t = await setup();
    const res = await post(t, "proof.order", orderForm(t));
    expect(res.status, res.body).toBe(200);
    const body = JSON.parse(linkOf(res.body).body);
    expect(body).toMatchObject({
      kind: "proof.order",
      run_id: "r7k2m9qa",
      scope: { accounts: [t.L.account], regions: ["eu-west-1"], clusters: [] },
      ...TEST_RUN_ORDER,
    });
    const w = describeWarrant(linkOf(res.body).body, {
      class: "defend",
      quorum: 1,
      keepers: 1,
      lock_row: "defend.order",
      solo: true,
      signer_key_class: null,
      license_blocks: false,
      install_sha256: t.state().install?.genesis_hash ?? "",
    });
    if (!w.ok) throw new Error(w.reason);
    expect(res.body).toContain(escHtml(w.warrant.sentence));
    expect(w.warrant.sentence).toMatch(/^Allow test run r7k2m9qa in 1 account from /);
    // The run reads the account's IAM names: a real disclosure, said in the sentence the person signs.
    expect(w.warrant.sentence).toContain("reads the names of the account's IAM users, roles and policies");
  });

  it("refuses an order the kernel would not read, in one plain sentence", async () => {
    const t = await setup();
    const overs: Record<string, string>[] = [
      { pack_sha256: "x" },
      { not_before: iso(t.L.t - HOUR) },
      { expires: iso(t.L.t + 60 * HOUR) },
    ];
    for (const over of overs) {
      const res = await post(t, "proof.order", orderForm(t, over));
      expect(res.status).toBe(422);
      expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.bad_form));
    }
  });

  it("drafts nothing from fields posted by hand without the form", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/authority/proof.order/draft",
      { class: "defend", fields: canon(orderForm(t)), note: "By hand." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).not.toContain("sign.wardensec.example.com");
  });
});

describe("a test run's statement, its publication and taking it back, through the draft route", () => {
  it("signs, publishes and takes back one statement, each recorded through the ledger writer", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    const st = statement(o);
    await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: st });
    let s = t.state();
    expect(s.proof_records.orders[0]?.sealed).toBe(sha256Hex(st));
    const seal = s.decisions.find((d) => d.kind === "proof.seal");
    expect(seal?.status).toBe("applied");
    async function cliWarrant(operation: "publish" | "withdraw", target: string) {
      const { url } = await makeSigningLink(
        {
          state: t.state(),
          input: t.L.input(),
          now: t.L.now(),
          aws_answers: 0,
          from: "export",
          skewed: false,
          report: null,
        },
        operation,
        st,
        target,
        { actor: K1, allowed: [t.a.credential_id] },
      );
      return openDraftWarrant(new URL(url).hash.slice(1), t.L.instance);
    }
    const cliPublish = await cliWarrant("publish", seal?.body_sha256 ?? "");
    expect(cliPublish.button("Sign with your passkey"), cliPublish.lede.textContent).toBeDefined();
    const pubBody = await signAndRecord(t, "proof.publish", {
      statement_record: String(seal?.seq),
      statement: st,
      level: "public",
    });
    expect(JSON.parse(pubBody)).toMatchObject({ statement_sha256: sha256Hex(st), level: "public" });
    s = t.state();
    const pub = s.decisions.find((d) => d.kind === "proof.publish");
    expect(pub).toMatchObject({ status: "locked", lock_s: 3_600 });
    // Handed on before its hour is over: refused.
    expect(publishReady(s, pub?.seq ?? 0, t.L.t, st)).toEqual({ ok: false, refusal: "proof_publish_early" });
    t.wait(SOLO);
    s = t.state();
    expect(publishReady(s, pub?.seq ?? 0, t.L.t, st)).toEqual({ ok: true, body_sha256: pub?.body_sha256 });
    const cliWithdraw = await cliWarrant("withdraw", pub?.body_sha256 ?? "");
    expect(cliWithdraw.button("Sign with your passkey"), cliWithdraw.lede.textContent).toBeDefined();
    await signAndRecord(t, "proof.withdraw", { publication: String(pub?.seq), reason: "superseded" });
    s = t.state();
    expect(s.proof_records.publishes[0]?.withdraw_reason).toBe("superseded");
    expect(publishReady(s, pub?.seq ?? 0, t.L.t, st)).toEqual({ ok: false, refusal: "taken_back" });
    const again = await post(t, "proof.withdraw", { publication: String(pub?.seq), reason: "superseded" });
    expect(again.body).toContain(escHtml(PROOF_FORM_WORDS.taken_back));
  });

  it("refuses a statement that does not match its order (proof_seal_mismatch)", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    for (const over of [
      { id: "r7k2m9qb" },
      { order: { record_sha256: H("a"), not_before: o.not_before, expires: o.expires } },
      {
        order: {
          record_sha256: sha256Hex(o.body),
          not_before: o.not_before,
          expires: iso(Date.parse(o.expires) + HOUR),
        },
      },
    ]) {
      const res = await post(t, "proof.seal", { order: String(o.seq), statement: statement(o, over) });
      expect(res.status).toBe(422);
      expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.proof_seal_mismatch));
    }
    // A statement for an order that is not in effect, and a second statement for one run.
    const none = await post(t, "proof.seal", { order: String(o.seq + 50), statement: statement(o) });
    expect(none.body).toContain(escHtml(PROOF_FORM_WORDS.no_order));
    await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: statement(o) });
    const twice = await post(t, "proof.seal", { order: String(o.seq), statement: statement(o) });
    expect(twice.body).toContain(escHtml(PROOF_FORM_WORDS.already_signed));
  });

  it("refuses an invalid statement before drafting a seal", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    const st = JSON.parse(statement(o)) as DrillStatement;
    for (const invalid of [
      { ...st, drill: { ...st.drill, sha256: H("9") } },
      { ...st, cleanup: { ...st.cleanup, removed: st.cleanup.made - 1 } },
      { ...st, window: { ...st.window, ended: iso(Date.parse(st.window.first_move) - MIN) } },
      { ...st, validity: { ...st.validity, expires: iso(Date.parse(st.validity.issued) + 367 * DAY) } },
      { ...st, validity: { ...st.validity, issued: iso(t.L.t + HOUR) } },
    ]) {
      const res = await post(t, "proof.seal", { order: String(o.seq), statement: canon(invalid) });
      expect(res.status).toBe(422);
      expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.bad_form));
    }
  });

  it("refuses to seal a production statement whose first move came before the one-hour lead", async () => {
    const t = await setup();
    const o = await appliedOrder(t, { not_before: iso(t.L.t + MIN), expires: iso(t.L.t + HOUR) });
    const res = await post(t, "proof.seal", { order: String(o.seq), statement: statement(o) });
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.proof_rig_statement));
  });

  it("refuses to publish a statement from a build with shortened waits (proof_rig_statement)", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    const scratch = statement(o, { schema: SCRATCH_SCHEMA });
    await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: scratch });
    const seal = t.state().decisions.find((d) => d.kind === "proof.seal");
    const res = await post(t, "proof.publish", {
      statement_record: String(seal?.seq),
      statement: scratch,
      level: "public",
    });
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.proof_rig_statement));
    // The statement is the one signed there, or nothing is published.
    const other = await post(t, "proof.publish", {
      statement_record: String(seal?.seq),
      statement: statement(o),
      level: "public",
    });
    expect(other.body).toContain(escHtml(PROOF_FORM_WORDS.statement_differs));
  });
});

describe("the signing path's gates on records the ledger holds", () => {
  it("reads a production statement's order lock: an order that waited minutes is a build with shortened waits", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    const st = statement(o);
    await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: st });
    const seal = t.state().decisions.find((d) => d.kind === "proof.seal");
    // The same ledger as a build with shortened waits folds it: every lock in minutes.
    const real = t.h.deps.authority as AuthorityConsoleDeps;
    const shortened = async (): Promise<FoldState> => {
      const s = await real.fold();
      return { ...s, decisions: s.decisions.map((d) => (d.kind === "proof.order" ? { ...d, lock_s: 120 } : d)) };
    };
    t.h.deps.authority = { ...real, fold: shortened };
    const res = await post(t, "proof.publish", { statement_record: String(seal?.seq), statement: st, level: "public" });
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(PROOF_FORM_WORDS.proof_rig_statement));
  });

  it("hands on no publication that waited less than the full hour", async () => {
    const t = await setup();
    const o = await appliedOrder(t);
    const st = statement(o);
    await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: st });
    const seal = t.state().decisions.find((d) => d.kind === "proof.seal");
    await signAndRecord(t, "proof.publish", { statement_record: String(seal?.seq), statement: st, level: "shared" });
    t.wait(SOLO);
    const s = t.state();
    const pub = s.decisions.find((d) => d.kind === "proof.publish");
    const short = { ...s, decisions: s.decisions.map((d) => (d.kind === "proof.publish" ? { ...d, lock_s: 120 } : d)) };
    expect(publishReady(short, pub?.seq ?? 0, t.L.t, st)).toEqual({ ok: false, refusal: "proof_publish_early" });
    expect(publishReady(s, (pub?.seq ?? 0) + 9, t.L.t, st)).toEqual({ ok: false, refusal: "no_publication" });
  });

  // A seal or a publication signed through `authority submit` or offline signing never passed the console's form, so
  // the hand-off gate checks the statement again: the one the publication names, production timing, and its order.
  describe("rechecks the statement at the hand-off, for records signed outside the console", () => {
    /** A record written to the ledger as offline signing and submit would land it, past the form. */
    const landed = async (t: T, kind: string, fields: Record<string, Json>): Promise<void> => {
      const head = t.state().head;
      const created = Math.floor(t.L.t / 1000) * 1000;
      const link = { prev: { seq: head?.seq ?? 0, hash: head?.hash ?? "" } };
      const body = canon({ ...t.L.header(kind, K1, created, link), ...fields, note: PROOF_RECORD_NOTE });
      t.clock.t = t.L.t + MIN;
      const out = await t.notary({ op: "submit", record: canon({ v: 2, body_c14n: body, sig: assertion(t.a, body) }) });
      expect(out, JSON.stringify(out)).toMatchObject({ outcome: "landed" });
      t.wait(MIN);
    };
    const publishedAfterWait = async (t: T, sealSeq: number, sealBody: string, st: string) => {
      await landed(t, "proof.publish", {
        ref: { seq: sealSeq, body_sha256: sealBody },
        statement_sha256: sha256Hex(st),
        level: "public",
      });
      t.wait(SOLO);
      const s = t.state();
      const pub = s.decisions.find((d) => d.kind === "proof.publish");
      if (pub === undefined || pub.seq === null) throw new Error("no publication");
      expect(pub.status).toBe("applied");
      return { s, seq: pub.seq };
    };
    const sealOf = (t: T) => {
      const d = t.state().decisions.find((x) => x.kind === "proof.seal");
      if (d === undefined || d.status !== "applied" || d.seq === null) throw new Error("no applied seal");
      return { seq: d.seq, body_sha256: d.body_sha256 };
    };

    it("refuses a statement other than the one the publication names (statement_differs)", async () => {
      const t = await setup();
      const o = await appliedOrder(t);
      const st = statement(o);
      await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: st });
      const seal = sealOf(t);
      const { s, seq } = await publishedAfterWait(t, seal.seq, seal.body_sha256, st);
      expect(publishReady(s, seq, t.L.t, st)).toEqual({ ok: true, body_sha256: expect.any(String) });
      for (const other of [statement(o, { subject: { domain: "example.org" } }), "", `${st} `]) {
        expect(publishReady(s, seq, t.L.t, other)).toEqual({ ok: false, refusal: "statement_differs" });
      }
    });

    it("refuses a rehearsal's statement, and one whose order waited minutes (proof_rig_statement)", async () => {
      const t = await setup();
      const o = await appliedOrder(t);
      const scratch = statement(o, { schema: SCRATCH_SCHEMA });
      await signAndRecord(t, "proof.seal", { order: String(o.seq), statement: scratch });
      const seal = sealOf(t);
      const { s, seq } = await publishedAfterWait(t, seal.seq, seal.body_sha256, scratch);
      expect(publishReady(s, seq, t.L.t, scratch)).toEqual({ ok: false, refusal: "proof_rig_statement" });

      const u = await setup();
      const o2 = await appliedOrder(u);
      const st = statement(o2);
      await signAndRecord(u, "proof.seal", { order: String(o2.seq), statement: st });
      const seal2 = sealOf(u);
      const ok = await publishedAfterWait(u, seal2.seq, seal2.body_sha256, st);
      const minutes = {
        ...ok.s,
        decisions: ok.s.decisions.map((d) => (d.kind === "proof.order" ? { ...d, lock_s: 120 } : d)),
      };
      expect(publishReady(minutes, ok.seq, u.L.t, st)).toEqual({ ok: false, refusal: "proof_rig_statement" });
    });

    it("refuses a statement that does not name the order it was sealed under (proof_seal_mismatch)", async () => {
      const t = await setup();
      const o = await appliedOrder(t);
      const st = statement(o, { id: "r7k2m9qb" });
      const orderView = t.state().proof_records.orders[0];
      if (orderView?.seq === null || orderView === undefined) throw new Error("no order");
      await landed(t, "proof.seal", {
        ref: { seq: orderView.seq, body_sha256: orderView.body_sha256 },
        statement_sha256: sha256Hex(st),
      });
      const seal = sealOf(t);
      const { s, seq } = await publishedAfterWait(t, seal.seq, seal.body_sha256, st);
      expect(publishReady(s, seq, t.L.t, st)).toEqual({ ok: false, refusal: "proof_seal_mismatch" });
    });
  });

  it("reads a statement only from its exact canonical text", () => {
    const st = PROOF_STATEMENT;
    expect(readStatement(st)).toMatchObject({ sha256: sha256Hex(st), schema: STATEMENT_SCHEMA, id: "r7k2m9qa" });
    expect(readStatement(` ${st}`)).toBeNull();
    expect(readStatement(st.replace(STATEMENT_SCHEMA, "wd.proof/1"))).toBeNull();
    expect(readStatement(st.replace(VALID_STATEMENT.drill.sha256, "5"))).toBeNull();
    expect(readStatement("")).toBeNull();
  });

  it("says the 1-hour wait without promising a second approver", () => {
    // With one approver nobody else can cancel it; the wait is true for every install.
    expect(PROOF_FORM_WORDS.proof_publish_early).toContain("during which it can still be cancelled");
    expect(PROOF_FORM_WORDS.proof_publish_early).not.toMatch(/another approver/);
  });

  it("says each refusal in one plain sentence", () => {
    for (const [code, words] of Object.entries(PROOF_FORM_WORDS)) {
      expect(plainViolations(words, { keepers: 1 }), code).toEqual([]);
      expect(words.split(/(?<=\.)\s/).length, code).toBe(1);
    }
  });
});

const publicationScenarios = ["plain", "ledger veto", "mailbox veto", "countermand", "broad withdrawal"] as const;
const checkPublicationWire = async (scenario: (typeof publicationScenarios)[number]) => {
  const t = await setup();
  const second = scenario === "countermand" ? newKey(keeperId(2)) : null;
  if (second) {
    const person = { keeper_id: second.keeper, email_hmac: H("b"), display: "CD" };
    const invite = t.L.put("keeper.invite", K1, { person, expires: iso(t.L.t + 6 * DAY) }, { key: t.a });
    t.wait(DAY + 10 * MIN);
    const accept = t.L.enrolling("keeper.accept", second.keeper, Ledger.ref(invite), [second]);
    t.L.put(
      "keeper.confirm",
      K1,
      {
        ...Ledger.ref(accept),
        spki_sha256: [sha256Hex(Buffer.from(second.spki, "base64url"))],
      },
      { key: t.a },
    );
    t.wait(3 * DAY + 10 * MIN);
  }
  const submitFixture = async (
    kind: "approve" | "veto" | "countermand" | "withdraw",
    fields: Record<string, Json>,
    key: typeof t.a,
    mailbox = false,
  ) => {
    const head = t.state().head;
    const previous = t.L.head;
    if (!head || !previous) throw new Error("no ledger head");
    const link = kind === "approve" ? { prev: { ...previous, ...head } } : "anchor";
    const staged = t.L.put(kind, key.keeper, fields, { key, link, mailbox: true });
    if (mailbox) return staged;
    t.L.mailbox.pop();
    t.clock.t = staged.lm;
    const reply = await t.notary({ op: "submit", record: staged.raw.toString("utf8") });
    expect(reply, `${kind}: ${JSON.stringify(reply)}`).toMatchObject({ outcome: "landed" });
    return staged;
  };
  const refOf = (kind: string, body: string) => {
    const seq = t.state().decisions.find((item) => item.kind === kind && item.body_sha256 === sha256Hex(body))?.seq;
    if (seq == null) throw new Error("no record sequence");
    return { ref: { seq, body_sha256: sha256Hex(body) }, ref_body_c14n: body };
  };
  const order = second
    ? await (async () => {
        const form = orderForm(t);
        const body = await signAndRecord(t, "proof.order", form);
        const fields = refOf("proof.order", body);
        await submitFixture("approve", fields, second);
        t.wait(SOLO + 2 * HOUR);
        return {
          body,
          seq: fields.ref.seq,
          run: form.run_id as string,
          not_before: form.not_before as string,
          expires: form.expires as string,
        };
      })()
    : await appliedOrder(t);
  const st = statement(order);
  const seal = await signAndRecord(t, "proof.seal", { order: String(order.seq), statement: st });
  const install = t.state().install;
  if (!install) throw new Error("no install");
  const authorityRecord = (body: string) => {
    for (const row of t.L.hub) {
      if (!row.bytes) continue;
      const value = JSON.parse(Buffer.from(row.bytes).toString("utf8"));
      if (value.body_c14n === body) return value;
    }
    throw new Error("no authority record");
  };
  const signedParts = (body: string) => ({ body_c14n: body, sig: authorityRecord(body).sig });
  const file = canon({
    format: "WDP2",
    statement: JSON.parse(st),
    order: signedParts(order.body),
    seal: signedParts(seal),
    keepers: [{ keeper: K1, credential_id: t.a.credential_id, alg: -7, spki: t.a.spki, backup_eligible: t.a.synced }],
    party: { origin: install.signing_origin, rp_id: install.signing_rp_id },
  });

  let saved = Buffer.alloc(0);
  let reviewed: Awaited<ReturnType<typeof checkOfflineWarrant>> | undefined;
  let confirmations = 0;
  let signatures = 0;
  let posts = 0;
  let requests = 0;
  let submissions = 0;
  let ledgerReads = 0;
  let observationReads = 0;
  let observationFault:
    | "initial head"
    | "head"
    | "mailbox"
    | "mailbox veto"
    | "old release"
    | "incomplete"
    | "timeout"
    | "function error"
    | "extra field"
    | "head skew"
    | null = null;
  let readFault: "degraded" | "partial" | "stale" | null = null;
  let responseFault: "other draft" | "bad assertion" | null = null;
  let vetoed = false;
  let expireAtObservation = false;
  let expiresAfterLookup = false;
  let expiresDuringValidation = false;
  let clockOverride: number | null = null;
  const expiry = Date.parse(JSON.parse(st).validity.expires);
  let loseResponse = false;
  let loseReceipt = false;
  let receipt: {
    received: string;
    file_sha256: string;
    release_index_sha256: string;
    publication: unknown;
    withdrawal: unknown;
  } | null = null;
  const output: string[] = [];
  const port: PublicationPort = {
    clock: () => clockOverride ?? t.L.t,
    read: (path) => (path === "result.wdproof" ? Buffer.from(file) : saved),
    ledger: () => {
      ledgerReads++;
      const input = t.L.input();
      const state =
        scenario === "mailbox veto" || scenario === "broad withdrawal"
          ? fold({ ...input, mailbox: [] }, t.L.now())
          : t.state();
      const current = vetoed
        ? {
            ...state,
            decisions: state.decisions.map((decision) =>
              decision.kind === "proof.publish" ? { ...decision, status: "vetoed" as const } : decision,
            ),
          }
        : state;
      return Promise.resolve({
        input: t.L.input(),
        now: t.L.now(readFault === "stale" ? -61_000 : 0),
        state: readFault === "degraded" ? { ...current, degraded: "unfetchable" } : current,
        aws_answers: 1,
        from: "aws",
        skewed: false,
        report: {
          versions: t.L.hub.length,
          mailbox: 0,
          fetched: t.L.hub.length,
          bytes: 0,
          capped: null,
          unread: readFault === "partial" ? ["mailbox"] : [],
          get unfetched() {
            if (expiresDuringValidation && observationReads === 2) clockOverride = expiry;
            return 0;
          },
          retention_short: [],
        },
      });
    },
    observe: (ref) =>
      observeNotaryPublication(
        ref,
        "eu-west-1",
        () => Promise.resolve({ accessKeyId: "fixture", secretAccessKey: "fixture" }),
        (region, credentials) =>
          invokeNotaryPublication(region, credentials, async (wire) => {
            observationReads++;
            const response = (body: unknown, headers: Record<string, string> = {}) => ({
              status: 200,
              headers,
              body: Buffer.from(JSON.stringify(body)),
            });
            if (observationFault === "old release")
              return response({ status: 400, outcome: "refused", reason: "bad_request" });
            if (observationFault === "incomplete")
              return response({ status: 503, outcome: "refused", reason: "unavailable" });
            if (observationFault === "timeout" || observationFault === "function error")
              return response(
                { errorType: observationFault === "timeout" ? "Sandbox.Timedout" : "Error" },
                { "x-amz-function-error": "Unhandled" },
              );
            const reply = await t.notary(JSON.parse(wire.body.toString("utf8")));
            if (expireAtObservation && observationReads === 2) clockOverride = expiry;
            if (reply.outcome !== "publication_state") return response(reply);
            if (observationFault === "extra field") return response({ ...reply, reason: null });
            const publication = reply.publication;
            if (observationFault === "mailbox veto")
              return response({ ...reply, publication: { ...publication, decision: "vetoed", signed: "{}" } });
            const otherHead = { ...publication.head_start, hash: H("3") };
            if (observationFault === "head skew")
              return response({ ...reply, publication: { ...publication, head_end: otherHead } });
            if (observationFault === "initial head" && observationReads === 1)
              return response({
                ...reply,
                publication: { ...publication, head_start: otherHead, head_end: otherHead },
              });
            if (observationReads !== 2) return response(reply);
            if (observationFault === "head")
              return response({
                ...reply,
                publication: { ...publication, head_start: otherHead, head_end: otherHead },
              });
            if (observationFault === "mailbox")
              return response({ ...reply, publication: { ...publication, mailbox: { count: 1, hash: H("3") } } });
            return response(reply);
          }),
      ),
    submit: async (bytes) => {
      submissions++;
      t.clock.t = t.L.t;
      const result = await t.notary({ op: "submit", record: bytes.toString("utf8") });
      expect(result).toMatchObject({ outcome: "landed" });
      if (reviewed?.record === bytes.toString("utf8")) registerOfflineDraftWalk(reviewed, t.state());
      return 0;
    },
    question: async (prompt) => {
      if (prompt.startsWith('Type "publish"')) {
        confirmations++;
        expect(output.join(" ")).toContain("If you lose access to every such key, you cannot withdraw.");
        return Promise.resolve("publish");
      }
      const link = output.at(-1)?.split(" ").at(-1) ?? "";
      const url = new URL(link);
      expect(url.origin).toBe(install.signing_origin);
      const data = JSON.parse(Buffer.from(url.hash.slice(1), "base64url").toString("utf8"));
      if (responseFault === null) {
        const kind = JSON.parse(data.body).kind;
        if (kind !== "proof.publish" && kind !== "proof.withdraw") throw new Error("unexpected CLI proof kind");
        reviewed = await checkOfflineWarrant(kind, link, t.L.t, t.a, "console.wd.example.test");
        saved = Buffer.from(reviewed.record);
        signatures++;
        return "approval.json";
      }
      const body =
        responseFault === "other draft" ? canon({ ...JSON.parse(data.body), nonce: "a".repeat(22) }) : data.body;
      const sig = assertion(t.a, responseFault === "bad assertion" ? canon({ different: true }) : body);
      saved = Buffer.from(canon({ v: 2, body_c14n: body, sig }));
      signatures++;
      return Promise.resolve("approval.json");
    },
    request: (path, init) =>
      Promise.resolve().then(() => {
        requests++;
        if (init.method === "GET") {
          if (expiresAfterLookup) clockOverride = expiry;
          if (loseReceipt && receipt) throw new Error("receipt lost");
          return receipt ? Response.json(receipt) : new Response(null, { status: 404 });
        }
        posts++;
        const payload = JSON.parse(String(init.body));
        if (path.endsWith("/publish")) {
          expect(payload.file).toBe(file);
          receipt = {
            received: iso(t.L.t),
            file_sha256: sha256Hex(file),
            release_index_sha256: H("a"),
            publication: payload.publish,
            withdrawal: null,
          };
        } else {
          if (!receipt) throw new Error("publication not found");
          receipt.withdrawal = payload.withdraw;
        }
        if (loseResponse) throw new Error("response lost");
        return Response.json({});
      }),
    out: (lines) => {
      output.push(...lines);
    },
    fail: (lines) => {
      output.push(...lines);
    },
  };

  const invoke = (...argv: string[]) => {
    const command = parseArgv(["authority", ...argv, "result.wdproof"]);
    if (command.name !== "authority" || command.action !== "publication") throw new Error("wrong entry point");
    return runPublication(command.step, command.file, port);
  };
  for (const fault of ["other draft", "bad assertion"] as const) {
    responseFault = fault;
    expect(await invoke("sign-offline", "--publication")).not.toBe(0);
    expect(output.at(-1)).toContain("signed response");
    expect(submissions).toBe(0);
    expect(requests).toBe(0);
  }
  responseFault = null;
  confirmations = signatures = ledgerReads = 0;
  expect(await invoke("sign-offline", "--publication")).toBe(0);
  const approval = JSON.parse(saved.toString("utf8"));
  const signBy = Date.parse(JSON.parse(approval.body_c14n).sign_by);
  const publication = refOf("proof.publish", approval.body_c14n);
  if (second) {
    expect(output.at(-1)).toContain("Another approver must sign this approval");
    expect(output.at(-1)).toContain("Once they do it takes effect at once");
    expect(output.join("\n")).not.toContain(new Date(signBy + DAY).toISOString());
    if (scenario === "countermand") {
      // A pair-signed publication takes effect at once, leaving no pending window to veto in: veto while the
      // second approval is still missing, countermand the veto, and only then approve.
      const early = await submitFixture("veto", { ...publication, reason: "Stop publication." }, second);
      await submitFixture("countermand", Ledger.ref(early), t.a);
    }
    await submitFixture("approve", publication, second);
  } else if (scenario === "plain") {
    const joined = output.join("\n");
    expect(joined).not.toMatch(/another approver|veto/i);
    expect(joined).toContain("coverage: 1 of 1 accounts watched, 1 Regions · trail OK");
    expect(joined).toContain("open findings: 0 critical, 0 high, 0 medium, 0 low");
    expect(joined).toContain("last seen ");
    expect(joined).toContain("worst containment ");
    expect(joined).toContain("Release index:");
    expect(joined).toContain("DNS key record:");
    expect(joined).toContain("_wardensec-proof.example.com");
    expect(joined).toContain("Withdrawal:");
  }
  if (scenario !== "plain") {
    if (scenario === "broad withdrawal") {
      await submitFixture("withdraw", { all_waiting: true }, t.a, true);
    } else if (scenario !== "countermand") {
      await submitFixture(
        "veto",
        { ...publication, reason: "Stop publication." },
        second ?? t.a,
        scenario === "mailbox veto",
      );
    }
    t.wait(DAY + 15 * MIN);
    const observed = await port.observe(publication.ref);
    expect(observed).toMatchObject({
      status: 200,
      outcome: "publication_state",
      publication: {
        decision: second ? "applied" : scenario === "broad withdrawal" ? "withdrawn" : "vetoed",
        mailbox: { count: scenario === "mailbox veto" || scenario === "broad withdrawal" ? 1 : 0 },
      },
    });
    if (second) {
      expect(await invoke("submit", "--publication")).toBe(0);
      expect(posts).toBe(1);
    } else {
      expect(await invoke("submit", "--publication")).not.toBe(0);
      expect(output.at(-1)).toContain(scenario === "broad withdrawal" ? "withdrawn" : "vetoed");
      expect(requests).toBe(0);
      if (scenario === "broad withdrawal") {
        expect(await t.notary({ op: "drain" })).toMatchObject({ outcome: "drained", landed: 1, refused: 0 });
        expect(await port.observe(publication.ref)).toMatchObject({ publication: { decision: "withdrawn" } });
      }
    }
    return;
  }

  // The hold ends when the kernel's own lock does: the solo access lock after the single approval.
  const decided = t.state().decisions.find((d) => d.kind === "proof.publish");
  const holdEnd = new Date(Math.max(decided?.apply_at ?? 0, decided?.effective_at ?? 0)).toISOString();
  expect(output.join(" ")).toContain(holdEnd);
  expect(posts).toBe(0);
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain(holdEnd);
  expect(posts).toBe(0);
  expect(ledgerReads).toBe(3);
  t.wait(DAY + 15 * MIN);
  for (const [fault, wording] of [
    ["degraded", "could not be read in full"],
    ["partial", "pending signed records"],
    ["stale", "read is too old"],
  ] as const) {
    readFault = fault;
    for (const kind of ["--publication", "--withdrawal"]) {
      expect(await invoke("submit", kind)).not.toBe(0);
      expect(output.at(-1)).toContain(wording);
      expect(requests).toBe(0);
    }
  }
  readFault = null;
  vetoed = true;
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain("vetoed");
  expect(await invoke("submit", "--withdrawal")).not.toBe(0);
  expect(requests).toBe(0);
  expect(posts).toBe(0);
  vetoed = false;
  for (const [fault, wording] of [
    ["initial head", "changed during the check"],
    ["head", "changed during the check"],
    ["head skew", "changed during the check"],
    ["mailbox", "changed during the check"],
    ["old release", "Install v0.1.0 before trying again."],
    ["incomplete", "read was incomplete"],
    ["timeout", "timed out"],
    ["function error", "record check failed"],
    ["extra field", "could not be confirmed"],
  ] as const) {
    observationReads = 0;
    observationFault = fault;
    expect(await invoke("submit", "--publication")).not.toBe(0);
    expect(output.at(-1)).toContain(wording);
    expect(requests).toBe(0);
  }
  observationFault = "mailbox veto";
  for (const kind of ["--publication", "--withdrawal"]) {
    expect(await invoke("submit", kind)).not.toBe(0);
    expect(output.at(-1)).toContain("vetoed");
    expect(requests).toBe(0);
  }
  observationFault = null;

  observationReads = 0;
  expireAtObservation = true;
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain(new Date(expiry).toISOString());
  expect(requests).toBe(0);
  clockOverride = null;
  expireAtObservation = false;

  observationReads = 0;
  expiresDuringValidation = true;
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain(new Date(expiry).toISOString());
  expect(requests).toBe(0);
  clockOverride = null;
  expiresDuringValidation = false;

  expiresAfterLookup = true;
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain(new Date(expiry).toISOString());
  expect(posts).toBe(0);
  expect(requests).toBe(1);
  clockOverride = null;
  expiresAfterLookup = false;

  loseResponse = true;
  loseReceipt = true;
  expect(await invoke("submit", "--publication")).not.toBe(0);
  expect(output.at(-1)).toContain("did not confirm");
  expect(posts).toBe(1);
  loseResponse = false;
  loseReceipt = false;
  expect(await invoke("submit", "--publication")).toBe(0);
  expect(output.at(-1)).toMatch(/^Published\. https:\/\/wardensec\.ai\/p\//);
  expect(posts).toBe(1);

  expect(await invoke("submit", "--withdrawal")).toBe(0);
  expect(output.at(-1)).toMatch(/^Withdrawn\. The signed file remains at https:\/\/wardensec\.ai\/p\//);
  expect([confirmations, signatures, posts]).toEqual([1, 2, 2]);
};

it.each(publicationScenarios)("guides publication through the real Notary wire reply (%s)", checkPublicationWire);

describe("publication review fixes", () => {
  async function makeFixture(opts: { twoKeepers?: boolean; secondSignsSeal?: boolean } = {}) {
    const t = await setup();
    const second = opts.twoKeepers ? newKey(keeperId(2)) : null;
    if (second) {
      const person = { keeper_id: second.keeper, email_hmac: H("b"), display: "CD" };
      const invite = t.L.put("keeper.invite", K1, { person, expires: iso(t.L.t + 6 * DAY) }, { key: t.a });
      t.wait(DAY + 10 * MIN);
      const accept = t.L.enrolling("keeper.accept", second.keeper, Ledger.ref(invite), [second]);
      t.L.put(
        "keeper.confirm",
        K1,
        {
          ...Ledger.ref(accept),
          spki_sha256: [sha256Hex(Buffer.from(second.spki, "base64url"))],
        },
        { key: t.a },
      );
      t.wait(3 * DAY + 10 * MIN);
    }
    const submitFixture = async (
      kind: "approve" | "veto" | "withdraw" | "proof.seal" | "proof.publish" | "proof.withdraw" | "credential.revoke",
      fields: Record<string, Json>,
      key: typeof t.a,
      note?: string,
    ) => {
      const head = t.state().head;
      const previous = t.L.head;
      if (!head || !previous) throw new Error("no ledger head");
      const floating =
        kind === "veto" || kind === "withdraw" || kind === "proof.withdraw" || kind === "credential.revoke";
      const link = floating ? ("anchor" as const) : ({ prev: { ...previous, ...head } } as const);
      const staged = t.L.put(kind, key.keeper, fields, {
        key,
        link,
        mailbox: true,
        ...(note ? { header: { note } } : {}),
      });
      t.L.mailbox.pop();
      t.clock.t = staged.lm;
      const reply = await t.notary({ op: "submit", record: staged.raw.toString("utf8") });
      expect(reply, `${kind}: ${JSON.stringify(reply)}`).toMatchObject({ outcome: "landed" });
      t.wait(MIN);
      const seq = t
        .state()
        .decisions.find((item) => item.kind === kind && item.body_sha256 === staged.body_sha256)?.seq;
      return { seq: seq ?? head.seq + 1, body_c14n: staged.body_c14n, body_sha256: staged.body_sha256 };
    };
    const refOf = (kind: string, body: string) => {
      const seq = t.state().decisions.find((item) => item.kind === kind && item.body_sha256 === sha256Hex(body))?.seq;
      if (seq == null) throw new Error("no record sequence");
      return { ref: { seq, body_sha256: sha256Hex(body) }, ref_body_c14n: body };
    };
    const order = second
      ? await (async () => {
          const form = orderForm(t);
          const body = await signAndRecord(t, "proof.order", form);
          const fields = refOf("proof.order", body);
          await submitFixture("approve", fields, second);
          t.wait(SOLO + 2 * HOUR);
          return {
            body,
            seq: fields.ref.seq,
            run: form.run_id as string,
            not_before: form.not_before as string,
            expires: form.expires as string,
          };
        })()
      : await appliedOrder(t);
    const st = statement(order);
    let sealBody: string;
    if (opts.secondSignsSeal && second) {
      const sealRec = await submitFixture(
        "proof.seal",
        { ref: { seq: order.seq, body_sha256: sha256Hex(order.body) }, statement_sha256: sha256Hex(st) },
        second,
        PROOF_RECORD_NOTE,
      );
      sealBody = sealRec.body_c14n;
    } else {
      sealBody = await signAndRecord(t, "proof.seal", { order: String(order.seq), statement: st });
    }
    const install = t.state().install;
    if (!install) throw new Error("no install");
    const envOf = (body: string) => {
      const row = t.L.hub.find(
        (item) => item.bytes && JSON.parse(Buffer.from(item.bytes).toString("utf8")).body_c14n === body,
      );
      if (!row?.bytes) throw new Error("no hub record");
      const parsed = JSON.parse(Buffer.from(row.bytes).toString("utf8")) as { body_c14n: string; sig: Json };
      return { body_c14n: parsed.body_c14n, sig: parsed.sig };
    };
    const keepers = [
      { keeper: K1, credential_id: t.a.credential_id, alg: -7, spki: t.a.spki, backup_eligible: t.a.synced },
      ...(opts.secondSignsSeal && second
        ? [
            {
              keeper: second.keeper,
              credential_id: second.credential_id,
              alg: -7,
              spki: second.spki,
              backup_eligible: second.synced,
            },
          ]
        : []),
    ].sort((a, b) => (a.credential_id < b.credential_id ? -1 : 1));
    const file = canon({
      format: "WDP2",
      statement: JSON.parse(st),
      order: envOf(order.body),
      seal: envOf(sealBody),
      keepers,
      party: { origin: install.signing_origin, rp_id: install.signing_rp_id },
    });
    const expiry = Date.parse(JSON.parse(st).validity.expires);
    const receiptRef: {
      current: {
        received: string;
        file_sha256: string;
        release_index_sha256: string;
        publication: unknown;
        withdrawal: unknown;
      } | null;
    } = { current: null };

    const makeHarness = (
      harnessOpts: { signer?: typeof t.a; gaps?: readonly EvidenceGap[]; rawFile?: Buffer; confirmation?: string } = {},
    ) => {
      let saved = Buffer.alloc(0);
      let confirmations = 0;
      const output: string[] = [];
      const stdout: string[] = [];
      const stderr: string[] = [];
      const signer = harnessOpts.signer ?? t.a;
      const port: PublicationPort = {
        clock: () => t.L.t,
        read: (path) => (path === "result.wdproof" ? (harnessOpts.rawFile ?? Buffer.from(file)) : saved),
        ledger: () =>
          Promise.resolve({
            input: t.L.input(),
            now: t.L.now(),
            state: foldEvidence(t.L.input(), t.L.now(), harnessOpts.gaps ?? []),
            aws_answers: 1,
            from: "aws",
            skewed: false,
            report: {
              versions: t.L.hub.length,
              mailbox: 0,
              fetched: t.L.hub.length,
              bytes: 0,
              capped: null,
              unread: [],
              unfetched: 0,
              retention_short: [],
            },
          }),
        observe: (ref) => {
          t.clock.t = t.L.t;
          return t.notary({ op: "read_publication", ref });
        },
        submit: async (bytes) => {
          t.clock.t = t.L.t;
          const reply = await t.notary({ op: "submit", record: bytes.toString("utf8") });
          expect(reply).toMatchObject({ outcome: "landed" });
          return 0;
        },
        question: (prompt) => {
          if (prompt.startsWith('Type "publish"')) {
            confirmations++;
            return Promise.resolve(harnessOpts.confirmation ?? "publish");
          }
          if (prompt.startsWith("Choose your approver number")) {
            const choices = output.filter((line) => /^\d+\. Approver /.test(line));
            const match = choices.find((line) => line.includes(signer.keeper));
            return Promise.resolve(match?.split(".")[0] ?? "1");
          }
          const link = output.at(-1)?.split(" ").at(-1) ?? "";
          const data = JSON.parse(Buffer.from(new URL(link).hash.slice(1), "base64url").toString("utf8"));
          saved = Buffer.from(canon({ v: 2, body_c14n: data.body, sig: assertion(signer, data.body) }));
          return Promise.resolve("approval.json");
        },
        request: (path, init) =>
          Promise.resolve().then(() => {
            if (init.method === "GET") {
              return receiptRef.current ? Response.json(receiptRef.current) : new Response(null, { status: 404 });
            }
            const payload = JSON.parse(String(init.body));
            if (path.endsWith("/publish")) {
              receiptRef.current = {
                received: iso(t.L.t),
                file_sha256: sha256Hex(file),
                release_index_sha256: H("a"),
                publication: payload.publish,
                withdrawal: null,
              };
            } else {
              if (!receiptRef.current) throw new Error("publication not found");
              receiptRef.current.withdrawal = payload.withdraw;
            }
            return Response.json({});
          }),
        out: (lines) => {
          output.push(...lines);
          stdout.push(...lines);
        },
        fail: (lines) => {
          output.push(...lines);
          stderr.push(...lines);
        },
      };
      return {
        port,
        output,
        stdout,
        stderr,
        saved: () => saved,
        confirmations: () => confirmations,
      };
    };

    return { t, second, file, st, order, sealBody, expiry, receiptRef, makeHarness, submitFixture, refOf, envOf };
  }

  it("refuses not_verified files and ledgers with evidence gaps, and previews coverage, open findings and worst timings", async () => {
    const fx = await makeFixture();
    const bad = fx.makeHarness({ rawFile: Buffer.from("{}") });
    expect(await runPublication("prepare", "result.wdproof", bad.port)).not.toBe(0);
    expect(bad.stderr.join("\n")).toContain("Not verified");
    expect(bad.stdout).toEqual([]);

    const gapped = fx.makeHarness({ gaps: [{ kind: "run history", key: "logs" }] });
    expect(await runPublication("prepare", "result.wdproof", gapped.port)).not.toBe(0);
    expect(gapped.stderr.join("\n")).toContain("run history");
    expect(gapped.stdout.join("\n")).not.toContain("run history");

    const failedTrail = publicPreviewLines({
      ...VALID_STATEMENT,
      coverage: { accounts_watched: 3, accounts_in_org: 5, regions: 4, trail_ok: false },
      open_findings: { critical: 2, high: 3, medium: 5, low: 7 },
    });
    expect(failedTrail.join("\n")).toContain("coverage: 3 of 5 accounts watched, 4 Regions · trail check failed");
    expect(failedTrail.join("\n")).toContain("open findings: 2 critical, 3 high, 5 medium, 7 low");
    expect(failedTrail.join("\n")).toContain("last seen ");
    expect(failedTrail.join("\n")).toContain("worst containment ");
  });

  it("writes a declined approval to stderr and keeps the preview on stdout", async () => {
    const fx = await makeFixture();
    const h = fx.makeHarness({ confirmation: "no" });
    expect(await runPublication("prepare", "result.wdproof", h.port)).toBe(1);
    expect(h.confirmations()).toBe(1);
    expect(h.stderr).toEqual([PUBLICATION_WORDS.publicSharingDeclined]);
    expect(h.stdout).not.toContain(PUBLICATION_WORDS.publicSharingDeclined);
    expect(h.stdout).toContain(PUBLICATION_WORDS.publicPageDetailsHeading);
  });

  describe("without a terminal", () => {
    const stdinTty = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
    beforeEach(() => {
      Object.defineProperty(process.stdin, "isTTY", { value: false, configurable: true });
    });
    afterEach(() => {
      if (stdinTty) Object.defineProperty(process.stdin, "isTTY", stdinTty);
      else Reflect.deleteProperty(process.stdin, "isTTY");
    });
    const withoutPrompt = ({ question: _, ...port }: PublicationPort): PublicationPort => port;

    it("refuses a new approval on stderr and leaves stdout empty", async () => {
      const h = (await makeFixture()).makeHarness();
      expect(await runPublication("prepare", "result.wdproof", withoutPrompt(h.port))).toBe(1);
      expect(h.stderr).toEqual([PUBLICATION_WORDS.terminalRequired]);
      expect(h.stdout).toEqual([]);
    });

    it("reports an approval that is already recorded, which needs no prompt", async () => {
      const fx = await makeFixture();
      expect(await runPublication("prepare", "result.wdproof", fx.makeHarness().port)).toBe(0);
      const h = fx.makeHarness();
      expect(await runPublication("prepare", "result.wdproof", withoutPrompt(h.port))).toBe(0);
      expect(h.stderr).toEqual([]);
      expect(h.stdout).toContain(PUBLICATION_WORDS.publicPageDetailsHeading);
      expect(h.stdout).toContain(PUBLICATION_WORDS.approvalRecorded);
    });

    it("refuses a recorded approval whose hold outlives file expiry without writing stdout", async () => {
      const fx = await makeFixture();
      expect(await runPublication("prepare", "result.wdproof", fx.makeHarness().port)).toBe(0);
      const h = fx.makeHarness();
      const expiry = Date.parse(JSON.parse(fx.st).validity.expires);
      const port: PublicationPort = {
        ...withoutPrompt(h.port),
        ledger: async () => {
          const loaded = await h.port.ledger();
          return {
            ...loaded,
            state: {
              ...loaded.state,
              decisions: loaded.state.decisions.map((decision) =>
                decision.kind === "proof.publish" ? { ...decision, effective_at: expiry + 30 * MIN } : decision,
              ),
            },
          };
        },
      };
      expect(await runPublication("prepare", "result.wdproof", port)).toBe(1);
      expect(h.stderr).toEqual([PUBLICATION_WORDS.expiresDuringHold]);
      expect(h.stdout).toEqual([]);
    });

    it("refuses a pending recorded approval when remaining file validity cannot outlive the hold without writing stdout", async () => {
      const fx = await makeFixture();
      expect(await runPublication("prepare", "result.wdproof", fx.makeHarness().port)).toBe(0);
      const h = fx.makeHarness();
      const expiry = Date.parse(JSON.parse(fx.st).validity.expires);
      const now = expiry - 30 * MIN;
      const port: PublicationPort = {
        ...withoutPrompt(h.port),
        clock: () => now,
        ledger: async () => {
          const loaded = await h.port.ledger();
          return {
            ...loaded,
            now: { early: now, late: now },
            state: {
              ...loaded.state,
              decisions: loaded.state.decisions.map((decision) =>
                decision.kind === "proof.publish" ? { ...decision, status: "pending" as const } : decision,
              ),
            },
          };
        },
      };
      expect(await runPublication("prepare", "result.wdproof", port)).toBe(1);
      expect(h.stderr).toEqual([PUBLICATION_WORDS.expiresDuringHold]);
      expect(h.stdout).toEqual([]);
    });
  });

  it("shows the report, the preview and the disclosure before it asks", async () => {
    const h = (await makeFixture()).makeHarness();
    let shown: string[] = [];
    const question = () => {
      shown = [...h.stdout];
      return Promise.resolve("no");
    };
    expect(await runPublication("prepare", "result.wdproof", { ...h.port, question })).toBe(1);
    expect(shown[0]).toBe("Signatures valid, release not checked.");
    expect(shown).toContain(PUBLICATION_WORDS.publicPageDetailsHeading);
    expect(shown).toContain(PUBLICATION_WORDS.onlineChecksHeading);
    expect(shown.slice(-publicationDisclosure(true).length)).toEqual([...publicationDisclosure(true)]);
  });

  it.each(["prepare", "resume", "withdraw"] as const)(
    "writes a file that fails its check to stderr alone (%s)",
    async (step) => {
      const h = (await makeFixture()).makeHarness({ rawFile: Buffer.from("{}") });
      expect(await runPublication(step, "result.wdproof", h.port)).toBe(1);
      expect(h.stderr[0]).toMatch(/^Not verified: /);
      expect(h.stdout).toEqual([]);
    },
  );

  it("writes an expired file's failure and its end to stderr alone", async () => {
    const fx = await makeFixture();
    fx.t.wait(fx.expiry - fx.t.L.t + MIN);
    const h = fx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h.port)).toBe(1);
    expect(h.stderr[0]).toMatch(/^Not verified: .*\[expired\]$/);
    expect(h.stderr.at(-1)).toBe(PUBLICATION_WORDS.expired(fx.expiry));
    expect(h.stdout).toEqual([]);
  });

  it.each(["prepare", "resume", "withdraw"] as const)(
    "writes an online check it does not know to stderr alone (%s)",
    async (step) => {
      const h = (await makeFixture()).makeHarness();
      verifier.unknownCheck = true;
      try {
        expect(await runPublication(step, "result.wdproof", h.port)).toBe(1);
      } finally {
        verifier.unknownCheck = false;
      }
      expect(h.stderr).toContain("  - A later check.");
      expect(h.stderr.at(-1)).toBe(PUBLICATION_SERVICE_WORDS.unverifiedOnlineChecks);
      expect(h.stdout).toEqual([]);
    },
  );

  it("blocks expired publication but allows withdrawing an expired published result", async () => {
    const fx = await makeFixture();
    const h = fx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h.port)).toBe(0);
    fx.t.wait(DAY + 15 * MIN);
    expect(await runPublication("resume", "result.wdproof", h.port)).toBe(0);
    expect(h.output.at(-1)).toMatch(/^Published\./);

    fx.t.wait(fx.expiry - fx.t.L.t + MIN);
    expect(await runPublication("prepare", "result.wdproof", h.port)).not.toBe(0);
    expect(h.output.at(-1)).toContain(new Date(fx.expiry).toISOString());
    expect(await runPublication("resume", "result.wdproof", h.port)).not.toBe(0);
    expect(h.output.at(-1)).toContain(new Date(fx.expiry).toISOString());

    expect(await runPublication("withdraw", "result.wdproof", h.port)).toBe(0);
    expect(h.output.at(-1)).toMatch(/^Withdrawn\. The signed file remains at https:\/\/wardensec\.ai\/p\//);
  });

  it("uses the applicable wait for publication expiry estimates on two-approver and solo installs", async () => {
    // Two approvers: the pair wait is at once, so expiry minus 30 minutes still prepares and stays pending.
    const pairFx = await makeFixture({ twoKeepers: true });
    pairFx.t.wait(pairFx.expiry - 30 * MIN - pairFx.t.L.t);
    const pairH = pairFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", pairH.port)).toBe(0);
    expect(pairH.output.at(-1)).toContain("Another approver must sign this approval");
    // The pending estimate uses the same applicable wait.
    expect(await runPublication("prepare", "result.wdproof", pairH.port)).toBe(0);
    expect(pairH.output.at(-1)).toContain("Another approver must sign this approval");
    pairFx.t.wait(31 * MIN);
    expect(await runPublication("prepare", "result.wdproof", pairH.port)).not.toBe(0);
    expect(pairH.output.join("\n")).toContain(new Date(pairFx.expiry).toISOString());

    // Solo: expiry minus 30 minutes is inside the 1-hour solo wait, so it fails; expiry minus 61 minutes succeeds.
    const soloLateFx = await makeFixture();
    soloLateFx.t.wait(soloLateFx.expiry - 30 * MIN - soloLateFx.t.L.t);
    const soloLateH = soloLateFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", soloLateH.port)).not.toBe(0);
    expect(soloLateH.output.at(-1)).toContain("expire before it can be published");

    // Solo: expiry minus 61 minutes records the approval (past the 1-hour lock) but reports that the
    // 5-minute settle window pushes submission past expiry, directing the operator to a fresh file.
    const soloFx = await makeFixture();
    soloFx.t.wait(soloFx.expiry - 61 * MIN - soloFx.t.L.t);
    const soloH = soloFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", soloH.port)).toBe(0);
    expect(soloH.output.at(-1)).toContain("expires before submission can run");
    expect(soloH.output.at(-1)).toContain("fresh signed result");
    expect(soloH.output.at(-1)).not.toContain("The hold ends at");

    // Solo control: expiry minus 66 minutes outlives both the 1-hour lock and the 5-minute settle window,
    // prints the submit time, and resume submits cleanly before expiry.
    const soloReadyFx = await makeFixture();
    soloReadyFx.t.wait(soloReadyFx.expiry - 66 * MIN - soloReadyFx.t.L.t);
    const soloReadyH = soloReadyFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", soloReadyH.port)).toBe(0);
    expect(soloReadyH.output.at(-1)).toContain("The hold ends at");
    soloReadyFx.t.wait(65 * MIN + 1_000);
    expect(await runPublication("resume", "result.wdproof", soloReadyH.port)).toBe(0);
    expect(soloReadyH.output.at(-1)).toMatch(/^Published\./);
  });

  it("allows another listed keeper to withdraw after the original publisher's key was revoked, while refusing inactive withdrawal signers", async () => {
    const fx = await makeFixture({ twoKeepers: true, secondSignsSeal: true });
    if (!fx.second) throw new Error("missing second keeper");
    const pubHarness = fx.makeHarness({ signer: fx.t.a });
    expect(await runPublication("prepare", "result.wdproof", pubHarness.port)).toBe(0);
    const pubApproval = JSON.parse(pubHarness.saved().toString("utf8"));
    await fx.submitFixture("approve", fx.refOf("proof.publish", pubApproval.body_c14n), fx.second);
    fx.t.wait(DAY + 15 * MIN);
    expect(await runPublication("resume", "result.wdproof", pubHarness.port)).toBe(0);
    expect(pubHarness.output.at(-1)).toMatch(/^Published\./);

    // Revoke the original publisher's key (self-revoke is restraint, instant).
    await fx.submitFixture(
      "credential.revoke",
      {
        credential_id: fx.t.a.credential_id,
        spki_sha256: sha256Hex(Buffer.from(fx.t.a.spki, "base64url")),
        reason: "Key retired.",
      },
      fx.t.a,
    );

    // The second keeper (listed in the file via proof.seal) withdraws cleanly despite the revoked publisher key.
    const withdrawHarness = fx.makeHarness({ signer: fx.second });
    expect(await runPublication("withdraw", "result.wdproof", withdrawHarness.port)).toBe(0);
    expect(withdrawHarness.output.at(-1)).toMatch(/^Withdrawn\./);

    // If the second keeper's own key is also revoked, retrying withdrawal delivery is refused.
    await fx.submitFixture(
      "credential.revoke",
      {
        credential_id: fx.second.credential_id,
        spki_sha256: sha256Hex(Buffer.from(fx.second.spki, "base64url")),
        reason: "Second key retired.",
      },
      fx.second,
    );
    const inactiveHarness = fx.makeHarness({ signer: fx.second });
    expect(await runPublication("withdraw", "result.wdproof", inactiveHarness.port)).not.toBe(0);
    expect(inactiveHarness.output.at(-1)).toContain("did not confirm");
  });

  it("reports multi-keeper pending approval without a fake hold end, and allows a fresh request after veto, lapse, pre-apply withdrawal and post-apply withdrawal", async () => {
    // 1. Multi-keeper pending + resume refusal + lapse -> new request possible.
    const lapsedFx = await makeFixture({ twoKeepers: true });
    const h1 = lapsedFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h1.port)).toBe(0);
    const firstApproval = JSON.parse(h1.saved().toString("utf8"));
    const firstSignBy = Date.parse(JSON.parse(firstApproval.body_c14n).sign_by);
    expect(h1.output.at(-1)).toContain("Another approver must sign this approval");
    expect(h1.output.join("\n")).toContain("another approver vetoed");
    expect(h1.output.join("\n")).not.toContain(new Date(firstSignBy + DAY).toISOString());

    expect(await runPublication("resume", "result.wdproof", h1.port)).not.toBe(0);
    expect(h1.output.at(-1)).toContain("Another approver must sign this approval");
    expect(h1.output.at(-1)).not.toContain(new Date(firstSignBy + DAY).toISOString());

    // Wait past the 7-day pending lapse window; prepare now starts a new approval.
    lapsedFx.t.wait(8 * DAY);
    expect(await runPublication("prepare", "result.wdproof", h1.port)).toBe(0);
    expect(h1.confirmations()).toBe(2);

    // 2. Veto -> new request possible.
    const vetoFx = await makeFixture({ twoKeepers: true });
    if (!vetoFx.second) throw new Error("missing second");
    const h2 = vetoFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h2.port)).toBe(0);
    const vetoed = JSON.parse(h2.saved().toString("utf8"));
    await vetoFx.submitFixture(
      "veto",
      { ...vetoFx.refOf("proof.publish", vetoed.body_c14n), reason: "Stop." },
      vetoFx.second,
    );
    vetoFx.t.wait(MIN);
    expect(await runPublication("prepare", "result.wdproof", h2.port)).toBe(0);
    expect(h2.confirmations()).toBe(2);

    // 3. Pre-apply withdrawal -> new request possible.
    const cancelFx = await makeFixture();
    const h3 = cancelFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h3.port)).toBe(0);
    await cancelFx.submitFixture("withdraw", { all_waiting: true }, cancelFx.t.a);
    cancelFx.t.wait(MIN);
    expect(await runPublication("prepare", "result.wdproof", h3.port)).toBe(0);
    expect(h3.confirmations()).toBe(2);

    // 4. Post-apply proof.withdraw -> new request possible.
    const takenFx = await makeFixture();
    const h4 = takenFx.makeHarness();
    expect(await runPublication("prepare", "result.wdproof", h4.port)).toBe(0);
    const pub = JSON.parse(h4.saved().toString("utf8"));
    const pubRef = takenFx.refOf("proof.publish", pub.body_c14n).ref;
    takenFx.t.wait(DAY + 15 * MIN);
    await takenFx.submitFixture(
      "proof.withdraw",
      { ref: pubRef, reason: "keeper_choice" },
      takenFx.t.a,
      PROOF_RECORD_NOTE,
    );
    expect(await runPublication("prepare", "result.wdproof", h4.port)).toBe(0);
    expect(h4.confirmations()).toBe(2);
  });

  it("checks symlink traversal and root workdir in insideWork, and escapes control characters in echoed paths", () => {
    const base = makeTempDir("wd-inside-work-");
    try {
      const work = join(base, "work");
      const outside = join(base, "outside");
      mkdirSync(work);
      mkdirSync(outside);
      writeFileSync(join(work, "real.wdproof"), "ok");
      writeFileSync(join(outside, "secret.wdproof"), "no");
      symlinkSync(join(work, "real.wdproof"), join(work, "local-link.wdproof"));
      symlinkSync(join(outside, "secret.wdproof"), join(work, "escape-link.wdproof"));
      symlinkSync(join(outside, "missing.wdproof"), join(work, "broken-link.wdproof"));

      expect(insideWork("real.wdproof", work)).toBe(true);
      expect(insideWork("local-link.wdproof", work)).toBe(true);
      expect(insideWork("escape-link.wdproof", work)).toBe(false);
      expect(insideWork("broken-link.wdproof", work)).toBe(false);
      expect(insideWork(".", work)).toBe(false);
      expect(insideWork("result.wdproof", "/")).toBe(true);
      expect(insideWork("/", "/")).toBe(false);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
    const dirty = "a\x1b[31m\nb\r\u202ec.wdproof";
    for (const line of [
      PUBLICATION_WORDS.nextPublication(dirty, Date.UTC(2026, 9, 4)),
      PUBLICATION_WORDS.approvalNeedsQuorum(dirty),
      PUBLICATION_WORDS.noSignedApproval(dirty),
    ]) {
      expect([...line].some((c) => c.charCodeAt(0) < 0x20 || c === "\u202e")).toBe(false);
      expect(line).toContain("\\u001b");
      expect(line).toContain("\\u000a");
      expect(line).toContain("\\u202e");
    }
  });

  it("counts only live publications for withdrawal and picks the oldest withdrawal everywhere", async () => {
    const fx = await makeFixture();
    const sealRef = fx.refOf("proof.seal", fx.sealBody).ref;
    const p1 = await fx.submitFixture(
      "proof.publish",
      { ref: sealRef, statement_sha256: sha256Hex(fx.st), level: "public" },
      fx.t.a,
      PROOF_RECORD_NOTE,
    );
    fx.t.wait(DAY + 15 * MIN);
    const p2 = await fx.submitFixture(
      "proof.publish",
      { ref: sealRef, statement_sha256: sha256Hex(fx.st), level: "public" },
      fx.t.a,
      PROOF_RECORD_NOTE,
    );
    fx.t.wait(DAY + 15 * MIN);

    // Two live publications -> refused.
    const h = fx.makeHarness();
    expect(await runPublication("withdraw", "result.wdproof", h.port)).not.toBe(0);
    expect(h.output.at(-1)).toContain("one matching public approval");

    // Withdraw p1 twice -> p2 is now the single live publication; oldest withdrawal wins for p1 everywhere.
    const w1a = await fx.submitFixture(
      "proof.withdraw",
      { ref: { seq: p1.seq, body_sha256: p1.body_sha256 }, reason: "keeper_choice" },
      fx.t.a,
      PROOF_RECORD_NOTE,
    );
    await fx.submitFixture(
      "proof.withdraw",
      { ref: { seq: p1.seq, body_sha256: p1.body_sha256 }, reason: "superseded" },
      fx.t.a,
      PROOF_RECORD_NOTE,
    );

    const ledger = await h.port.ledger();
    const selected = await findApproval(ledger, "withdraw", fx.file, p1.body_sha256);
    expect(selected?.record.body_c14n).toBe(w1a.body_c14n);
    expect(
      ledger.state.proof_records.publishes.find((entry) => entry.body_sha256 === p1.body_sha256)?.withdraw_reason,
    ).toBe("keeper_choice");
    fx.t.clock.t = fx.t.L.t;
    const notaryState = await fx.t.notary({
      op: "read_publication",
      ref: { seq: p1.seq, body_sha256: p1.body_sha256 },
    });
    expect(notaryState).toMatchObject({
      outcome: "publication_state",
      publication: {
        withdrawal: {
          signed: expect.stringContaining('"reason\\":\\"keeper_choice\\"'),
        },
      },
    });

    // With p1 withdrawn, p2 is the sole live publication: publish p2 to receipt and withdraw p2 cleanly.
    const p2Env = fx.envOf(p2.body_c14n);
    fx.receiptRef.current = {
      received: iso(fx.t.L.t),
      file_sha256: sha256Hex(fx.file),
      release_index_sha256: H("a"),
      publication: { v: 2, seq: p2.seq, body_c14n: p2Env.body_c14n, sig: p2Env.sig },
      withdrawal: null,
    };
    expect(await runPublication("withdraw", "result.wdproof", h.port)).toBe(0);
    expect(h.output.at(-1)).toMatch(/^Withdrawn\./);
    expect(JSON.stringify(fx.receiptRef.current.withdrawal)).toContain(p2.body_sha256);
  });
});
