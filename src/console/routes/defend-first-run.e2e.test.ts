import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { DestinationStream } from "pino";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { containOptions } from "../../defend/contain.js";
import { createObsLogger } from "../../log.js";
import type { Finding } from "../../model/finding.js";
import { stateKeys, statePrefix } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import { makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../../run/__fixtures__/live-runs.js";
import { foldNow, K1, estate as ledger } from "../../testing/defend-authority.js";
import { judgeAct } from "../../verifier/judge/checks.js";
import { DEFAULT_LIMITS } from "../../verifier/judge/limits.js";
import type { LedgerState } from "../../verifier/ledger.js";
import { type DefendTarget, parseStored, readPlanRequest } from "../../verifier/parse.js";
import { answerApply } from "../../verifier/plan-refs.js";
import { PLAN_REQUESTS_PREFIX, readRefAsk } from "../../verifier/steps-plans.js";
import { keeper, passkey, request, roster, signAct } from "../../verifier/testing/judge.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { consoleReaders } from "../readers.js";
import { hourOf, planFormId } from "./defend.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// on a fresh install, "Plan this" on the first run's own V-003 finding answered 422 "could not be drafted": the
// verifier's parser refused the citations every real run writes (e/<base58>, t/<event id>), and every earlier test fed
// the route hand-made facts with made-up refs. Here nothing is hand-made: the offline estate runs once through the
// production stages into the state bucket, the console reads that bucket with its production readers, and the plan is
// drafted through the real route.

const TITLE = "IAM role created";
const INSTANCE_OF = (text: string): string => String((JSON.parse(text) as { instance_id?: unknown }).instance_id);

async function firstRun() {
  const estate = makeOfflineEstate();
  estate.scenario.plants = true;
  const run = await liveRun(estate, 1);
  const raw = estate.bucket.objects.get(stateKeys.findings(LIVE_INSTANCE, run.run_id as RunId)) as Uint8Array;
  const board = JSON.parse(gunzipSync(raw).toString("utf8")) as { findings: Finding[] };
  const finding = board.findings.find((f) => f.rule_id === "V-003" && f.title === TITLE);
  if (finding === undefined) throw new Error("the first run raised no V-003 role finding");
  // The harness reads the same bucket the run wrote; the board it seeds is the run's own, so it seeds nothing.
  const lines: string[] = [];
  const destination: DestinationStream = { write: (msg: string) => void lines.push(msg) };
  const log = createObsLogger({ level: "info", destination });
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true, log });
  const L = ledger(true).L;
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no ledger writer here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(true),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
  });
  h.deps.defend = readers.defend;
  return { run, finding, h, readers, lines };
}

describe("Defend drafts a plan from a first run's own finding", () => {
  let w: Awaited<ReturnType<typeof firstRun>>;
  beforeAll(async () => {
    w = await firstRun();
  });

  it("POST /f/:id/defend/plan files a request the verifier's parser reads, from records the scanner wrote", async () => {
    const { run, finding, h, readers } = w;
    const facts = await readers.defend.facts(finding.finding_id);
    expect(facts?.run_id).toBe(run.run_id);
    // The citations are the run's own: evidence ids and CloudTrail event ids, never a fixture's shape.
    expect(facts?.citations.length).toBeGreaterThan(0);
    for (const c of facts?.citations ?? []) expect(c.ref).toMatch(/^(e\/[1-9A-HJ-NP-Za-km-z]{12}|t\/[0-9a-f-]{36})$/);
    const fid = finding.finding_id.slice(2);
    const page = await h.get(ALICE, `/${finding.finding_id}`);
    const option = /name="option" value="(contain_role\.[0-9]+)"/.exec(page.body)?.[1];
    expect(option, "the finding page offers the role option").toBeDefined();
    const res = await h.post(ALICE, `/f/${fid}/defend/plan`, { option: option ?? "" }, planFormId(finding.finding_id));
    expect(res.status, res.body).toBe(303);
    const id = /^\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""))?.[1] ?? "";
    const bytes = await h.state.getBytes(
      `${statePrefix(h.state.scope)}/console/defend/plans/${hourOf(h.clock.now.getTime())}/${id}.json`,
    );
    const text = Buffer.from(bytes ?? new Uint8Array()).toString("utf8");
    const read = parseStored(text, readPlanRequest, "request");
    expect(read).toMatchObject({ ok: true });
    expect(JSON.parse(text)).toMatchObject({
      kind: "defend.plan",
      items: [{ action: "aws.iam.role.quarantine" }],
      evidence: { kind: "finding", run_id: run.run_id, finding_id: finding.finding_id, rule_id: "V-003" },
    });
  });

  it("names the check that refused, on the page and in the console log, never a bare 'could not be drafted'", async () => {
    const { finding, h, readers, lines } = w;
    const facts = await readers.defend.facts(finding.finding_id);
    if (facts === null) throw new Error("no facts");
    // A citation no run writes (the shape the old fixtures used) is refused at its field, by code.
    const bad = { ...facts, citations: [{ ref: "e_0123456789abcdef", ahash: "3".repeat(64) }] };
    h.deps.defend = { facts: () => Promise.resolve(bad) };
    const res = await h.post(
      ALICE,
      `/f/${finding.finding_id.slice(2)}/defend/plan`,
      { option: containOptions(bad, "eks")[0]?.key ?? "" },
      planFormId(finding.finding_id),
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain("PLAN_REQUEST_REFUSED");
    expect(res.body).toContain("request.evidence.citations.ref");
    expect(res.body).not.toContain("could not be drafted");
    const logged = lines.find((l) => l.includes("console.defend.plan_refused")) ?? "";
    expect(logged).toContain('"code":"PLAN_REQUEST_REFUSED"');
    expect(logged).toContain('"field":"request.evidence.citations.ref"');
  });
});

// the request above was written and read, and the verifier answered it `not_allowed` with nothing else: its
// answerer refused every one-action request, and the page sent the approver to a case that offered nothing. Here the
// verifier's own reader and answerer (the plan builder over the role as its live read pins it) answer the first run's
// own request, and the console offers it for signature and for a dry run that the act judge passes.
describe("the verifier plans the first run's V-003 role quarantine, and the approver can sign or dry-run it", () => {
  let w: Awaited<ReturnType<typeof firstRun>>;
  beforeAll(async () => {
    w = await firstRun();
  });

  it("answers the request with a signable plan, and the dry run of it passes the act judge", async () => {
    const { finding, h } = w;
    const page = await h.get(ALICE, `/${finding.finding_id}`);
    const option = /name="option" value="(contain_role\.[0-9]+)"/.exec(page.body)?.[1] ?? "";
    const res = await h.post(
      ALICE,
      `/f/${finding.finding_id.slice(2)}/defend/plan`,
      { option },
      planFormId(finding.finding_id),
    );
    const id = /^\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""))?.[1] ?? "";
    const rel = `console/defend/plans/${hourOf(h.clock.now.getTime())}/${id}.json`;
    const text = Buffer.from((await h.state.getBytes(`${statePrefix(h.state.scope)}/${rel}`)) ?? []).toString("utf8");
    const ask = readRefAsk(`${PLAN_REQUESTS_PREFIX}${rel.slice(PLAN_REQUESTS_PREFIX.length)}`, text, INSTANCE_OF(text));
    if (ask === null) throw new Error("the verifier's reader refused the console's request");
    const asked = (ask.items[0] as { target: DefendTarget }).target;
    const pinned = { ...asked, unique_id: "AROAEXAMPLEFIRSTRUN01" } as DefendTarget;
    const a = passkey(K1);
    const r = roster([keeper(K1, [a])]);
    const led = { state: { active: new Map() } as unknown as LedgerState, entries: [], plan: () => undefined };
    const answer = answerApply(
      ask,
      [
        {
          ok: true,
          target: pinned,
          observed: {
            identity: "AROAEXAMPLEFIRSTRUN01",
            prior: { attached: [], boundary: null },
            blast: {},
            caveats: [],
            partial: true,
          },
        },
      ],
      led,
      {
        now_ms: h.clock.now.getTime(),
        build: "c".repeat(64),
        roster: r,
        limits: DEFAULT_LIMITS,
        signed: { crown_jewel_accounts: [], raise_class: [] },
        protected_ids: new Set(),
      },
    );
    expect(answer.ok, JSON.stringify(answer)).toBe(true);
    if (!answer.ok) return;
    await h.state.putBytesConditional(
      `${statePrefix(h.state.scope)}/defend/plans/${id}.json`,
      Buffer.from(canon(answer.plan), "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
    const review = await h.get(ALICE, `/defend/p/${id}`);
    expect(review.status, review.body).toBe(200);
    expect(review.body).toContain("Review before you sign");
    expect(review.body).toContain(`action="/defend/p/${id}/sign"`);
    expect(review.body).toContain(`action="/defend/p/${id}/drill"`);
    const drill = await h.post(ALICE, `/defend/p/${id}/drill`, {}, `defend:drill:${id}`);
    expect(drill.status, drill.body).toBe(200);
    const m = /\/warrant#([A-Za-z0-9_-]+)"/.exec(drill.body);
    const body = JSON.parse(
      (JSON.parse(Buffer.from(m?.[1] ?? "", "base64url").toString("utf8")) as { body: string }).body,
    ) as Record<string, Json>;
    expect(body).toMatchObject({ intent: "apply", drill: true, class: "critical" });
    const c14n = canon(body);
    const created = Date.parse(String(body.created));
    const judged = judgeAct({
      stored: request(body, [signAct(a, c14n)]),
      last_modified_ms: created + 30_000,
      now: { early: created + 120_000, late: created + 122_000 },
      env: { instance_id: String(body.instance_id), hub_account_id: String(body.hub_account_id) },
      license: () => ({ state: "valid", features: ["defend"] }),
      enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
      replay: { verdict_exists: () => false, decided: () => false },
      fold: { state: "healthy", tampered: false },
      roster: r,
      confirmations: [{ keeper_id: a.keeper, credential_id: a.cred.credential_id, at_ms: created + 60_000 }],
      cancelled: false,
      live_act: null,
    });
    expect(judged.outcome).toBe("passed");
  });

  it("prints the verifier's code and field for a refused request, never a pointer to a case", async () => {
    const { finding, h } = w;
    const page = await h.get(ALICE, `/${finding.finding_id}`);
    const option = /name="option" value="(contain_role\.[0-9]+)"/.exec(page.body)?.[1] ?? "";
    for (const [why, field, words, details = {}] of [
      ["not_allowed", "target", "on the request's target (target). Check that the resource still exists"],
      ["not_allowed", "time_box_s", "on the request's time box (time_box_s). Pick a time box from one minute"],
      ["target_identity_changed", "target", "deleted and recreated"],
      ["protected_target", "target", "protected"],
      [
        "not_allowed",
        "action",
        "Isolate pod (k8s.pod.isolate) was refused because this install runs on ECS and has no cluster.",
        {
          action_id: "k8s.pod.isolate",
          action_name: "Isolate pod",
          reason: "this install runs on ECS and has no cluster",
        },
      ],
    ] as const) {
      h.clock.now = new Date(h.clock.now.getTime() + 1000);
      const res = await h.post(
        ALICE,
        `/f/${finding.finding_id.slice(2)}/defend/plan`,
        { option },
        planFormId(finding.finding_id),
      );
      const id = /([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""))?.[1] ?? "";
      const rel = `console/defend/plans/${hourOf(h.clock.now.getTime())}/${id}.json`;
      const bytes = (await h.state.getBytes(`${statePrefix(h.state.scope)}/${rel}`)) ?? new Uint8Array();
      const sha = createHash("sha256").update(bytes).digest("hex");
      const refused = canon({ v: 1, plan_id: id, request_sha256: sha, why, field, ...details });
      await h.state.putBytesConditional(
        `${statePrefix(h.state.scope)}/defend/plans/refused/${id}.json`,
        Buffer.from(refused, "utf8"),
        "application/json",
        { ifNoneMatch: true },
      );
      const shown = (await h.get(ALICE, `/defend/p/${id}`)).body;
      expect(shown).toContain("Not planned");
      expect(shown).toContain(`code: ${why}, on the request&#39;s`);
      expect(shown).toContain(words.replace(/'/g, "&#39;"));
      expect(shown).not.toContain("open the case");
    }
  });
});
