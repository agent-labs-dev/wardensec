import { beforeAll, describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { escHtml } from "../render/escape.js";
import { ACCOUNT, BUCKET, keeperId, newKey } from "../testing/authority-ledger.js";
import { ESTATE_ACCOUNT } from "./__fixtures__/recorded-estate.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, type Harness, HIGH, seedBoard, VIEWER } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import type { BoardFinding } from "./findings-query.js";
import { type LiveSnapshot, type LiveSource, readSnapshot } from "./model/cases.js";
import { Ledger } from "./pages/__fixtures__/authority.js";
import type { ConsoleDeps } from "./types.js";

// Until the first signature nobody has proved to be the owner: a thief of the owner's mailbox can sign in too. So every
// source the console reads holds a planted name here, and no answer before the signature may hold any of them.

const SCRIPT = `"><script>alert(1)</script>`;
const PLANTED = [
  SCRIPT,
  `arn:aws:iam::${ACCOUNT}:role/planted-role`,
  "AKIAPLANTEDKEY000001",
  "planted-bucket-7f3a",
  `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/planted`,
  "planted.user@example.com",
] as const;
/** Names the recorded plans hold. */
const RECORDED = ["ci-deploy-bot", "AKIAEXAMPLEQ4HN7V2KD"] as const;
const OWNER = "planted-owner@example.com";

/** Every value as it stands, as HTML writes it and as JSON writes it. */
const forms = (value: string): readonly string[] => [
  ...new Set([value, escHtml(value), JSON.stringify(value).slice(1, -1), encodeURIComponent(value)]),
];

function heldIn(res: { readonly body: string; readonly headers: Readonly<Record<string, string>> }): string[] {
  const all = `${JSON.stringify(res.headers)}\n${res.body}`;
  return [...PLANTED, ...RECORDED].filter((value) => forms(value).some((form) => all.includes(form)));
}

/** The recorded attack with the names of its account replaced. */
async function plantedSnapshot(): Promise<{ readonly snapshot: LiveSnapshot; readonly at: Date }> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const scenario = new DemoScenario("attack", { wall: () => wall });
  wall = scenario.clock.start + 200_000;
  const names: Readonly<Record<string, string>> = {
    "ci-deploy-bot": "planted-bucket-7f3a",
    AKIAEXAMPLEQ4HN7V2KD: "AKIAPLANTEDKEY000001",
    [`arn:aws:iam::${ESTATE_ACCOUNT}:role/data-export-runner`]: PLANTED[1],
    "prod-customer-exports": PLANTED[4],
    "svc-backup-sync": "planted.user@example.com",
    "log-rotate-helper": SCRIPT,
  };
  const recorded = await scenario.snapshot();
  const text = JSON.stringify(recorded, (_key, value: unknown) =>
    typeof value === "string" && Object.hasOwn(names, value) ? names[value] : value,
  );
  // A plan is held to the shapes of real names, so each keeps the names it was recorded with (RECORDED).
  const { plans } = recorded;
  const read = readSnapshot({ ...(JSON.parse(text) as LiveSnapshot), plans });
  if (!read.ok) throw new Error(`the planted snapshot does not read: ${read.path}`);
  return { snapshot: read.value, at: new Date(wall) };
}

const base = dashboardInput().findings[0] as BoardFinding;
const row = (fid: string, over: Partial<BoardFinding>): BoardFinding => ({
  ...base,
  fid,
  state: "NEW",
  severity: "critical",
  account: { id: ACCOUNT },
  ...over,
});
const FID = "f/2QQQn5XkAA";
const FINDINGS = [
  row(FID, {
    rule_id: "V-015",
    title: "Bucket readable by anyone",
    resources: [{ type: "AWS::S3::Bucket", handle: "bucket-1", name: PLANTED[3] }],
  }),
  row("f/2QQQn5XkAB", {
    rule_id: "V-012",
    title: "EKS access entry grants cluster-admin",
    cluster: "planted",
    resources: [{ type: "AWS::IAM::Role", handle: "role-1", name: PLANTED[1] }],
  }),
  row("f/2QQQn5XkAC", {
    rule_id: "V-900",
    title: `Door open on ${SCRIPT} for ${PLANTED[5]} with ${PLANTED[2]}`,
    resources: [{ type: "AWS::EKS::Cluster", handle: "cluster-1", name: PLANTED[4] }],
  }),
];

async function install(live: LiveSnapshot | null, at: Date): Promise<Harness> {
  const h = await consoleHarness([HIGH], { empty: true });
  const empty = dashboardInput();
  await seedBoard(h.state, [HIGH], {
    run: { ...empty.run, run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", instance_id: h.state.instance_id },
    coverage: {
      ...empty.coverage,
      cluster_rows: [
        {
          name: "planted",
          account: ACCOUNT,
          region: "eu-west-1",
          observation: "unread",
          observed_from_aws: true,
        },
      ],
    } as typeof empty.coverage,
    findings: FINDINGS,
  });
  h.clock.now = at;
  const source: LiveSource | undefined =
    live === null ? undefined : { version: () => Promise.resolve(live.version), snapshot: () => Promise.resolve(live) };
  (h.deps as { live?: LiveSource | undefined }).live = source;
  const L = new Ledger();
  h.deps.authority = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    genesisCommitment: () => Promise.resolve("ab".repeat(32)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => null,
    outcomes: new SignOutcomes(),
    emailHmac: () => "c".repeat(64),
    genesis: {
      founderEmail: ALICE,
      hubAccountId: ACCOUNT,
      hub: {
        account_id: ACCOUNT,
        home_region: "us-east-1",
        cluster_arn: PLANTED[4],
        install_id: "abcd2345",
      },
      authorityBucket: BUCKET,
      generation: 1,
      release: {
        version: "1.0.0",
        release_sha256: "a".repeat(64),
        kernel_sha256: "b".repeat(64),
        seq: 1,
        fold_rules: [],
      },
      params: [{ stack: "hub", name: "AlertEmail", value_sha256: "d".repeat(64), shown: PLANTED[5] }],
      acceptedGaps: [],
    },
  } as ConsoleDeps["authority"] & object;
  return h;
}

const GETS = (caseId: string): readonly string[] => [
  "/",
  "/findings",
  `/${FID}`,
  "/cases",
  `/c/${caseId}`,
  "/live.json",
  "/api/status",
  "/install",
  "/install/reference/parameters",
  "/health",
  "/release",
  "/footprint",
  "/uninstall",
  "/onboarding",
  "/recover",
  "/genesis",
  "/genesis?words=1",
  "/genesis?change=1",
  "/genesis?options=1",
  "/genesis/review",
];

describe("before the first signature", () => {
  let planted: Awaited<ReturnType<typeof plantedSnapshot>>;
  beforeAll(async () => {
    planted = await plantedSnapshot();
  });
  const caseIdOf = () => planted.snapshot.cases[0]?.case_id ?? "";

  it.each([
    ["the owner, during an attack", ALICE, true],
    ["the owner, with no attack", ALICE, false],
    ["another signed-in person, during an attack", VIEWER, true],
    ["another signed-in person, with no attack", VIEWER, false],
  ])("no address names anything of the account to %s", async (_who, reader, attack) => {
    const h = await install(attack ? planted.snapshot : null, planted.at);
    for (const path of GETS(caseIdOf())) {
      const res = await h.get(reader, path);
      expect(res.status, path).toBeLessThan(500);
      expect(heldIn(res), path).toEqual([]);
    }
    const asked = await h.post(reader, "/api/chat", { q: "What do you see?" }, "chat");
    expect(asked.status).toBe(reader === ALICE ? 409 : asked.status);
    expect(heldIn(asked)).toEqual([]);
  });

  it("answers the live poll with nothing to draw and nothing to keep, then with the attack once it is signed", async () => {
    const h = await install(planted.snapshot, planted.at);
    const before = await h.get(ALICE, "/live.json");
    expect(Object.keys(JSON.parse(before.body)).sort()).toEqual(["at", "live", "reason", "v", "words"]);
    expect(before.headers.etag).toBeUndefined();

    // The same reads name them all after the signature, so the addresses above were not merely empty.
    const signed = new Ledger();
    signed.genesis([newKey(keeperId(1))]);
    if (h.deps.authority === undefined) throw new Error("no signed record");
    h.deps.authority = { ...h.deps.authority, fold: () => Promise.resolve(fold(signed.input(), signed.now())) };
    const after = [await h.get(ALICE, "/live.json"), await h.get(ALICE, "/findings"), await h.get(ALICE, "/cases")];
    const named = PLANTED.filter((value) => after.some((res) => heldIn(res).includes(value)));
    expect(named).toEqual(expect.arrayContaining([SCRIPT, PLANTED[3]]));
    expect(JSON.parse(after[0]?.body ?? "{}").live).toBe(true);
  });

  it("shows another person the owner's address and nothing else about the install", async () => {
    const h = await install(planted.snapshot, planted.at);
    const authority = h.deps.authority;
    if (authority?.genesis === undefined) throw new Error("no install facts");
    h.deps.authority = { ...authority, genesis: { ...authority.genesis, founderEmail: OWNER } };
    const body = (await h.get(VIEWER, "/")).body;
    expect(body).toContain(`<h1>Waiting for ${OWNER}</h1>`);
    expect(body).toContain("<b>Active attack: 1 case</b>");
    expect(heldIn({ body, headers: {} })).toEqual([]);
  });
});
