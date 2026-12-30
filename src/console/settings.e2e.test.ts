import { describe, expect, it, vi } from "vitest";
import { agentPolicyOf } from "../agent/policy.js";
import { GOOD, PRICES, WHEN_AND_SPEND } from "../authority/__fixtures__/policy-samples.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW } from "../authority/kernel/policykeys/intel.js";
import { isModelTarget } from "../authority/kernel/policykeys/model-target.js";
import { type CheckSpec, checkSpec } from "../authority/kernel/policykeys/row.js";
import { evaluateChange, POLICY_DEFAULTS, POLICY_KEY_TABLE, type PolicyRow } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { OWN_FOLD_RULES } from "../authority/kernel/trust.js";
import { policyView } from "../authority/project.js";
import { scanLimits } from "../collectors/budget.js";
import { ledgerPolicy, withLedgerPolicy } from "../config/ledger-policy.js";
import { EmberScan } from "../embers/scan.js";
import { currentSignedModelRoute } from "../gate/derived/agent-models.js";
import { ledgerRecord, RUN_ID } from "../model/__fixtures__/samples.js";
import { type LoadedConfig, PolicyFile, WardenConfig } from "../model/config.js";
import { stateKeys } from "../model/manifest.js";
import { INSTALLED_AI_GRANT_RECORDED, INSTALLED_AI_UNAVAILABLE } from "../model/scanner-words.js";
import { Clock, notaryDeps } from "../notary/__fixtures__/notary.js";
import { createNotary } from "../notary/handler.js";
import { digestShape } from "../notify/digest-shape.js";
import { scheduleOf } from "../run/schedule.js";
import { checkDraft, checkWarrant, fillDraftForm, registerDraftWalk } from "../signer/__fixtures__/draft-roundtrip.js";
import { DAY, HOUR, iso, keeperId, Ledger, MIN, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { licensedLedger, signPolicy } from "../testing/policy-change.js";
import { suppressionRow, tighten, withHarden } from "./__fixtures__/harden.js";
import { everySection } from "./__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, HIGH } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "./authority/draft.js";
import {
  type FieldUnit,
  fieldUnit,
  opensOnOwnPage,
  policyForm,
  proposalForm,
  readPolicyForm,
  renderPolicyForm,
  rowUnit,
  shown,
} from "./authority/policy-form.js";
import { readLive } from "./live-read.js";
import { installCheckForm } from "./pages/install.js";
import { AGENTS_CHECK_FORM } from "./pages/settings/agents.js";
import { changeHref, rowId } from "./pages/settings/row.js";
import { RELEASE_READERS } from "./pages/settings/state.js";
import { accountsPicker } from "./pages/settings/watching.js";
import { RULE_WORDS } from "./words/rules.js";

// section 9: every Settings row a shipped reader reads goes the whole way a keeper's change goes. Its Change form is on
// the Settings page; the form's fields read back into the change; the console drafts it; the keeper signs the drafted
// body with a passkey; the notary writes it to the ledger; the ledger folds; and the runtime reader of that row (the
// kernel, the scheduled run, the tick gate, the digest) sees the new value. While the reader reads, no file is opened:
// a setting lives in the ledger alone, never in config.yaml or a policy file.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// Every file the process opens while `on`, by any of the ways a module reads one.
const files = vi.hoisted(() => ({ on: false, read: [] as string[] }));
vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  const watch =
    <A extends unknown[], R>(f: (...a: A) => R) =>
    (...a: A): R => {
      if (files.on) files.read.push(String(a[0]));
      return f(...a);
    };
  const wrapped = {
    ...real,
    readFileSync: watch(real.readFileSync),
    existsSync: watch(real.existsSync),
    statSync: watch(real.statSync),
    readdirSync: watch(real.readdirSync),
    openSync: watch(real.openSync),
  };
  return { ...wrapped, default: wrapped };
});

const DECOYS = {
  salt: "37".repeat(32),
  count: 1,
  embers: [{ kind: "secret", h: "ab".repeat(32), type_label: "Secrets Manager secret" }],
};

// Rows whose change needs a value the shared samples do not hold.
function extraSamples(t: number): Record<string, Json[]> {
  return {
    "assurance.away_until": [iso(t + 3 * DAY)],
    "assurance.critical_hold": [2_700],
    "assurance.enrol_min": ["device_bound"],
    "assurance.key_floor.authority": ["device_bound"],
    "assurance.key_floor.defend": ["device_bound"],
    "assurance.key_floor.defend_critical": ["device_bound"],
    "assurance.solo_locks": [7_200],
    "assurance.unlocked_caps": [3],
    "assets.embers": [DECOYS],
    "cognito.pools": [{ self_signup: true }],
    "rules.status": ["live"],
    "observe.slo": [900],
    "observe.labels": [{ scope: "none", rules: false, orders: true }],
    "scan.paused": [{ until: iso(t + 6 * DAY) }],
    // The lead's model is chosen by its inference profile.
    "agents.models": [`us.${AGENT_MODEL_ALLOW.lead[0] as string}`],
  };
}
const SUBJECTS: Readonly<Record<string, string>> = {
  "assurance.solo_locks": "quiet",
  "assurance.unlocked_caps": "quiet_narrow",
  "cognito.pools": "eu-west-1_AbCdE1",
  "rules.status": "V-012",
  "observe.slo": "freshness",
  "agents.models": "lead",
};
// A row this test cannot sign a change for, and why: its Settings row is shown, and the console's draft refuses.
const NO_CHANGE: Readonly<Record<string, string>> = {
  "agents.proposals":
    "the default already holds every proposal kind, so an add has nothing to add (AG-12 ships its reader)",
  "dns.providers": "a fixed key: the release refuses every change (policykeys/detection.ts)",
  "assurance.second_path": "mail is the only admitted path, so the value is read-only",
  "observe.labels":
    "an opt-in is priced against the environment's size, which the console's draft does not carry, so it is obs_cardinality",
  "rules.custom":
    "a rule is drafted from the rule wizard by its previewed body's hash; the rules step's read is src/run/e2e.custom-rules.test.ts",
  "rules.vendor_pack":
    "a pack is adopted from Rules updates by a loaded body's hash; the rules step's read is src/run/e2e.vendor-pack.test.ts",
};

// A row whose signed change this test proves never takes effect: a defect for its owner, held here so its fix shows.
// (Empty: since the access lock fell to 1 hour, an observe.log_level change takes effect for most of the debug
// level's 24-hour life instead of ending the moment its lock does.)
const NEVER_IN_EFFECT: Readonly<Record<string, string>> = {};

type Change = { key: string; op: "set" | "add"; subject?: string; value: Json };

const ASSURANCE = {
  keepers: [{ confirmed: true, live: ["device_bound" as const], frozen: [] }],
  floor_authority: "synced" as const,
};

/** The change this test signs for a row: a sample the kernel admits, the louder direction first (quiet needs a run). */
function changeFor(row: PolicyRow, t: number): { change: Change; cls: string } | null {
  const samples = [
    ...(extraSamples(t)[row.key] ?? []),
    ...(GOOD[row.key] ?? []),
    ...(WHEN_AND_SPEND[row.key] ?? []),
    ...(PRICES[row.key] ?? []),
  ];
  const ok: { change: Change; cls: string }[] = [];
  for (const value of samples) {
    const change: Change =
      row.shape === "list"
        ? { key: row.key, op: "add", value }
        : row.shape === "map"
          ? { key: row.key, op: "set", subject: SUBJECTS[row.key] ?? "x", value }
          : { key: row.key, op: "set", value };
    const v = evaluateChange(change, (POLICY_DEFAULTS[row.key] ?? null) as Json, {
      at_ms: t as never,
      assurance: ASSURANCE,
    });
    if (v.ok) ok.push({ change, cls: v.class });
  }
  return ok.find((c) => c.cls !== "quiet") ?? ok[0] ?? null;
}

type Spec = CheckSpec | { readonly kind: "json" };
const specOf = (s: CheckSpec | null | undefined): Spec => s ?? { kind: "json" };

// One scalar as the form's input holds it (policy-form.ts `scalar` reads it back): a number in the unit its field
// shows, dollars for cents and minutes for seconds, as a person types it.
function scalarText(spec: Spec, v: Json, unit: FieldUnit | null = null): string {
  switch (spec.kind) {
    case "enum":
      return JSON.stringify(v);
    case "int":
      return unit === null ? String(v) : shown(unit, v as number);
    case "bool":
    case "text":
    case "date":
    case "datetime":
      return String(v);
    default:
      return canon(v);
  }
}

// The fields a person fills in the row's generated form for `value`.
function fill(spec: Spec, value: Json, name: string, out: Record<string, string>, unit: FieldUnit | null = null): void {
  if (spec.kind === "object") {
    const o = value as Record<string, Json>;
    for (const [k, s] of [...Object.entries(spec.required), ...Object.entries(spec.optional)]) {
      if (o[k] !== undefined) fill(specOf(s), o[k] as Json, `${name}.${k}`, out, fieldUnit(k));
    }
  } else if (spec.kind === "array") {
    out[name] = (value as Json[]).map((i) => scalarText(specOf(spec.item), i)).join("\n");
  } else out[name] = scalarText(spec, value, unit);
}

function formFields(row: PolicyRow, change: Change): Record<string, string> {
  const out: Record<string, string> = { key: row.key, op: change.op, note: "End-to-end change.", class: "loud" };
  if (change.subject !== undefined) out.subject = change.subject;
  fill(specOf(checkSpec(row.check)), change.value, "v", out, rowUnit(row.key));
  return out;
}

function settingsControls(html: string, expected: Record<string, string>) {
  const { key, op, class: _class, ...edited } = expected;
  const matches = [...html.matchAll(/<form\b[^>]*action="\/authority\/policy\.change\/draft"[^>]*>[\s\S]*?<\/form>/g)]
    .map(([form]) => form)
    .filter((form) => form.includes(`name="key" value="${key}"`) && form.includes(`name="op" value="${op}"`));
  const available = matches.filter((form) => {
    const subject = /<input type="hidden" name="subject" value="([^"]*)"/.exec(form)?.[1];
    return (
      (subject === undefined || subject === edited.subject) &&
      (key !== "scan.paused" || form.includes('type="datetime-local"'))
    );
  });
  if (available.length !== 1) throw new Error(`${key}/${op}: expected one rendered form, got ${available.length}`);
  const form = available[0] ?? "";
  for (const [, name, value] of form.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)) {
    if (name === undefined || edited[name] === undefined) continue;
    const hidden = (value ?? "").replaceAll("&quot;", '"').replaceAll("&amp;", "&");
    expect(hidden, `${key} hidden ${name}`).toBe(edited[name]);
    delete edited[name];
  }
  if (key === "agents.models") edited.v = JSON.parse(edited.v ?? '""') as string;
  if (key === "scan.paused") edited.v = (JSON.parse(edited.v ?? "{}") as { until: string }).until.slice(0, 16);
  if (key === "assurance.away_until") edited.v = (JSON.parse(edited.v ?? '""') as string).slice(0, 16);
  // A closed list is ticked box by box, so its items post as one value each.
  const ticked = Object.fromEntries(
    Object.entries(edited).map(([name, v]) => [
      name,
      [...form.matchAll(/<input type="checkbox"[^>]* name="([^"]+)"/g)].some(([, box]) => box === name)
        ? v.split("\n").map((item) => String(JSON.parse(item)))
        : v,
    ]),
  );
  return fillDraftForm(form, "policy.change", ticked);
}

const BASIS = { run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 };

const modelTrust = { models: [], release: { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) } };
function modelWorld(hosting: "ecs" | "eks") {
  const L = new Ledger();
  const k = newKey(keeperId(1));
  L.genesis([k], undefined, {
    license: testLicense({ hub: L.account, issued: L.t - DAY, expires: L.t + 365 * DAY, features: ["watch"] }),
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: L.bucket,
      release: {
        version: "0.1.0",
        release_sha256: "a".repeat(64),
        kernel_sha256: "b".repeat(64),
        seq: 1,
        fold_rules: [...OWN_FOLD_RULES],
      },
      ...(hosting === "ecs"
        ? {}
        : {
            hub: {
              account_id: L.account,
              home_region: "us-east-1",
              cluster_arn: `arn:aws:eks:us-east-1:${L.account}:cluster/platform-hub`,
              install_id: L.instance,
            },
          }),
      params: [],
      accepted_gaps: [],
    },
  });
  return { L, k };
}

async function world(models?: "ecs" | "eks") {
  const { L, k } = models ? modelWorld(models) : licensedLedger(undefined, undefined, "us-east-1");
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const h = await consoleHarness(undefined, {
    hosts: { signer: "sign.wd.example.test", console: "console.wd.example.test" },
  });
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(fold(L.input(models ? { trust: modelTrust } : {}), L.now())),
    invoke: (p) => notary(p),
    keeperOf: (identity) => (identity.email === ALICE ? k.keeper : null),
    outcomes: new SignOutcomes(),
    quietBasis: () => Promise.resolve(BASIS),
  };
  return { L, k, h, clock };
}

function linkOf(html: string): { body: string; intent: string; return: string } {
  const m = /href="https:\/\/sign\.wd\.example\.test\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

function loaded(): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-111122223333-abcdefgh" },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
  });
  return { config, policy: PolicyFile.parse({}), hashes: {} } as unknown as LoadedConfig;
}

// What each shipped reader reads for the row, from one fold, the way the runtime reads it.
function readerSees(reader: string, key: string, state: ReturnType<typeof fold>, nowMs: number): Json {
  switch (reader) {
    case "kernel":
      return (state.policy[key] ?? null) as Json;
    case "tick": {
      return JSON.stringify(scheduleOf(state, nowMs));
    }
    case "digest": {
      const run = withLedgerPolicy(loaded(), ledgerPolicy(policyView(state), state));
      return JSON.stringify(digestShape(run, state, nowMs));
    }
    // the agents step reads its budget, models, limits and proposals through agentPolicyOf.
    case "agents": {
      const run = withLedgerPolicy(loaded(), ledgerPolicy(policyView(state), state));
      return JSON.stringify(agentPolicyOf(run, "eu-west-1"));
    }
    case "scan": {
      const run = withLedgerPolicy(loaded(), ledgerPolicy(policyView(state), state));
      return JSON.stringify({ policy: run.policy, allowlists: run.allowlists, limits: scanLimits(run) });
    }
    case "embers":
      return withLedgerPolicy(loaded(), ledgerPolicy(policyView(state), state)).policy.assets.embers;
    default:
      throw new Error(`no reader ${reader}`);
  }
}

const ROWS: [string, string][] = Object.entries(RELEASE_READERS).flatMap(([reader, keys]) =>
  keys.map((k): [string, string] => [reader, k]),
);

describe("every Settings row a shipped reader reads: Change, draft, sign, fold, read", () => {
  // readers.json is what the release ships and what Settings reads "In effect" from (tools/gen-readers.test.ts keeps it
  // generated from the row table).
  it("shows the shell AI-off status across installed pages and keeps installedAiLine only on pages whose source renders it", async () => {
    const { h } = await world();
    h.deps.config.installedScanner = true;
    const routeSources: ReadonlyArray<readonly [string, string]> = [
      ["/", "src/console/pages/now.ts"],
      ["/overview", "src/console/pages/overview.ts"],
      ["/cases", "src/console/pages/cases.ts"],
      ["/chat", "src/console/pages/chat.ts"],
      ["/posture", "src/console/pages/posture.ts"],
      ["/runs", "src/console/pages/runs.ts"],
      [`/runs/${RUN_ID}`, "src/console/pages/runs.ts"],
      ["/agents", "src/console/routes/now.ts"],
      ["/ledger", "src/console/pages/ledger.ts"],
      ["/install", "src/console/pages/release.ts"],
      ["/settings", "src/console/pages/settings/index.ts"],
      ["/findings", "src/console/pages/findings.ts"],
      ["/harden", "src/console/pages/harden.ts"],
      ["/needs", "src/console/pages/needs.ts"],
      ["/vulnerabilities", "src/console/pages/vulns.ts"],
      ["/defend", "src/console/pages/defend.ts"],
    ];
    const { readFileSync } = await import("node:fs");
    for (const [path, sourceFile] of routeSources) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(
        page.body.match(/<span class="shell-status-note" data-ai-status="off">AI checks off<\/span>/g),
        path,
      ).toHaveLength(1);
      expect(page.body, path).not.toContain("Model checks are off.");
      const source = readFileSync(sourceFile, "utf8");
      const rendersAiLine = source.includes("installedAiLine(") || source.includes("INSTALLED_AI_UNAVAILABLE");
      if (!rendersAiLine) {
        expect(page.body, path).not.toContain(INSTALLED_AI_UNAVAILABLE);
      }
    }
    const release = await h.get(ALICE, "/release");
    const target = release.headers.location ?? "";
    expect(target).toMatch(/^\/install(?:#version|\/reference\/version)$/);
    expect((await h.get(ALICE, target.split("#")[0] ?? target)).body).not.toContain(INSTALLED_AI_UNAVAILABLE);
  });
  it("shows a folded AI grant as inert and offers no AI grant or model probe", async () => {
    const { L, k, h } = await world();
    h.deps.config.installedScanner = true;
    const row = POLICY_KEY_TABLE["agents.models"] as PolicyRow;
    const change = { key: row.key, op: "set" as const, subject: "lead", value: `us.${AGENT_MODEL_ALLOW.lead[0]}` };
    signPolicy(L, k, change);
    const state = fold(L.input(), L.now(73 * HOUR));
    expect(state.policy["agents.models"]).toMatchObject({ lead: change.value });
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("missing ledger");
    const invoke = vi.fn(authority.invoke);
    const probe = vi.fn();
    h.deps.checks = probe;
    h.deps.authority = { ...authority, invoke, fold: async () => state };

    // Settings opens as an index now; the agents' settings stand on their section page.
    for (const path of [
      "/settings?tab=agents",
      "/settings/change/agents.models",
      "/agents",
      "/now/live?page=agents",
      "/ledger",
      "/ledger/value/agents.models",
    ]) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(page.body, path).toContain(INSTALLED_AI_GRANT_RECORDED);
      if (path.startsWith("/ledger")) expect(page.body).toContain("Recorded in the ledger. No effect on this scanner.");
      expect(page.body, path).not.toContain(INSTALLED_AI_UNAVAILABLE);
      expect(page.body, path).not.toContain("/settings/agents/check");
      expect(page.body, path).not.toContain(`id="${rowId(row.key)}-change"`);
    }
    const drafted = await h.post(
      ALICE,
      "/authority/policy.change/draft",
      formFields(row, change),
      AUTHORITY_DRAFT_FORM,
    );
    expect(drafted.status).toBe(422);
    expect(drafted.body).toContain(INSTALLED_AI_UNAVAILABLE);
    expect(drafted.body).not.toContain("/warrant#");
    for (const [path, form] of [
      ["/settings/agents/check", AGENTS_CHECK_FORM],
      ["/install/check/bedrock_access", installCheckForm("bedrock_access")],
    ] as const) {
      expect((await h.post(ALICE, path, {}, form)).status).toBe(422);
    }
    expect(invoke).not.toHaveBeenCalled();
    expect(probe).not.toHaveBeenCalled();
  });

  it("refuses an unenforced second check before any signature", async () => {
    const { h } = await world();
    for (const value of ["root", "defend_authority"]) {
      const draft = await h.post(
        ALICE,
        "/authority/policy.change/draft",
        { key: "assurance.second_path_classes", op: "add", v: JSON.stringify(value), note: "Require another check." },
        AUTHORITY_DRAFT_FORM,
      );
      expect(draft.status).toBe(422);
      expect(draft.body).not.toContain("/warrant#");
    }
  });

  it("signs raw network and deployer proposals without JSON quoting", async () => {
    for (const [key, value] of [
      ["network.org_egress_cidrs", "10.0.0.0/8"],
      ["allowlists.deployer_principals", "arn:aws:iam::111122223333:role/deploy"],
    ] as const) {
      const t = await world();
      const html = proposalForm(key, value, t.h.intent(ALICE, AUTHORITY_DRAFT_FORM), "review");
      const values = fillDraftForm(html, "policy.change", { note: "Expected deployment." });
      const body = await checkDraft({ ...t, a: t.k }, "policy.change", values);
      expect(body.change).toEqual({ key, op: "add", value });
    }
  });

  it("signs a prefilled Service reference and drops invalid references", async () => {
    const t = await world();
    const path = "/settings/change/assets.public_by_design?resource=";
    const page = await t.h.get(ALICE, `${path}web%2Fgateway`);
    expect(page.status).toBe(200);
    expect(page.body.match(/<input[^>]*name="v"[^>]*>/g)?.join(" ")).toContain('value="web/gateway"');
    const values = fillDraftForm(page.body, "policy.change", { note: "Public gateway." });
    const body = await checkDraft({ ...t, a: t.k }, "policy.change", values);
    expect(body.change).toEqual({ key: "assets.public_by_design", op: "add", value: "web/gateway" });
    expect((await t.h.get(ALICE, `${path}invalid%20ref`)).body).not.toContain('value="invalid ref"');
  });

  it.each(["scope.accounts", "scope.regions", "sensors.flowlogs"] as const)(
    "%s signs the deployment that the real policy route attaches",
    async (key) => {
      const t = await world();
      const authority = t.h.deps.authority;
      if (authority === undefined) throw new Error("missing policy fixture");
      const note = "Review the scope and deployment.";
      const intent = t.h.intent(ALICE, AUTHORITY_DRAFT_FORM);
      const route = key === "scope.accounts" ? "/settings/accounts/draft" : "/authority/policy.change/draft";
      const spec = policyForm(POLICY_KEY_TABLE[key] as PolicyRow);
      const html =
        key === "scope.accounts"
          ? accountsPicker({
              intent,
              id: "scope",
              scope: POLICY_DEFAULTS[key],
              hubAccount: t.L.account,
              accounts: [{ id: t.L.account }],
            })
          : renderPolicyForm(spec, POLICY_DEFAULTS[key] ?? null, {
              intent,
              id: "deployment",
              choices: { items: [{ value: "us-east-1", label: "US East" }] },
            });
      const controls: Record<string, string> =
        key === "scope.accounts"
          ? { mode: "only" }
          : key === "scope.regions"
            ? { "v.mode": "only", "v.item": "us-east-1" }
            : { "v.on": "true", "v.regions": "us-east-1", "v.max_gb_per_run": "20" };
      const values = fillDraftForm(html, "policy.change", { ...controls, note }, route);
      const member = { release_sha256: "a".repeat(64), apply: "c".repeat(64), expiry: null };
      const stack = {
        v: 1,
        apply: [
          {
            v: 2,
            install_id: t.L.instance,
            account: t.L.account,
            region: "us-east-1",
            target: { kind: "stack", name: "wardensec-hub" },
            release_sha256: "a".repeat(64),
            template_sha256: "b".repeat(64),
            parameters: {
              [key === "scope.regions" ? "ProxiedRegions" : "FlowLogsEnabled"]:
                key === "scope.regions" ? "us-east-1" : "true",
            },
            code: {},
            before_sha256: "d".repeat(64),
            nonce: "e".repeat(32),
          },
        ],
        expiry: null,
      };
      if (key === "scope.accounts") authority.reviewMemberDeployment = async () => member;
      else authority.reviewStackPolicy = async () => stack;
      const body = await checkDraft({ ...t, a: t.k }, "policy.change", values, route);
      expect(body.member_deployment).toEqual(key === "scope.accounts" ? member : undefined);
      expect(body.stack_deployment).toEqual(key === "scope.accounts" ? undefined : stack);
    },
  );

  it("signs the Watching schedule's pause and resume forms", async () => {
    const t = await world();
    const scopeForm = (page: string, resume: boolean) =>
      [...page.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/g)]
        .map(([html]) => html)
        .find(
          (html) =>
            html.includes('name="key" value="scan.paused"') &&
            html.includes('id="w-pause-note"') &&
            html.includes('name="v" value="null"') === resume,
        );
    const first = scopeForm((await everySection(t.h, ALICE)).body, false);
    if (!first) throw new Error("missing Watching pause form");
    const option = /<option value="([^"]+)">3 days<\/option>/.exec(first)?.[1];
    if (!option) throw new Error("missing three-day pause choice");
    const value = option.replaceAll("&quot;", '"');
    const pause = await checkDraft(
      { ...t, a: t.k },
      "policy.change",
      fillDraftForm(first, "policy.change", { v: value, note: "Pause for maintenance." }),
    );
    expect(pause.change).toMatchObject({ key: "scan.paused", value: { until: iso(t.L.t + 3 * DAY - MIN) } });
    t.L.wait(DAY);
    t.h.clock.now = new Date(t.L.t);
    const next = scopeForm((await everySection(t.h, ALICE)).body, true);
    if (!next) throw new Error("missing Watching resume form");
    const restored = await checkDraft(
      { ...t, a: t.k },
      "policy.change",
      fillDraftForm(next, "policy.change", { note: "Resume after maintenance." }),
    );
    expect(restored.change).toMatchObject({ key: "scan.paused", value: null });
  });

  async function signedModelWalk(hosting: "ecs" | "eks") {
    const t = await world(hosting);
    t.h.deps.homeRegion = "us-east-1";
    if (hosting === "ecs") t.h.deps.config.hosting = "ecs";
    const { L, k, h } = t;
    h.deps.config.installedScanner = true;
    const page = await h.get(ALICE, "/settings?tab=agents");
    expect(page.status).toBe(200);
    expect(page.body).toContain("Fixed rules run by default");
    for (const path of [
      "/overview",
      "/install",
      "/install/reference/health",
      "/health",
      "/install/reference/version",
      "/harden",
    ]) {
      const other = await h.get(ALICE, path);
      expect(other.status, path).toBe(path === "/health" ? 301 : 200);
      expect(other.body, path).not.toMatch(
        /No investigation lane is enabled|<th>Investigation lane|Review lane choices/,
      );
    }
    for (const path of ["/agents", "/now/live?page=agents"]) {
      const agents = await h.get(ALICE, path);
      expect(agents.body, path).toContain("<th>Investigation lane");
      expect(agents.body, path).not.toContain("Settings → Agents");
      expect(agents.body, path).toContain('href="/settings/change/agents.model_target"');
      expect(agents.body, path).toContain("Choose a model");
    }
    /** What the index says of the models, with each of its links standing on the section's page. */
    const indexed = async () => {
      const { body } = await h.get(ALICE, "/settings");
      const tab = (await h.get(ALICE, "/settings?tab=agents")).body;
      const lines = [...body.matchAll(/<a href="\/settings\?tab=agents#([^"]+)">([^<]+)<\/a> <span>([^<]*)/g)];
      for (const [, id] of lines) expect(tab, id).toContain(`id="${id}"`);
      return Object.fromEntries(lines.map(([, , name, value]) => [name, value]));
    };
    expect(await indexed()).toMatchObject({ "AI agents": "Off", "AI models": "None chosen" });
    const probe = vi.fn();
    h.deps.checks = probe;
    for (const [path, id] of [
      ["/settings/agents/check", AGENTS_CHECK_FORM],
      ["/install/check/bedrock_access", installCheckForm("bedrock_access")],
    ] as const) {
      const check = await h.post(ALICE, path, {}, id);
      expect(check.status).toBe(303);
      expect(check.headers.location).toBe("/settings?tab=agents");
    }
    expect(probe).not.toHaveBeenCalled();
    expect((await h.get(ALICE, "/install/reference/checks")).body).toContain("Review probes");
    for (const setting of ["llm.enabled", "agents.budget.day_usd", "agents.proposals", "agent.standing_rules"]) {
      expect(page.body).toContain(`name="key" value="${setting}"`);
    }
    expect(AGENT_MODEL_ALLOW.lead.length).toBeGreaterThan(0);
    for (const model of AGENT_MODEL_ALLOW.lead) expect(page.body).toContain(model);
    expect(page.body).not.toContain('name="key" value="agents.models"');
    expect((await h.get(ALICE, "/settings/change/agents.model_target")).body).toContain(
      "the agent runtime and the install service",
    );
    const key = "agents.model_target";
    const fields = settingsControls(page.body, {
      key,
      op: "set",
      subject: "triage",
      "v.choice": "custom",
      "v.id": "example.customer-1:0",
      "v.day": "10",
      "v.input": "0.8",
      "v.output": "3.2",
      "v.cacheRead": "0.1",
      "v.cacheWrite": "1.5",
      note: "Test the triage model.",
    });
    const drafted = await h.post(ALICE, "/authority/policy.change/draft", fields);
    expect(drafted.status, drafted.body.slice(-1000)).toBe(200);
    expect(drafted.body).toContain("Customer choice");
    expect(drafted.body).toContain("bedrock:InvokeModel");
    expect(drafted.body).toContain("$10.000000");
    const link = linkOf(drafted.body);
    const reviewed = await checkWarrant("policy.change", drafted, L.t, k, "console.wd.example.test");
    const target = JSON.parse(reviewed.text).change.value;
    if (!isModelTarget(target)) throw new Error("not a valid choice");
    t.clock.t = L.t + MIN;
    const decided = await h.post(ALICE, link.return, { intent: link.intent, record: reviewed.record });
    expect(decided.status).toBe(200);
    expect(decided.body).toContain(`/settings#${rowId(key)}`);
    expect(decided.body).not.toContain(INSTALLED_AI_UNAVAILABLE);
    const before = fold(L.input({ trust: modelTrust }), L.now(2 * MIN));
    registerDraftWalk(reviewed, fields, before);
    const scope = { partition: "aws", region: "us-east-1", account: L.account, installId: L.instance };
    expect(currentSignedModelRoute(before, "triage", scope)).toEqual({ ok: true, value: null });
    L.wait(4 * DAY);
    const state = fold(L.input({ trust: modelTrust }), L.now());
    expect(currentSignedModelRoute(state, "triage", scope)).toMatchObject({ ok: true, value: { choice: target } });
    h.clock.now = new Date(L.t);
    expect(await indexed()).toMatchObject({ "AI agents": "On", "AI models": expect.stringMatching(/^1 chosen/) });
    expect((await h.get(ALICE, `/rules/new?draft=${"a".repeat(64)}`)).status).toBe(404);
    for (const path of ["/agents", "/now/live?page=agents"]) {
      const page = await h.get(ALICE, path);
      expect(page.body, path).toContain("example.customer-1:0");
      expect(page.body, path).toContain("Customer choice");
      expect(page.body, path).toContain("Waiting for the scanner");
    }
    for (const path of [
      "/ledger",
      "/ledger/value/agents.model_target",
      "/overview",
      "/harden",
      "/install",
      "/install/reference/version",
      "/install/reference/health",
      "/onboarding",
      "/settings?tab=agents",
    ]) {
      const page = await h.get(ALICE, path);
      expect(page.body, path).not.toContain(INSTALLED_AI_UNAVAILABLE);
      expect(page.body, path).not.toContain("Recorded in the ledger. No effect on this scanner.");
      expect(page.body, path).not.toContain("<th>Investigation lane");
    }
    const draft = tighten({ kind: "rule.draft", setting: null, value: null, replay_count: null, rule: null });
    const snap = await withHarden([suppressionRow([HIGH.finding_id]), draft], "on");
    if (target.target.kind === "off") throw new Error("expected signed triage");
    snap.agent.lanes = [
      {
        role: "triage",
        revision: target.ref.revision as never,
        model: target.target.invokeId,
        label: "Customer choice",
        status: "ready",
        usage: { day: "2026-12-19", input: 111, output: 20, microusd: 1250000 },
      },
    ];
    snap.activity.unshift({
      id: "act/probe",
      at: snap.at,
      job: "triage",
      what: ["Triage completed."],
      why: ["Finding changed."],
      case_id: null,
      evidence: [],
      role: "triage",
    });
    snap.triage ??= [];
    h.deps.live = { version: async () => snap.version, snapshot: async () => snap };
    h.deps.rules = {
      inventory: async () => [],
      preview: async () => null,
      ruleDraft: async (id) =>
        id === draft.id
          ? {
              over: "asset",
              asset_kind: "s3.bucket",
              combine: "all",
              conds: [{ field: "PublicAccessBlockConfiguration.BlockPublicAcls", op: "eq" }],
            }
          : null,
    };
    expect(await readLive({ deps: h.deps })).toMatchObject({
      kind: "ok",
      snap: { harden: snap.harden, triage: snap.triage, activity: snap.activity },
    });
    const projected = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(projected.activity[0].id).toBe("act/probe");
    expect(projected.agent.state).toBe("on");
    const harden = await h.get(ALICE, "/harden");
    expect(harden.body).toContain("/authority/suppress/draft");
    const href = `/rules/new?draft=${draft.id}`;
    expect(harden.body).toContain(href);
    const wizard = await h.get(ALICE, href);
    expect(wizard.status).toBe(200);
    expect(wizard.body).toContain(RULE_WORDS.drafted_by_agent);
    const activeSettings = (await h.get(ALICE, "/settings?tab=agents")).body;
    const agents = (await h.get(ALICE, "/agents")).body;
    expect(agents).toContain("Probe passed");
    expect(agents).toContain("$1.250000 of $10.000000");
    const off = settingsControls(activeSettings, {
      key,
      op: "set",
      subject: "triage",
      "v.choice": "off",
      note: "Stop triage.",
    });
    const offDraft = await h.post(ALICE, "/authority/policy.change/draft", off);
    const signedOff = await checkWarrant("policy.change", offDraft, L.t, k, "console.wd.example.test");
    const offLink = linkOf(offDraft.body);
    t.clock.t = L.t + MIN;
    expect((await h.post(ALICE, offLink.return, { intent: offLink.intent, record: signedOff.record })).status).toBe(
      200,
    );
    registerDraftWalk(signedOff, off, fold(L.input({ trust: modelTrust }), L.now(2 * MIN)));
    expect(signedOff.body.change).toMatchObject({ value: { before: target.ref.revision, target: { kind: "off" } } });
    expect(currentSignedModelRoute(fold(L.input({ trust: modelTrust }), L.now(2 * MIN)), "triage", scope)).toEqual({
      ok: true,
      value: null,
    });
  }

  it("keeps operator standing rules editable before model-rule adoption", async () => {
    const { h } = await world();
    h.deps.config.installedScanner = true;
    const settings = await h.get(ALICE, "/settings?tab=agents");
    expect(settings.body).toContain('name="key" value="agent.standing_rules"');
    const form = await h.get(ALICE, "/settings/change/agent.standing_rules");
    expect(form.body).toContain('name="key" value="agent.standing_rules"');
    expect(form.body).not.toContain(INSTALLED_AI_UNAVAILABLE);
    const fields = settingsControls(settings.body, {
      key: "agent.standing_rules",
      op: "add",
      v: "Review the service owner before changing access.",
      note: "Include in fix briefs.",
    });
    const drafted = await h.post(ALICE, "/authority/policy.change/draft", fields);
    expect(drafted.status).toBe(200);
    expect(drafted.body).toContain("/warrant#");
  });

  it("walks every row of the release's readers.json", () => {
    expect(ROWS.length).toBeGreaterThan(50);
  });

  it.each(ROWS)("%s reads %s as signed, and opens no file for it", async (reader, key) => {
    if (key === "agents.model_target") {
      await signedModelWalk("ecs");
      await signedModelWalk("eks");
      return;
    }
    const row = POLICY_KEY_TABLE[key] as PolicyRow;
    const t = await world();
    const scan =
      key === "assets.embers"
        ? EmberScan.parse({
            v: 1,
            run_id: RUN_ID,
            instance_id: t.h.state.instance_id,
            generation: 1,
            based_on: null,
            result: "ready",
            mismatch: null,
            proposal: DECOYS,
            match: null,
          })
        : null;
    if (scan !== null) {
      await t.h.state.putLedgerHead({ ...ledgerRecord(), instance_id: scan.instance_id });
      await t.h.state.putJsonOnce(EmberScan, stateKeys.emberScan(t.h.state.scope, scan.run_id), scan);
    }

    // The row and its Change form are on the Settings page.
    const page = await everySection(t.h, ALICE);
    expect(page.status).toBe(200);
    expect(page.body).toContain(`id="${rowId(key)}"`);
    const picked = changeFor(row, t.L.t);
    if (picked === null) {
      expect(NO_CHANGE[key], `${key} has no sample change`).toBeDefined();
      const sample = extraSamples(t.L.t)[key]?.[0];
      const fields =
        sample === undefined
          ? { key, op: policyForm(row).ops[0] ?? "set", v: "x", note: "x", class: "loud" }
          : formFields(row, { key, op: "set", value: sample });
      const res = await t.h.post(ALICE, "/authority/policy.change/draft", fields, AUTHORITY_DRAFT_FORM);
      expect(res.status).toBe(422);
      return;
    }
    // Waiting periods and approval limits are lists of folded forms, so their Change opens the setting's own page.
    const own = opensOnOwnPage(key);
    expect(page.body).toContain(
      own ? `href="${changeHref(key)}"` : scan === null ? `id="${rowId(key)}-change"` : "Review registration",
    );
    const formPage = own ? await t.h.get(ALICE, changeHref(key)) : page;
    expect(formPage.status).toBe(200);

    // The form's fields read back into exactly this change.
    const fields = settingsControls(
      formPage.body,
      scan === null
        ? formFields(row, picked.change)
        : { key, op: "set", ember_action: "activate", ember_scan: scan.run_id, note: "Register the verified decoys." },
    );
    const input = new URLSearchParams();
    for (const [key, value] of Object.entries(fields))
      for (const item of typeof value === "string" ? [value] : value) input.append(key, item);
    const read = readPolicyForm(input, undefined, { scan });
    expect(read?.change).toEqual(picked.change);

    // Draft, sign with the keeper's passkey, record through the notary.
    const beforeInput = t.L.input({ hub: [...t.L.hub], mailbox: [...t.L.mailbox] });
    const drafted = await t.h.post(ALICE, "/authority/policy.change/draft", fields);
    expect(drafted.status, drafted.body.slice(0, 400)).toBe(200);
    const link = linkOf(drafted.body);
    const reviewed = await checkWarrant("policy.change", drafted, t.L.t, t.k, "console.wd.example.test");
    expect(reviewed.text).toBe(link.body);
    expect(reviewed.body.change).toEqual(picked.change);
    const record = reviewed.record;
    t.clock.t = t.L.t + MIN;
    const decided = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    expect(decided.status, decided.body.slice(0, 400)).toBe(200);
    expect(decided.body).toContain("The ledger writer wrote this decision");
    registerDraftWalk(reviewed, fields, fold(t.L.input(), t.L.now(2 * MIN)));

    // Once any lock the class carries has passed (none, an hour, or a day), and before a time-boxed value ends (a
    // debug level lasts 24 hours), the reader sees the new value; before the change it saw the release's.
    const offsets = [2 * MIN, HOUR, 6 * HOUR, 12 * HOUR, 23 * HOUR, 25 * HOUR, 49 * HOUR, 73 * HOUR];
    const dflt = JSON.stringify(POLICY_DEFAULTS[key] ?? null);
    const seenAt = offsets.find((o) => {
      const st = fold(t.L.input(), t.L.now(o));
      return st.status === "folded" && Object.hasOwn(st.policy, key) && JSON.stringify(st.policy[key]) !== dflt;
    });
    if (NEVER_IN_EFFECT[key] !== undefined) {
      expect(seenAt, `${key}: ${NEVER_IN_EFFECT[key]}`).toBeUndefined();
      return;
    }
    expect(seenAt, `${key} in effect`).toBeDefined();
    const at = seenAt as number;
    const before = fold(beforeInput, t.L.now(at));
    const after = fold(t.L.input(), t.L.now(at));
    files.on = true;
    files.read.length = 0;
    let seen: Json;
    let was: Json;
    try {
      seen = readerSees(reader, key, after, t.L.t + at);
      was = readerSees(reader, key, before, t.L.t + at);
    } finally {
      files.on = false;
    }
    expect(files.read, "files opened while reading a setting").toEqual([]);
    expect(seen, `${reader} sees ${key}`).not.toEqual(was);
  });

  it("names each row no change can be signed for, and why", () => {
    for (const [key, why] of Object.entries(NO_CHANGE)) {
      expect(POLICY_KEY_TABLE[key], key).toBeDefined();
      expect(why.length).toBeGreaterThan(10);
    }
  });
});
