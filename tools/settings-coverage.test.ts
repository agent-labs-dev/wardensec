import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { AUTHORITY_KINDS } from "../src/authority/kernel/body.js";
import { fold } from "../src/authority/kernel/fold.js";
import {
  type ParamsManifest,
  readParamsManifest,
  STACK_TEMPLATES,
} from "../src/authority/kernel/kinds/install-params.js";
import { manifestJson } from "../src/authority/kernel/kinds/release-adopt.js";
import { POLICY_KEY_TABLE, POLICY_KEYS, type PolicyRow } from "../src/authority/kernel/policykeys.js";
import { OWN_FOLD_RULES } from "../src/authority/kernel/trust.js";
import { everySection } from "../src/console/__fixtures__/settings-pages.js";
import { ALICE, consoleHarness } from "../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import { paramRows } from "../src/console/authority/params-form.js";
import { opensOnOwnPage } from "../src/console/authority/policy-form.js";
import { draftRouteClass } from "../src/console/authority/routes.js";
import { K1, Ledger, newKey, run } from "../src/console/pages/__fixtures__/authority.js";
import { changeHref, rowId } from "../src/console/pages/settings/row.js";
import { readInRelease } from "../src/console/pages/settings/state.js";
import { KEEPER_CHOICE_PARAMS } from "../src/install/values.js";
import { ORIGIN, RP_ID } from "../src/testing/authority-ledger.js";
import { paramsJson } from "./param-class.js";

// (2.1 and 9): every value a customer can change is a row of POLICY_KEY_TABLE, a field of an authority kind, or an
// `install.params` parameter, and each has a Settings or Install control (the generated form counts). This gate walks
// the three lists.
//
//   1. Policy rows: rendered. Settings for a keeper carries each row, with a Change form naming its key.
//   2. Kinds: every kind the kernel knows is classed here, as a setting with the console source that drafts it, or as
//      not a setting with why. A new kind fails until it is classed. A setting's control is found in its source.
//   3. Keeper parameters: every keeper parameter of the install is derived by the install gate from a row or a kind
//      above, fixed by the first signature, the AWS administrator's switch, or owed.
//
// "Owed" is a list that may only shrink: a kind or a parameter on it is changeable and has no control yet, and the
// gate fails the day one gains a control without moving here, so the list stays true. It is not an exemption from
// the rule; it is the rule's open account, read by the build log.

const CONSOLE = new URL("../src/console/", import.meta.url).pathname;

/** Each kind a person changes as a setting, and the console source that holds its control. */
const SETTING_KINDS: Readonly<Record<string, string>> = {
  "ember.drill": "authority/ember-forms.ts",
  "ember.except": "authority/ember-forms.ts",
  "policy.change": "authority/policy-form.ts",
  "keeper.invite": "pages/settings/people.ts",
  // Settings › People draws the Keepers block (pages/keepers.ts) for confirm and freeze.
  "keeper.confirm": "pages/keepers.ts",
  "keeper.remove": "pages/settings/people.ts",
  "credential.add": "pages/settings/people.ts",
  "credential.revoke": "pages/settings/people.ts",
  "credential.freeze": "pages/keepers.ts",
  "quorum.set": "pages/settings/people.ts",
  "trust.restrict": "pages/settings/people.ts",
  "recovery.set": "pages/settings/people.ts",
  // Needs you's "A new resource matches an existing pass" row drafts it for the one finding a class pass left loud.
  "pass.extend": "pages/needs.ts",
  "people.set": "pages/settings/people.ts",
  "witness.channels": "pages/settings/alerts.ts",
  "witness.test": "pages/settings/alerts.ts",
  "secret.stage": "pages/settings/alerts.ts",
  "defend.enable": "pages/settings/defend.ts",
  "defend.disable": "pages/settings/defend.ts",
  "defend.pause": "pages/settings/defend.ts",
  "defend.resume": "pages/settings/defend.ts",
  "defend.settings": "pages/settings/defend.ts",
  "license.install": "pages/settings/licence.ts",
  // Exceptions: drafted on the finding they quiet, and listed with Renew in Settings › Exceptions.
  suppress: "pages/finding.ts",
  accept_class: "pages/finding.ts",
  // Install › Version draws the release block (pages/release.ts).
  "release.adopt": "pages/release.ts",
  // Install › Parameters drafts one change to one keeper parameter of the adopted release's params.json.
  "install.params": "authority/params-form.ts",
};

/** Kinds that are not settings: a decision about one thing, a ceremony, or a kind nothing in this release acts on. */
const NOT_SETTINGS: Readonly<Record<string, string>> = {
  genesis: "the first signature, which onboarding drafts (pages/onboarding.ts)",
  regenesis: "starting approvals over, a recovery door",
  approve: "a decision about one waiting record",
  withdraw: "a decision about one waiting record",
  veto: "a decision about one waiting record",
  countermand: "a decision about one waiting record",
  revoke: "ends one record",
  "keeper.accept": "the invited person's own passkey ceremony",
  "defend.order": "a standing order, signed on Defend beside the case it answers",
  "defend.order_end": "ends a standing order, on Defend",
  "defend.order_review": "opens a night watch order's rehearsal report, on Defend",
  "chain.acknowledge": "acknowledges one ledger break",
  "baseline.accept": "accepts one finding baseline",
  "case.close": "a decision about one case",
  "case.downgrade": "a decision about one case",
  "install.decommission": "removes the install; Install › Uninstall",
  "witness.bind": "the Witness, which ships in v1.1",
  "witness.change": "the Witness, which ships in v1.1",
  "witness.ack": "the Witness, which ships in v1.1",
  "proof.order": "starts one Proof run, on the Proof page and `warden proof up`",
  "proof.seal": "seals one Proof run's statement",
  "proof.publish": "publishes one sealed Proof",
  "proof.end": "ends one Proof run",
  "proof.withdraw": "withdraws one published Proof",
};

/** Kinds a person changes as a setting that have no control yet. May only shrink. */
const OWED_KINDS: readonly string[] = ["cluster.enrol", "cluster.rekey", "cluster.unenrol"];

/** Keeper parameters the install gate derives, by the row or kind they come from. */
const DERIVED: Readonly<Record<string, string>> = {
  ProxiedRegions: "scope.regions",
  FlowLogsSensor: "sensors.flowlogs",
  // the advisory fetch cadence.
  AdvisoriesFetch: "intel.advisories.fetch",
  // the optional SBOM export.
  SbomExport: "intel.advisories.sbom_export",
  SbomAdminAccount: "intel.advisories.sbom_admin_account",
  SbomExportAccount: "intel.advisories.sbom_admin_account",
  MemberAccountFilter: "scope.accounts",
  MemberAccounts: "scope.accounts",
  AlertTopicSubscriptions: "witness.channels",
  NoticeTopicSubscriptions: "witness.channels",
  WebhookHosts: "witness.channels",
  // the flow-log stack's regions and per-query cap are the sensor row's regions and max_gb_per_run.
  Regions: "sensors.flowlogs",
  BytesScannedCutoffGB: "sensors.flowlogs",
  // egress.hosts is carried by the first signature only (genesiscarry.ts); the gate derives the list from it.
  WorkloadEgressHosts: "first signature",
};

/** Keeper parameters the first signature fixes: the facts it seals, never a choice made after it. */
const FIXED: readonly string[] = [
  "FirstOperatorEmail",
  "GenesisHash",
  "GenesisCommitment",
  "BootstrapNonce",
  "BootstrapPrincipalArn",
  "AuthorityGeneration",
];

/**
 * Keeper parameters that are the AWS administrator's switch: Install › Parameters shows each as a read fact with no
 * Change, the kernel refuses any record that names it, and no gate plan moves it. A closed launch row, not an owed one.
 */
const ADMIN_SWITCH: readonly string[] = ["EdgeEnabled"];

function consoleSources(dir = CONSOLE): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = `${dir}${e.name}`;
    if (e.isDirectory()) {
      if (e.name !== "__fixtures__") out.push(...consoleSources(`${p}/`));
    } else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push(p);
  }
  return out;
}

/** A source's code with every comment removed: a kind named only in prose is not a control. */
function codeOf(source: string): string {
  const file = ts.createSourceFile("x.ts", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  return ts.createPrinter({ removeComments: true }).printFile(file);
}

/** Whether a console source's code drafts this kind: its draft path, or a draft form named by the kind. */
function drafts(source: string, kind: string): boolean {
  const code = codeOf(source);
  return (
    code.includes(`/authority/${kind}/draft`) ||
    code.includes(`draftForm("${kind}"`) ||
    new RegExp(`["'\`]${kind.replace(".", "\\.")}["'\`]`).test(code)
  );
}

describe("every value a customer can change has a control", () => {
  it("1. Settings shows each policy row this release reads and offers its available Change form", async () => {
    const L = new Ledger();
    // The model picker appears only after the ledger adopts the release's fold rules.
    const release = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
    L.genesis([newKey(K1)], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { ...release, version: "0.1.0", seq: 1, fold_rules: [...OWN_FOLD_RULES] },
        params: [],
        accepted_gaps: [],
      },
    });
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.homeRegion = "us-east-1";
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input({ trust: { models: [], release } }), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    const read = POLICY_KEYS.filter((k) => readInRelease(POLICY_KEY_TABLE[k] as PolicyRow));
    // Waiting periods and approval limits open their forms on their own page, one row at a time; Settings links there.
    const own = read.filter(opensOnOwnPage);
    expect(own).toHaveLength(2);
    const missing = read.filter(
      (k) =>
        !res.body.includes(`id="${rowId(k)}"`) ||
        (k !== "assets.embers" &&
          k !== "assurance.second_path" &&
          !res.body.includes(own.includes(k) ? `href="${changeHref(k)}"` : `name="key" value="${k}"`)),
    );
    expect(missing).toEqual([]);
    for (const k of own) {
      const page = await h.get(ALICE, changeHref(k));
      expect(page.status, k).toBe(200);
      expect(page.body, k).toContain(`name="key" value="${k}"`);
    }
    expect(res.body).toContain('<code class="mono">warden embers create</code>');
    expect(res.body).toContain("Wait for the next full scan.");
    expect(res.body).not.toContain('name="key" value="assurance.second_path"');
    expect(res.body).not.toContain("Written as JSON.");
    // A row nothing in this release reads is not drawn: a signature on it would change nothing.
    const unread = POLICY_KEYS.filter((k) => !read.includes(k));
    expect(unread.sort()).toEqual([
      "assurance.second_path_classes",
      "dns.providers",
      "kubernetes.crd_groups",
      "notify.vuln_ids",
      "observe.emf",
      "observe.endpoint",
      "observe.labels",
      "observe.log_level",
      "observe.otlp",
      "observe.slo",
      "observe.unit_prices",
    ]);
    for (const k of unread) {
      expect(res.body).not.toContain(`id="${rowId(k)}"`);
      expect(res.body).not.toContain(`name="key" value="${k}"`);
    }

    const legacy = new Ledger();
    legacy.genesis([newKey(K1)]);
    h.deps.authority = { ...h.deps.authority, fold: () => Promise.resolve(run(legacy)) };
    const beforeAdoption = await everySection(h, ALICE);
    expect(beforeAdoption.status).toBe(200);
    expect(beforeAdoption.body).not.toContain(`id="${rowId("agents.model_target")}"`);
    expect(beforeAdoption.body).not.toContain('name="key" value="agents.model_target"');
    expect(beforeAdoption.body).toContain('name="key" value="export.targets"');
  });

  it("2. every kind is classed, and each setting kind is drafted where it says", () => {
    const kinds = [...AUTHORITY_KINDS].sort();
    const classed = [...Object.keys(SETTING_KINDS), ...Object.keys(NOT_SETTINGS), ...OWED_KINDS];
    expect([...classed].sort()).toEqual(kinds);
    expect(new Set(classed).size).toBe(classed.length);
    for (const [kind, file] of Object.entries(SETTING_KINDS)) {
      expect(drafts(readFileSync(`${CONSOLE}${file}`, "utf8"), kind), `${kind} in ${file}`).toBe(true);
    }
    // Owed stays true: no console page drafts an owed kind yet. When one does, move it to SETTING_KINDS.
    const pages = consoleSources().filter((p) => p.includes("/pages/"));
    for (const kind of OWED_KINDS) {
      const at = pages.filter((p) => readFileSync(p, "utf8").includes(`/authority/${kind}/draft`));
      expect(at, kind).toEqual([]);
    }
  });

  it("2b. the draft route takes every setting kind from a form or a page, and refuses every kind nothing in this release acts on", () => {
    for (const kind of Object.keys(SETTING_KINDS)) {
      expect(["form", "page_fields"], kind).toContain(draftRouteClass(kind as (typeof AUTHORITY_KINDS)[number]));
    }
    for (const kind of OWED_KINDS) {
      expect(draftRouteClass(kind as (typeof AUTHORITY_KINDS)[number]), kind).toBe("not_in_release");
    }
  });

  it("2a. a kind named only in a comment is not drafted", () => {
    const prose = '// a keeper signs `pass.extend` here\n/* or "pass.extend" */\nexport const x = 1;\n';
    expect(drafts(prose, "pass.extend")).toBe(false);
    expect(drafts(`${prose}export const k = "pass.extend";\n`, "pass.extend")).toBe(true);
    expect(drafts('form.action = `/authority/suppress/draft`; // "accept_class"\n', "suppress")).toBe(true);
    expect(drafts('form.action = `/authority/suppress/draft`; // "accept_class"\n', "accept_class")).toBe(false);
  });

  it("3. every keeper parameter has a control, an explicit reason it cannot change, or is owed", () => {
    const params = [...new Set(Object.values(KEEPER_CHOICE_PARAMS))].sort();
    for (const [param, from] of Object.entries(DERIVED)) {
      expect(params, param).toContain(param);
      const known = POLICY_KEYS.includes(from) || from in SETTING_KINDS || from === "first signature";
      expect(known, `${param} from ${from}`).toBe(true);
    }
    for (const param of FIXED) expect(params, param).toContain(param);
    // The rest change by an install.params record, which Install › Parameters drafts for every keeper parameter of the
    // release's params.json that it lists with a Change form. What it cannot change is owed.
    expect(SETTING_KINDS["install.params"]).toBeDefined();
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const manifest = releasedParams();
    const rows = paramRows(manifest, run(L));
    const ecsRows = paramRows(manifest, run(L), "ecs");
    expect(ecsRows.find((row) => row.name === "ConsoleIngressCidrs")?.control).toBe("change");
    expect(rows.find((row) => row.name === "ConsoleIngressCidrs")?.control).toBe("unavailable");
    const changeable = new Set([...rows, ...ecsRows].filter((r) => r.control === "change").map((r) => r.name));
    const unavailable = new Set(rows.filter((r) => r.control === "unavailable").map((r) => r.name));
    // A keeper choice no released template declares is no stack parameter yet: nothing to sign, listed exactly.
    const declared = new Set([...manifest.templates.values()].flatMap((m) => [...m.keys()]));
    expect(params.filter((p) => !declared.has(p) && !FIXED.includes(p))).toEqual(NOT_IN_A_TEMPLATE);
    for (const param of ADMIN_SWITCH) {
      const listed = rows.filter((r) => r.name === param);
      expect(listed.length, param).toBeGreaterThan(0);
      for (const r of listed) expect(r.control, `${r.stack}.${param}`).toBe("admin");
    }
    const unavailableChoices = params.filter((p) => unavailable.has(p) && !changeable.has(p));
    expect(unavailableChoices).toEqual(UNAVAILABLE_CHOICES);
    const owed = params.filter(
      (p) =>
        declared.has(p) &&
        !(p in DERIVED) &&
        !FIXED.includes(p) &&
        !ADMIN_SWITCH.includes(p) &&
        !changeable.has(p) &&
        !unavailable.has(p),
    );
    expect(owed.length, owed.join(", ")).toBeLessThanOrEqual(OWED_PARAMS_AT_MOST);
  });

  it("3a. Install › Parameters lists exactly the keeper parameters of the release's params.json", () => {
    const manifest = releasedParams();
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const listed = paramRows(manifest, run(L)).map((r) => `${r.stack}.${r.name}`);
    const keepers: string[] = [];
    for (const [stack, file] of Object.entries(STACK_TEMPLATES)) {
      for (const [name, e] of manifest.templates.get(file) ?? [])
        if (e.class === "keeper") keepers.push(`${stack}.${name}`);
    }
    expect([...listed].sort()).toEqual(keepers.sort());
    expect(listed.length).toBeGreaterThan(0);
  });
});

/** The params.json a release built from this tree's templates carries, as the kernel reads it. */
function releasedParams(): ParamsManifest {
  const dir = new URL("../infra/cloudformation/", import.meta.url).pathname;
  const templates = readdirSync(dir)
    .filter((f) => f.endsWith(".yaml"))
    .map((name) => ({ name, bytes: new Uint8Array(readFileSync(`${dir}${name}`)) }));
  const m = readParamsManifest(manifestJson(new Uint8Array(paramsJson(templates))));
  if (m === null) throw new Error("params.json does not read");
  return m;
}

/**
 * How many keeper parameters are owed a control today. May only shrink. Install › Parameters drafts install.params
 * for every listed keeper parameter, so what is owed is only what that list cannot change.
 */
const OWED_PARAMS_AT_MOST = 0;

/** Setup choices and stacks without an ordinary parameter writer. New unavailable choices need review here. */
const UNAVAILABLE_CHOICES: readonly string[] = [
  "AmiType",
  // The verified administrator sign-in stack supplies the auditor role. A keeper cannot name another role here.
  "AuditorRoleName",
  "BreakglassPrincipals",
  "CapacityType",
  "ClusterName",
  "ControllerDenyWaiver",
  "EdgeSubnetCidrs",
  "FlowLogBucket",
  "FootprintSize",
  "GateBootstrap",
  "GitHubOidcProviderArn",
  "InstallerPrincipals",
  "InstallerTrust",
  "InstanceTypes",
  "NodeCount",
  "NodeGroupName",
  "NodeRoleArn",
  "OperatorPermissionSets",
  "OperatorRoles",
  "PagerProtocol",
  "PermissionSetName",
  "PolicyCheckSubjects",
  "RepositoryUrl",
  "ReuseEndpointIds",
  "ReuseS3EndpointId",
  "SigningHostnameChange",
  "TargetOus",
  "VolumeGiB",
  "WhereDnsLives",
  "WitnessAccountId",
  "ZoneName",
];

/** Keeper choices the gate knows that no released template declares yet; a template that gains one moves it out. */
const NOT_IN_A_TEMPLATE: readonly string[] = [
  "EsoServiceAccount",
  "GitopsServiceAccount",
  "PushEnabled",
  "SetupOpen",
  "SetupOperators",
];
