import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { describeWarrant, type WarrantFacts } from "../../authority/kernel/describe.js";
import { fold } from "../../authority/kernel/fold.js";
import { type ParamsManifest, readParamsManifest } from "../../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../../authority/kernel/kinds/release-adopt.js";
import { valueSha256 } from "../../authority/kernel/policykeys.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import type { DeploymentIntent } from "../../install/deployment-intent.js";
import { readParamsOf } from "../../install/params-manifest.js";
import { baseDraft } from "../../obs/__fixtures__/telemetry.js";
import { buildTelemetry } from "../../obs/telemetry.js";
import { escHtml } from "../../render/escape.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { BUCKET, iso, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SIGN_OUT_FORM } from "../http.js";
import { paramRowKeys, paramsHtml } from "../pages/params.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { PLACEMENT_WORDS } from "../words/install.js";
import { PARAMS_FORM_WORDS, PARAMS_WORDS, paramLabel } from "../words/params.js";
import { dumpViolations, screenText } from "../words/plain.js";
import { dateTimeWords } from "../words/when.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import { PARAMS_DRAFT_ACTION, PARAMS_FORM_FIELD, paramAnchor } from "./params-form.js";

// Install › Parameters: every keeper parameter of the adopted release's params.json, its signed value, and a Change
// form that drafts `install.params` through the authority draft route. The review and the signer say each change in
// the kernel's own warrant rows.

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const sha256Of = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const K1 = keeperId(1);
const RELEASE = "a".repeat(64);
const entry = (cls: string, effect: string) => ({ class: cls, effect, because: "a reason", public: true });
const PARAMS = new Uint8Array(
  Buffer.from(
    `${JSON.stringify({
      v: 1,
      widening: ["PagerEndpoint", "OwnerEmail"],
      time_boxed: ["GateBootstrap"],
      never_replace: {},
      templates: {
        "wardensec-hub.yaml": {
          PagerEndpoint: entry("keeper", "widens"),
          ReconEnabled: entry("keeper", "widens"),
          // A genesis seal of the hub template (the seals are keyed by stack).
          GenesisCommitment: entry("keeper", "widens"),
          OwnerEmail: entry("keeper", "widens"),
          NoticeEmail: entry("keeper", "widens"),
          TrailLogGroupName: entry("keeper", "quiets"),
          TrailLogGroupInAccount: entry("keeper", "quiets"),
          ProxiedRegions: entry("keeper", "widens"),
          InstallId: entry("derived", "neutral"),
        },
        "wardensec-gate.yaml": {
          GateBootstrap: entry("keeper", "widens"),
        },
        // The AWS administrator's stack.
        "wardensec-base.yaml": {
          InstallerPrincipals: entry("keeper", "widens"),
        },
        "wardensec-cluster.yaml": {
          NodeGroupName: entry("keeper", "neutral"),
          FootprintSize: entry("keeper", "neutral"),
        },
        // The front door switch, which the release classes as a quieting keeper parameter.
        "wardensec-edge.yaml": {
          EdgeEnabled: entry("keeper", "quiets"),
        },
      },
    })}\n`,
  ),
);

const stacks = inventory({ members: false });
/** What the console's launcher says that it runs: here the release of the ledger. */
const RUNNING = { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64) };

async function setup(
  extra: readonly { stack: string; name: string; value_sha256: string; shown: string | null }[] = [],
  bindPasskey = false,
  params = PARAMS,
) {
  const L = new Ledger();
  const key = newKey(K1);
  L.genesis([key], undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: BUCKET,
      release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
      params: [
        { stack: "hub", name: "PagerEndpoint", value_sha256: sha("ops@example.com"), shown: "ops@example.com" },
        { stack: "hub", name: "OwnerEmail", value_sha256: sha("owner@example.com"), shown: "owner@example.com" },
        { stack: "cluster", name: "NodeGroupName", value_sha256: sha("wardensec"), shown: "wardensec" },
        { stack: "edge", name: "EdgeEnabled", value_sha256: sha("yes"), shown: "yes" },
        ...extra,
      ],
      accepted_gaps: [],
    },
  });
  const h = await consoleHarness(
    undefined,
    bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
  );
  h.deps.footprint = async () => stacks;
  h.clock.now = new Date(L.t);
  const asked: string[] = [];
  const authority: AuthorityConsoleDeps = {
    // The folder holds the running release's params.json, so an install.params record is judged and folds.
    fold: () =>
      Promise.resolve(
        fold(
          L.input({
            trust: {
              models: [],
              release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: sha256Of(params) },
              manifests: new Map([[sha256Of(params), params]]),
            },
          }),
          L.now(),
        ),
      ),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    paramsManifest: (release) => {
      asked.push(release);
      return Promise.resolve(readParamsManifest(manifestJson(params)));
    },
  };
  h.deps.authority = authority;
  return { L, h, asked, key };
}

function linkOf(html: string): { body: string; facts: WarrantFacts } {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

const rowOf = (body: string, stack: string, name: string): string => {
  const at = body.indexOf(`id="${paramAnchor(stack as "hub", name)}"`);
  if (at < 0) return "";
  return body.slice(at, body.indexOf("</tr>", at));
};

// A group's heading says once what a change to its rows does and how long it waits; this is the row with that heading.
const withGroup = (body: string, stack: string, name: string): string => {
  const at = body.indexOf(`id="${paramAnchor(stack as "hub", name)}"`);
  const heading = body.lastIndexOf('<tr class="param-group-row">', at);
  return `${heading < 0 ? "" : body.slice(heading, body.indexOf("</tr>", heading))}${rowOf(body, stack, name)}`;
};

const change = (over: Record<string, string> = {}) => ({
  [PARAMS_FORM_FIELD]: "1",
  stack: "hub",
  name: "PagerEndpoint",
  value: "pager@example.com",
  before: sha("ops@example.com"),
  note: "Pages go to the pager team.",
  ...over,
});

// The upgrade moves the console last. A setting signed for the adopted release before that cannot be read by the older
// console, which then degrades and can sign nothing, not even the repair.
describe("the install parameter form on a console of another release", () => {
  const withRunning = async (release: object | undefined, plans: boolean) => {
    const t = await setup();
    const authority = t.h.deps.authority;
    if (authority === undefined) throw new Error("missing parameter fixture");
    if (release !== undefined) Object.assign(authority, { release });
    if (plans) authority.reviewDeploymentSetting = async () => "legacy";
    return t;
  };
  const OLDER = { version: "0.9.0", release_sha256: "9".repeat(64), kernel_sha256: "8".repeat(64) };

  it.each([
    ["runs an older release", OLDER, false, PARAMS_FORM_WORDS.console_behind],
    ["runs an older release and plans deployments", OLDER, true, PARAMS_FORM_WORDS.console_behind],
    ["does not know its release and plans deployments", undefined, true, PARAMS_FORM_WORDS.console_unknown],
  ])("keeps the values and offers no change when the console %s", async (_what, release, plans, words) => {
    const t = await withRunning(release, plans);
    const { body, status } = await t.h.get(ALICE, "/install/reference/parameters");
    expect(status).toBe(200);
    expect(body).toContain("data-params-held");
    expect(body).toContain(escHtml(words));
    expect(rowOf(body, "hub", "PagerEndpoint")).toContain("<code>ops@example.com</code>");
    expect(rowOf(body, "hub", "PagerEndpoint")).toContain(escHtml(PARAMS_WORDS.held));
    expect(body).not.toContain(`action="${PARAMS_DRAFT_ACTION}"`);
    // A form from before the adoption, or fields posted by hand.
    const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(409);
    expect(res.body).toContain(escHtml(words));
    expect(res.body).not.toContain("/warrant#");
  });

  it("offers and drafts a change when only the trust files or the kernel line differ", async () => {
    const t = await withRunning({ ...RUNNING, kernel_sha256: "8".repeat(64) }, true);
    const { body } = await t.h.get(ALICE, "/install/reference/parameters");
    expect(body).not.toContain("data-params-held");
    expect(rowOf(body, "hub", "PagerEndpoint")).toContain(`action="${PARAMS_DRAFT_ACTION}"`);
    const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(200);
    expect(linkOf(res.body).body).toContain("install.params");
  });
});

describe("the install parameter form", () => {
  it("lists every approver parameter of the adopted release with its signed value, class and a Change form", async () => {
    const t = await setup();
    const body = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    expect(t.asked).toEqual([RELEASE]);
    const listed = [...body.matchAll(/data-param="([a-zA-Z]+\.[A-Za-z]+)"/g)].map((m) => m[1]).sort();
    expect(listed).toEqual(
      [
        "base.InstallerPrincipals",
        "cluster.FootprintSize",
        "cluster.NodeGroupName",
        "edge.EdgeEnabled",
        "gate.GateBootstrap",
        "hub.GenesisCommitment",
        "hub.PagerEndpoint",
        "hub.NoticeEmail",
        "hub.OwnerEmail",
        "hub.ProxiedRegions",
        "hub.ReconEnabled",
        "hub.TrailLogGroupName",
        "hub.TrailLogGroupInAccount",
      ].sort(),
    );
    const alert = withGroup(body, "hub", "PagerEndpoint");
    expect(alert).toContain("<code>ops@example.com</code>");
    expect(alert).toContain(escHtml(PARAMS_WORDS.effects.widens));
    expect(alert).toContain(`action="${PARAMS_DRAFT_ACTION}"`);
    expect(alert).toContain(`name="before" value="${sha("ops@example.com")}"`);
    // the value field starts empty: nothing the keeper did not type is sent.
    expect(alert).toMatch(/name="value" maxlength="200" autocomplete="off" spellcheck="false">/);
    expect(withGroup(body, "hub", "GenesisCommitment")).toContain(PARAMS_WORDS.fixed);
    expect(rowOf(body, "hub", "GenesisCommitment")).not.toContain("<form");
    expect(rowOf(body, "hub", "ProxiedRegions")).not.toContain("<form");
    expect(rowOf(body, "gate", "GateBootstrap")).toContain('data-control="unavailable"');
    expect(rowOf(body, "gate", "GateBootstrap")).not.toContain("<form");
    expect(rowOf(body, "hub", "OwnerEmail")).toContain(escHtml(PARAMS_WORDS.owner_mail));
    // A viewer reads the list and gets no form.
    const viewer = (await t.h.get(VIEWER, "/install/reference/parameters")).body;
    expect(rowOf(viewer, "hub", "PagerEndpoint")).not.toContain("<form");
  });

  it("keep health and one pieces link on Install", async () => {
    const { h } = await setup();
    h.deps.config.installedScanner = true;
    const response = await h.get(VIEWER, "/install");
    expect(response.status).toBe(200);
    const body = response.body.slice(response.body.indexOf("<main"), response.body.indexOf("</main>"));
    expect(body).toContain('id="status"');
    expect(body).toContain('id="needs"');
    expect(body).toContain('class="tile-row"');
    expect(body).not.toMatch(/data-stack=|data-identity=|data-param=|class="release-keys"/);
    expect(body.match(/href="\/install\/pieces"/g)).toHaveLength(1);
    expect(body).toContain("installed resource records");
    const visible = screenText(body.replace(/<details[^>]*>[\s\S]*?<\/details>/g, ""));
    expect(visible.split(/\s+/).length).toBeLessThanOrEqual(600);
    const detail = await h.get(VIEWER, "/install/pieces");
    expect(detail.status).toBe(200);
    expect(detail.body).toContain('class="identities keep-grid"');
    h.deps.footprint = async () => null;
    const unread = (await h.get(VIEWER, "/install")).body;
    expect(unread).toContain("Install inventory has not been read.");
    expect(unread).not.toContain("data-stack=");
  });

  it("opens with changed parameters and one disclosure for the rest", async () => {
    const t = await setup();
    t.h.deps.config.installedScanner = true;
    const response = await t.h.get(ALICE, "/install/reference/parameters");
    expect(response.status).toBe(200);
    const boundary = response.body.indexOf('<details class="fold param-all">');
    expect(boundary).toBeGreaterThan(-1);
    const initial = response.body.slice(response.body.indexOf("<main"), boundary);
    expect(initial).toContain("No signed parameter changes since install.");
    expect(initial).not.toContain("Signed at the first signature.");
    expect(initial).not.toContain('data-param="');
    expect(response.body).toMatch(/<summary>Show all \d+<\/summary>/);
    expect(response.body).toContain('data-param="hub.OwnerEmail"');
  });

  it("tells a console with no parameter reader apart from a read that failed", async () => {
    const t = await setup();
    const authority = t.h.deps.authority as AuthorityConsoleDeps;
    t.h.deps.authority = { ...authority, paramsManifest: () => Promise.reject(new Error("bucket unreachable")) };
    const failed = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    expect(failed).toContain(
      `<p class="warn" aria-describedby="read-guidance-stacks">${escHtml(PARAMS_WORDS.unread)}</p>`,
    );
    const { paramsManifest: _, ...unwired } = authority;
    t.h.deps.authority = unwired;
    const none = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    expect(none).toContain(`<p>${escHtml(PARAMS_WORDS.no_reader)}</p>`);
    expect(none).not.toContain(escHtml(PARAMS_WORDS.unread));
  });

  // EdgeEnabled "no" answers the console and the signing page with a fixed 503, so a signed "no" could never be signed
  // back: the row is a read fact, the switch is the AWS administrator's stack edit, and the form drafts nothing.
  it("directs console switching to its standalone keeper plan", async () => {
    const t = await setup();
    const row = rowOf((await t.h.get(ALICE, "/install/reference/parameters")).body, "edge", "EdgeEnabled");
    expect(row).toContain('data-control="admin"');
    expect(row).toContain("<code>yes</code>");
    expect(row).toContain(escHtml(PARAMS_WORDS.admin_switch.split("\n")[0] ?? ""));
    expect(row.match(/Runs on the setup machine as an approver for account/g)).toHaveLength(2);
    const steps = row.split('<span class="terminal-step">').slice(1);
    expect(steps).toHaveLength(2);
    expect(steps.find((s) => s.includes("warden edge stop</code>"))).toContain("Danger. Closes the console.");
    const start = steps.find((s) => s.includes("warden edge start</code>"));
    expect(start).toContain("Reopen the console.");
    expect(start).not.toContain("Danger.");
    expect(row.match(/<code[^>]*>warden edge (stop|start)<\/code> <button[^>]+data-copy/g)).toHaveLength(2);
    expect(PARAMS_WORDS.admin_switch.split(/\s+/).length).toBeLessThanOrEqual(25);
    for (const fact of ["The signing page stays reachable.", "warden edge stop", "warden edge start"])
      expect(row).toContain(fact);
    expect(row).not.toContain("<form");
    expect(row).not.toContain(escHtml(PARAMS_WORDS.effects.quiets));
    const res = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ stack: "edge", name: "EdgeEnabled", before: sha("yes"), value: "no" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(`role="group" aria-label="${escHtml(PARAMS_FORM_WORDS.param_admin_switch)}"`);
    expect(res.body).toContain(escHtml(PARAMS_FORM_WORDS.param_admin_switch.split("\n")[0] ?? ""));
    expect(res.body.match(/<code[^>]*>warden edge (stop|start)<\/code> <button[^>]+data-copy/g)).toHaveLength(2);
    expect(res.body).not.toContain("sign.wardensec.example.com/warrant#");
  });

  it("Placement shows the console as a read fact and links its named rows to the same form", async () => {
    const t = await setup();
    const placement = (await t.h.get(ALICE, "/install/reference/placement")).body;
    expect(placement).not.toContain('data-param="ConsoleEnabled"');
    expect(placement).toContain('data-console="on"');
    expect(placement).toContain(`href="/install/reference/parameters#${paramAnchor("cluster", "NodeGroupName")}"`);
    expect(placement).toContain(`href="/install/reference/parameters#${paramAnchor("cluster", "FootprintSize")}"`);
    expect(placement).toContain("<code>wardensec</code>");
  });

  it("keeps an effective refused node-group request out of the installed placement", async () => {
    const { L, h, key } = await setup();
    const value = "requested-node-group";
    const record = L.put(
      "install.params",
      K1,
      {
        release_sha256: RELEASE,
        changes: [
          {
            stack: "cluster",
            name: "NodeGroupName",
            before_sha256: sha("wardensec"),
            after_sha256: sha(value),
            shown: value,
            effect: "neutral",
          },
        ],
        expires: null,
      },
      { key },
    );
    L.wait(4 * 24 * 3600 * 1000);
    h.clock.now = new Date(L.t);
    h.deps.gateJournal = async () => [
      { record_sha256: record.body_sha256, outcome: "refused", refusal: "GATE_PARAM_UNSUPPORTED" },
    ];
    const body = (await h.get(ALICE, "/install/reference/parameters")).body;
    const placement = (await h.get(ALICE, "/install/reference/placement")).body;
    expect(rowOf(body, "cluster", "NodeGroupName")).toContain(value);
    expect(placement).not.toContain(value);
    expect(placement).toContain(PLACEMENT_WORDS.unverified);

    h.deps.gateJournal = async () => [
      { record_sha256: record.body_sha256, outcome: "pending", retry_nonce: "a".repeat(22) },
    ];
    const pending = rowOf((await h.get(ALICE, "/install/reference/parameters")).body, "cluster", "NodeGroupName");
    expect(pending).toContain("Could not verify the deployment now. Reload this page to check again.");
    expect(pending).not.toContain("<form");
    expect(pending).not.toContain("sign again");
  });

  it.each(["legacy", "single", "paired"] as const)(
    "round trips the %s install parameter deployment",
    async (variant) => {
      const paired = variant === "paired";
      const t = await setup(
        paired ? [{ stack: "hub", name: "ReconEnabled", value_sha256: sha("no"), shown: "no" }] : [],
        true,
      );
      const deployment = (name: string, parameters: Record<string, string>): DeploymentIntent => ({
        v: 2,
        install_id: t.L.instance,
        account: t.L.account,
        region: "us-east-1",
        target: { kind: "stack", name },
        release_sha256: RELEASE,
        template_sha256: "b".repeat(64),
        parameters,
        code: {},
        before_sha256: "c".repeat(64),
        nonce: "d".repeat(32),
      });
      const single = deployment("wardensec-hub", { PagerEndpoint: "pager@example.com" });
      const pair = [
        deployment("wardensec-hub", { ReconEnabled: "yes" }),
        deployment("wardensec-hub-global", { ReconEnabled: "yes" }),
      ];
      const authority = t.h.deps.authority;
      if (authority === undefined) throw new Error("missing parameter fixture");
      Object.assign(authority, { release: RUNNING });
      authority.reviewDeploymentSetting = async () => (variant === "legacy" ? "legacy" : paired ? pair : single);
      const page = await t.h.get(ALICE, "/install/reference/parameters");
      expect(page.status).toBe(200);
      const form = rowOf(page.body, "hub", paired ? "ReconEnabled" : "PagerEndpoint");
      const values = fillDraftForm(form, "install.params", {
        value: paired ? "yes" : "pager@example.com",
        note: "Review the deployment.",
      });
      const body = await checkDraft({ ...t, a: t.key }, "install.params", values);
      expect(body.deployment_intent).toEqual(variant === "single" ? single : undefined);
      expect(body.deployment_intents).toEqual(paired ? pair : undefined);
    },
  );

  it("drafts exactly the change the approver typed, and the review says it in the warrant's words", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    const b = JSON.parse(link.body) as Record<string, unknown>;
    expect(b.kind).toBe("install.params");
    expect(b.release_sha256).toBe(RELEASE);
    expect(b.changes).toEqual([
      {
        stack: "hub",
        name: "PagerEndpoint",
        before_sha256: sha("ops@example.com"),
        after_sha256: sha("pager@example.com"),
        shown: "pager@example.com",
        effect: "widens",
      },
    ]);
    expect(b.expires).toBeNull();
    expect(link.facts.before).toEqual(["ops@example.com"]);
    expect(link.facts.class).toBe("root");
    // the signer renders it with these facts, and the review carries the same rows.
    const w = describeWarrant(link.body, link.facts);
    if (!w.ok) throw new Error(w.reason);
    for (const r of w.warrant.rows.filter((x) => x.label.startsWith("Setting 1: "))) {
      expect(res.body).toContain(escHtml(`${r.label}: ${r.value}.`));
    }
    expect(res.body).toContain(escHtml("Setting 1: value before: ops@example.com."));
    expect(res.body).toContain(escHtml("Setting 1: value after: pager@example.com."));
    expect(res.body).toContain(escHtml(w.warrant.lock_line));
  });

  it("compares the signed trail location to the live stack even though the group form controls it", async () => {
    const group = "/archive/trail";
    const { h } = await setup([
      { stack: "hub", name: "TrailLogGroupName", shown: group, value_sha256: sha(group) },
      { stack: "hub", name: "TrailLogGroupInAccount", shown: "false", value_sha256: sha("false") },
    ]);
    const state = await h.deps.authority?.fold();
    if (!state) throw new Error("missing first signature");
    const live = new Map([
      ["hub.TrailLogGroupName", group],
      ["hub.TrailLogGroupInAccount", "true"],
    ]);
    const page = paramsHtml({
      state,
      manifest: readParamsManifest(manifestJson(PARAMS)),
      release: RELEASE,
      intent: null,
      live,
    });
    expect(rowOf(page, "hub", "TrailLogGroupInAccount")).toContain('data-param-drift="true"');
    expect(page).toContain('href="#param-hub-TrailLogGroupInAccount"');
  });

  it.each(["local", "other"])("binds the %s account choice to the group review", async (location) => {
    const prior = "aws/wardensec-no-trail";
    const t = await setup(
      [
        { stack: "hub", name: "TrailLogGroupName", shown: prior, value_sha256: sha(prior) },
        { stack: "hub", name: "TrailLogGroupInAccount", shown: "false", value_sha256: sha("false") },
      ],
      true,
    );
    const { h } = t;
    const page = (await h.get(ALICE, "/install/reference/parameters")).body;
    const row = rowOf(page, "hub", "TrailLogGroupName");
    expect(row).toContain('name="trail_location"');
    expect(row).toContain('value="local"');
    expect(row).toContain('value="other"');
    const account = rowOf(page, "hub", "TrailLogGroupInAccount");
    expect(account).toContain('data-control="setting"');
    expect(account).toContain("<code>false</code>");
    expect(account).toContain('href="/install/reference/parameters#param-hub-TrailLogGroupName"');
    expect(account).not.toContain("<form");
    expect(page).not.toContain('name="name" value="TrailLogGroupInAccount"');
    const flagOnly = await h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ name: "TrailLogGroupInAccount", before: sha("false"), value: "true" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(flagOnly.status).toBe(422);
    expect(flagOnly.body).toContain(escHtml(PARAMS_FORM_WORDS.param_setting));
    const submit = (where: string) =>
      h.post(
        ALICE,
        PARAMS_DRAFT_ACTION,
        change({ name: "TrailLogGroupName", before: sha(prior), value: "/archive/trail", trail_location: where }),
        AUTHORITY_DRAFT_FORM,
      );
    expect((await submit("untrusted")).status).toBe(422);
    const values = fillDraftForm(row, "install.params", {
      value: "/archive/trail",
      trail_location: location,
      note: "Follow the trail destination.",
    });
    const body = await checkDraft({ ...t, a: t.key }, "install.params", values);
    const changes = body.changes;
    if (!Array.isArray(changes)) throw new Error("no signed changes");
    expect(changes).toHaveLength(location === "local" ? 2 : 1);
    expect(changes[0]).toMatchObject({ name: "TrailLogGroupName", shown: "/archive/trail" });
    if (location === "local") {
      expect(changes[1]).toMatchObject({
        name: "TrailLogGroupInAccount",
        before_sha256: sha("false"),
        shown: "true",
        after_sha256: sha("true"),
      });
    }
    t.L.wait(4 * 24 * 3600 * 1000);
    const folded = await h.deps.authority?.fold();
    const params = folded?.install_records.params.filter((p) => p.stack === "hub");
    expect(params?.find((p) => p.name === "TrailLogGroupInAccount")?.shown).toBe(String(location === "local"));
    expect(params?.find((p) => p.name === "TrailLogGroupName")?.shown).toBe("/archive/trail");
    const updated = (await h.get(VIEWER, "/install/reference/parameters")).body;
    const locationRow = rowOf(updated, "hub", "TrailLogGroupInAccount");
    expect(locationRow).toContain(`<code>${String(location === "local")}</code>`);
    expect(locationRow).not.toContain("<form");
  });

  // Genesis's snapshot may hold a value longer than a record shows in clear; the warrant then names the value before
  // by its hash alone, so the change still describes, on the review and on the signer.
  it("drafts a change to a value in force longer than a record shows, naming the value before by its hash", async () => {
    const long = `/aws/cloudtrail/${"a".repeat(230)}`;
    const t = await setup([{ stack: "hub", name: "TrailLogGroupName", value_sha256: sha(long), shown: long }]);
    const res = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ name: "TrailLogGroupName", before: sha(long), value: "/aws/cloudtrail/org" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    expect(link.facts.before).toEqual([null]);
    const w = describeWarrant(link.body, link.facts);
    if (!w.ok) throw new Error(w.reason);
    const before = w.warrant.rows.find((r) => r.label === "Setting 1: value before");
    expect(before?.value).not.toContain(long);
    expect(res.body).toContain(escHtml(`Setting 1: value before: ${before?.value}.`));
    expect(res.body).toContain(escHtml("Setting 1: value after: /aws/cloudtrail/org."));
  });

  it("says OwnerEmail's old address is mailed, in the review and the signer's rows", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ name: "OwnerEmail", before: sha("owner@example.com"), value: "new@example.com" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    expect(res.body).toContain(escHtml(PARAMS_WORDS.owner_mail));
    const w = describeWarrant(linkOf(res.body).body, linkOf(res.body).facts);
    expect(w.ok && w.warrant.rows.some((r) => r.value === PARAMS_WORDS.owner_mail)).toBe(true);
  });

  it("refuses a stale before, a fixed parameter, one set from a setting, a bad value, no change and missing hours", async () => {
    const t = await setup();
    const cases: [Record<string, string>, keyof typeof PARAMS_FORM_WORDS][] = [
      [change({ before: sha("someone@example.com") }), "param_stale"],
      [change({ stack: "hub", name: "GenesisCommitment", before: sha(""), value: "f".repeat(64) }), "param_fixed"],
      [change({ name: "ProxiedRegions", before: sha(""), value: "all" }), "param_setting"],
      [change({ name: "InstallId", before: sha("") }), "param_unknown"],
      [change({ value: "a‮b" }), "bad_value"],
      [change({ value: "x".repeat(201) }), "bad_value"],
      [change({ value: "ops@example.com" }), "no_change"],
      [change({ stack: "gate", name: "GateBootstrap", before: sha(""), value: "yes" }), "param_unavailable"],
      [change({ hours: "4" }), "param_expires"],
    ];
    for (const [form, refusal] of cases) {
      const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, form, AUTHORITY_DRAFT_FORM);
      expect([res.status, res.body.includes(escHtml(PARAMS_FORM_WORDS[refusal]))], refusal).toEqual([422, true]);
    }
    const { value: _v, ...noValue } = change();
    const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, noValue, AUTHORITY_DRAFT_FORM);
    expect([res.status, res.body.includes(escHtml(PARAMS_FORM_WORDS.bad_form))]).toEqual([422, true]);
  });

  // The owner address moves only by a root change that waits 24 hours, is never emptied, and the
  // notice address is never the owner address.
  it("says a move of the owner address waits 24 hours, in the row, the review and the signer's rows", async () => {
    const t = await setup();
    const row = withGroup((await t.h.get(ALICE, "/install/reference/parameters")).body, "hub", "OwnerEmail");
    expect(row).toContain(escHtml(PARAMS_WORDS.long_root));
    expect(row).toContain("It waits 24 hours after the last approval.");
    expect(PARAMS_WORDS.owner_mail).toContain("while it waits");
    const res = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ name: "OwnerEmail", before: sha("owner@example.com"), value: "new@example.com" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    expect(link.facts.class).toBe("root");
    const w = describeWarrant(link.body, link.facts);
    if (!w.ok) throw new Error(w.reason);
    expect(w.warrant.lock_line).toContain("24 hours");
    expect(res.body).toContain(escHtml(w.warrant.lock_line));
  });

  it("Alerts calls the owner address fixed and points to Install › Parameters", async () => {
    const { ALERTS_WORDS, CHANNEL_FORM_WORDS } = await import("../words/alerts.js");
    for (const text of [CHANNEL_FORM_WORDS.owner_fixed, ALERTS_WORDS.owner_value]) {
      expect(text).toMatch(/fixed here/i);
      expect(text).toContain("Install › Parameters");
      expect(text).toContain("24 hours");
      expect(text).not.toMatch(/new install of the ledger|starting approvals over/);
    }
  });

  it("refuses an empty owner address and a notice address that is the owner address", async () => {
    const t = await setup();
    const cases: [Record<string, string>, keyof typeof PARAMS_FORM_WORDS][] = [
      [change({ name: "OwnerEmail", before: sha("owner@example.com"), value: "" }), "param_owner_required"],
      [change({ name: "NoticeEmail", before: sha(""), value: "owner@example.com" }), "param_notice_is_owner"],
      [change({ name: "NoticeEmail", before: sha(""), value: "Owner@Example.com" }), "param_notice_is_owner"],
    ];
    for (const [form, refusal] of cases) {
      const res = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, form, AUTHORITY_DRAFT_FORM);
      expect([res.status, res.body.includes(escHtml(PARAMS_FORM_WORDS[refusal]))], refusal).toEqual([422, true]);
    }
    const ok = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      change({ name: "NoticeEmail", before: sha(""), value: "notices@example.com" }),
      AUTHORITY_DRAFT_FORM,
    );
    expect(ok.status).toBe(200);
  });

  it("refuses both draft routes for a base parameter", async () => {
    const t = await setup();
    const body = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    const before = rowOf(body, "base", "InstallerPrincipals");
    expect(before).toContain(escHtml(PARAMS_WORDS.admin_applies));
    expect(before).not.toContain("<form");
    const ops = "arn:aws:iam::111122223333:role/Ops";
    const raw = await t.h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      {
        class: "root",
        fields: JSON.stringify({
          release_sha256: RELEASE,
          changes: [
            {
              stack: "base",
              name: "InstallerPrincipals",
              before_sha256: sha(""),
              after_sha256: sha(ops),
              shown: ops,
              effect: "widens",
            },
          ],
          expires: null,
        }),
        note: "Test.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(raw.status).toBe(422);
    expect(raw.body).toContain("This decision is drafted from its own page");
    expect(
      (
        await t.h.post(
          ALICE,
          PARAMS_DRAFT_ACTION,
          change({ stack: "base", name: "InstallerPrincipals", before: sha(""), value: ops }),
          AUTHORITY_DRAFT_FORM,
        )
      ).status,
    ).toBe(422);
  });

  it("offers no parameter change while the ledger read is degraded", async () => {
    const { h } = await setup();
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("missing authority");
    const state = await authority.fold();
    h.deps.authority = { ...authority, fold: async () => ({ ...state, degraded: "unread" }) };
    const page = await h.get(ALICE, "/install/reference/parameters");
    expect(page.body).toContain(escHtml(PARAMS_WORDS.ledger_unread));
    expect(page.body).not.toContain(`action="${PARAMS_DRAFT_ACTION}"`);
    expect((await h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM)).status).toBe(422);
  });

  it("requires inventory evidence of the stack on both the page and the draft", async () => {
    const t = await setup();
    for (const inventory of [
      null,
      { ...stacks, rows: stacks.rows.filter((r) => r.part !== "hub") },
      { ...stacks, rows: stacks.rows.map((r) => ({ ...r, state: "not_read" })) },
    ]) {
      t.h.deps.footprint = async () => inventory;
      const page = await t.h.get(ALICE, "/install/reference/parameters");
      expect(rowOf(page.body, "hub", "PagerEndpoint")).not.toContain("<form");
      const draft = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM);
      expect(draft.status).toBe(422);
      expect(draft.body).toContain(PARAMS_FORM_WORDS.param_unavailable);
    }
  });

  it("keeps Install open and refuses a draft when parameter stacks are not read", async () => {
    const { h } = await setup();
    h.deps.hubParameterStack = () => Promise.reject(new Error("Denied"));
    const before = await h.deps.authority?.fold();
    const page = await h.get(ALICE, "/install/reference/parameters");
    expect(page.status).toBe(200);
    expect(page.body).toContain("Parameter changes stay paused");
    expect(rowOf(page.body, "hub", "PagerEndpoint")).not.toContain("<form");
    const issue = vi.spyOn(h.deps.intents, "issue");
    const draft = await h.post(ALICE, PARAMS_DRAFT_ACTION, change(), AUTHORITY_DRAFT_FORM);
    expect(draft.status).toBe(422);
    expect(draft.body).toContain(PARAMS_FORM_WORDS.param_unavailable);
    expect(issue.mock.calls.map(([, form]) => form)).toEqual([AUTHORITY_DRAFT_FORM, SIGN_OUT_FORM]);
    expect(await h.deps.authority?.fold()).toEqual(before);
  });

  it("reads params.json by the hashes release.txt gives, and nothing that does not hash", async () => {
    const { fixtureObjects, FIXTURE_PARAMS_SHA } = await import("../../authority/__fixtures__/trust-release.js");
    const { store, release } = fixtureObjects();
    const m = await readParamsOf(store, release.release_sha256);
    expect([...(m?.templates.get("wardensec-hub.yaml")?.keys() ?? [])]).toEqual(["AlertEmail", "ScanHours"]);
    store.put(`sha256/${FIXTURE_PARAMS_SHA}`, new Uint8Array(Buffer.from("{}\n")));
    expect(await readParamsOf(store, release.release_sha256)).toBeNull();
    expect(await readParamsOf(store, "c".repeat(64))).toBeNull();
  });

  it("reads params.json from a stocked release.txt whose file set this build does not list", async () => {
    const { fixtureObjects } = await import("../../authority/__fixtures__/trust-release.js");
    const { store, release } = fixtureObjects();
    const text = Buffer.from(release.text)
      .toString("latin1")
      .replace(/(\nfile [^\n]*)(\ncanon )/, `$1\nfile zz-later.json sha256:${"1".repeat(64)} 10$2`);
    const later = new Uint8Array(Buffer.from(text, "latin1"));
    store.put(`sha256/${sha256Of(later)}`, later);
    const m = await readParamsOf(store, sha256Of(later));
    expect([...(m?.templates.get("wardensec-hub.yaml")?.keys() ?? [])]).toEqual(["AlertEmail", "ScanHours"]);
  });
});

describe("Install › Parameters, by what the install has made", () => {
  it("ERR-X18 reloads the stack read and keeps the full commitment copyable", async () => {
    const commitment = "1".repeat(64);
    const t = await setup();
    const authority = t.h.deps.authority;
    if (authority === undefined) throw new Error("no authority");
    const state = await authority.fold();
    const params = [
      ...state.install_records.params,
      {
        stack: "hub" as const,
        name: "GenesisCommitment",
        value_sha256: sha(commitment),
        shown: commitment,
        by: null,
        until_ms: null,
      },
    ];
    t.h.deps.authority = {
      ...authority,
      fold: () => Promise.resolve({ ...state, install_records: { ...state.install_records, params } }),
    };
    t.h.deps.footprint = () => Promise.reject(new Error("inventory unavailable"));
    const refused = await t.h.get(ALICE, "/install/reference/parameters");
    const html = refused.body.slice(refused.body.indexOf('id="parameters"'), refused.body.indexOf('id="uninstall"'));
    expect(html).toContain(escHtml(PARAMS_WORDS.inventory_unread));
    expect(html).not.toContain("<th>Change</th>");
    const row = rowOf(html, "hub", "GenesisCommitment");
    expect(row).toContain(`<code title="${commitment}">${commitment.slice(0, 12)}</code>`);
    expect(row).toContain(
      `<input type="text" readonly tabindex="-1" aria-hidden="true" class="sr-only" id="${paramAnchor("hub", "GenesisCommitment")}-copy" value="${commitment}">`,
    );
    expect(row).toContain("data-copy-from");
    expect(row).not.toContain('type="hidden"');
    t.h.deps.footprint = () => Promise.resolve(stacks);
    const retried = await t.h.get(ALICE, "/install/reference/parameters");
    expect(retried.body).not.toContain(escHtml(PARAMS_WORDS.inventory_unread));
    expect(retried.body).toContain("<th>Change</th>");
  });

  it("puts the parameters of a stack that is not installed apart, saying so, and keeps the others in groups", async () => {
    const t = await setup();
    const state = await t.h.deps.authority?.fold();
    const manifest = await t.h.deps.authority?.paramsManifest?.(RELEASE);
    if (state === undefined || manifest === undefined || manifest === null) throw new Error("no fold");
    const html = paramsHtml({
      state,
      manifest,
      release: RELEASE,
      intent: null,
      installed: new Set(["hub", "base", "gate", "edge"]),
      writableStacks: new Set(["hub", "base", "gate", "edge"]),
    });
    const apart = html.slice(html.indexOf("data-not-installed"));
    // cluster.* is a stack this install has not made: not "kept at its installed value", but not installed.
    expect(apart).toContain('data-param="cluster.FootprintSize"');
    expect(apart).toContain(escHtml(PARAMS_WORDS.not_installed));
    expect(html.slice(0, html.indexOf("data-not-installed"))).not.toContain('data-param="cluster.FootprintSize"');
    expect(html.slice(0, html.indexOf("data-not-installed"))).toContain('data-param="hub.PagerEndpoint"');
    // Each group says once what a change does and how long it waits; no row repeats it.
    const sentence = escHtml(PARAMS_WORDS.group_head(`${PARAMS_WORDS.effects.widens}: ${PARAMS_WORDS.long_root}.`));
    expect(html).toContain(sentence.slice(0, sentence.indexOf("It waits") - 1));
    expect(html.split("It waits 72 hours").length).toBeLessThan(html.split("<tr ").length);
    // A fixed parameter is grouped under why it cannot change, and has no Change cell.
    expect(rowOf(html, "hub", "GenesisCommitment")).not.toContain("It waits");
    // When it is not known which stacks exist, every row is drawn as before and none is called not installed.
    expect(paramsHtml({ state, manifest, release: RELEASE, intent: null })).not.toContain("data-not-installed");
  });

  it("says what a long value is, and breaks an ARN at its separators", async () => {
    const t = await setup([
      {
        stack: "hub",
        name: "TrailLogGroupName",
        value_sha256: sha("arn:aws:iam::123456789012:role/wardensec-node"),
        shown: "arn:aws:iam::123456789012:role/wardensec-node",
      },
    ]);
    const body = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    expect(rowOf(body, "hub", "TrailLogGroupName")).toContain(
      "arn:<wbr>aws:<wbr>iam:<wbr>:<wbr>123456789012:<wbr>role/<wbr>wardensec-node",
    );
    expect(PARAMS_WORDS.notes.GateZipVersion).toContain("not a release number");
    expect(PARAMS_WORDS.notes.StateRetentionDays).toContain("The release default is 400");
  });
});

describe("Install › Parameters, read at a glance", () => {
  it("says once that unchanged rows keep the first signature's value, never row by row", async () => {
    const t = await setup();
    t.h.deps.config.installedScanner = true;
    const body = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    const fold = body.slice(body.indexOf('<details class="fold param-all">'));
    expect(fold.split(escHtml(PARAMS_WORDS.genesis))).toHaveLength(2);
    expect(fold.indexOf(escHtml(PARAMS_WORDS.genesis))).toBeLessThan(fold.indexOf('data-param="'));
    const row = rowOf(fold, "hub", "PagerEndpoint");
    expect(row).toContain('<td data-label="Value"><code>ops@example.com</code></td>');
    expect(row).not.toContain('class="muted"></span>');
    const full = (await (await setup()).h.get(ALICE, "/install/reference/parameters")).body;
    expect(full.split(escHtml(PARAMS_WORDS.genesis))).toHaveLength(2);
  });

  it("shows every digest value short with title and a copyable sr-only input, including hash-only rows", async () => {
    const digest = "2".repeat(64);
    const hiddenHash = sha("hidden-trail-group");
    const t = await setup([
      { stack: "hub", name: "TrailLogGroupName", value_sha256: sha(digest), shown: digest },
      { stack: "hub", name: "NoticeEmail", value_sha256: hiddenHash, shown: "" },
    ]);
    const state = await t.h.deps.authority?.fold();
    expect(state?.install_records.params.find((p) => p.stack === "hub" && p.name === "NoticeEmail")?.shown).toBeNull();
    const body = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    const valueCell = (name: string) => {
      const row = rowOf(body, "hub", name);
      const cells = [...row.matchAll(/<td data-label="Value">([\s\S]*?)<\/td>/g)];
      expect(cells, name).toHaveLength(1);
      return cells[0]?.[1] ?? "";
    };
    const clearValueCell = valueCell("TrailLogGroupName");
    const clearScripted = clearValueCell.replace(/<noscript>[\s\S]*?<\/noscript>/g, "");
    expect(clearValueCell).toContain(`<code title="${digest}">${digest.slice(0, 12)}</code>`);
    expect(clearValueCell).toContain(
      `<input type="text" readonly tabindex="-1" aria-hidden="true" class="sr-only" id="${paramAnchor("hub", "TrailLogGroupName")}-copy" value="${digest}">`,
    );
    expect(clearValueCell).toContain(`data-copy-from="${paramAnchor("hub", "TrailLogGroupName")}-copy"`);
    expect(clearScripted).not.toContain(`<code>${digest}</code>`);
    expect(clearValueCell).toContain(`<noscript> <code>${digest}</code></noscript>`);
    expect(screenText(clearValueCell)).toContain(digest);
    expect(clearValueCell).not.toContain('type="hidden"');
    const hashOnlyValueCell = valueCell("NoticeEmail");
    const hashOnlyScripted = hashOnlyValueCell.replace(/<noscript>[\s\S]*?<\/noscript>/g, "");
    expect(hashOnlyValueCell).toContain(escHtml(PARAMS_WORDS.not_shown));
    expect(hashOnlyValueCell).toContain(`<code title="${hiddenHash}">${hiddenHash.slice(0, 12)}</code>`);
    expect(hashOnlyValueCell).toContain(
      `<input type="text" readonly tabindex="-1" aria-hidden="true" class="sr-only" id="${paramAnchor("hub", "NoticeEmail")}-copy" value="${hiddenHash}">`,
    );
    expect(hashOnlyValueCell).toContain(`data-copy-from="${paramAnchor("hub", "NoticeEmail")}-copy"`);
    expect(hashOnlyScripted).not.toContain(`<code>${hiddenHash}</code>`);
    expect(hashOnlyValueCell).toContain(`<noscript> <code>${hiddenHash}</code></noscript>`);
    expect(screenText(hashOnlyValueCell)).toContain(hiddenHash);
    expect(hashOnlyValueCell).not.toContain(`<span class="mono">${hiddenHash.slice(0, 12)}</span>`);
    expect(hashOnlyValueCell).not.toContain('type="hidden"');
    expect(dumpViolations(body)).toEqual([]);
  });

  it("says when the console switch takes effect before how to sign one, using the signed solo lock", async () => {
    const t = await setup();
    const row = rowOf((await t.h.get(ALICE, "/install/reference/parameters")).body, "edge", "EdgeEnabled");
    const when = row.indexOf('<p class="param-when">Takes effect ');
    const how = row.indexOf('<details class="param-how">');
    expect(when).toBeGreaterThan(-1);
    expect(how).toBeGreaterThan(when);
    expect(row.slice(when, how)).toMatch(/after the last approval|once the last approval is in/);
    expect(row.slice(when, how)).toContain("listener rules");
    expect(row.slice(when, how)).not.toContain("warden edge stop");
    expect(row.slice(how)).toContain(escHtml(PARAMS_WORDS.admin_switch.split("\n")[0] ?? ""));
    t.L.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.solo_locks", op: "set", subject: "quiet", value: 7_200 },
        effect: { class: "restraint", before_sha256: valueSha256({}), after_sha256: valueSha256({ quiet: 7_200 }) },
        reason: "Longer quiet lock.",
      },
      { key: t.key, link: "anchor" },
    );
    const lengthened = rowOf((await t.h.get(ALICE, "/install/reference/parameters")).body, "edge", "EdgeEnabled");
    expect(lengthened).toContain('<p class="param-when">Takes effect 2 hours after the last approval');
  });

  it("never nests disclosures on the compact parameters page when EdgeEnabled is unchanged or absent", async () => {
    const t = await setup();
    t.h.deps.config.installedScanner = true;
    for (const user of [VIEWER, ALICE]) {
      const unchanged = (await t.h.get(user, "/install/reference/parameters")).body;
      expect(dumpViolations(unchanged), `${user} unchanged`).toEqual([]);
      const edgeRow = rowOf(unchanged, "edge", "EdgeEnabled");
      expect(edgeRow).toContain('<p class="param-when">');
      expect(edgeRow).toContain(escHtml(PARAMS_WORDS.admin_switch.split("\n")[0] ?? ""));
      expect(edgeRow).not.toContain("<details");
    }
    t.h.deps.footprint = async () => ({ ...stacks, rows: stacks.rows.filter((r) => r.part !== "edge") });
    for (const user of [VIEWER, ALICE]) {
      const absent = (await t.h.get(user, "/install/reference/parameters")).body;
      expect(dumpViolations(absent), `${user} absent`).toEqual([]);
      const absentSection = absent.slice(absent.indexOf("data-not-installed"));
      const edgeRow = rowOf(absentSection, "edge", "EdgeEnabled");
      expect(edgeRow).toContain('<p class="param-when">');
      expect(edgeRow).toContain(escHtml(PARAMS_WORDS.admin_switch.split("\n")[0] ?? ""));
      expect(edgeRow).not.toContain("<details");
    }
  });

  it("credits the first signature for ReconEnabled only at genesis, never after lapse or with a missing decision", async () => {
    const t = await setup([{ stack: "hub", name: "ReconEnabled", value_sha256: sha("no"), shown: "no" }]);
    const genesisFold = await t.h.deps.authority?.fold();
    if (genesisFold === undefined || genesisFold.install?.genesis_lm === undefined) throw new Error("no genesis");
    const genesisDay = dateTimeWords(genesisFold.install.genesis_lm);
    // Settings opens as an index, so this is read on its section page.
    const genesisBody = (await t.h.get(ALICE, "/settings?tab=watching")).body;
    expect(genesisBody).toContain(
      `<p class="setting-value">No, signed at the first signature by AB on ${genesisDay}.</p>`,
    );
    expect(genesisBody).not.toContain("Signed value: no.");

    // Advance past genesis so the signed change has its own timestamp, then apply an expiring change.
    t.L.wait(2 * 3600 * 1000);
    const lapseMs = t.L.t + 5 * 24 * 3600 * 1000;
    const record = t.L.put(
      "install.params",
      K1,
      {
        release_sha256: RELEASE,
        changes: [
          {
            stack: "hub",
            name: "ReconEnabled",
            before_sha256: sha("no"),
            after_sha256: sha("yes"),
            shown: "yes",
            effect: "widens",
          },
        ],
        expires: iso(lapseMs),
      },
      { key: t.key },
    );
    t.L.wait(2 * 24 * 3600 * 1000);
    t.h.clock.now = new Date(t.L.t);
    const signedFold = await t.h.deps.authority?.fold();
    const decision = signedFold?.decisions.find((d) => d.body_sha256 === record.body_sha256);
    if (signedFold === undefined || decision === undefined) throw new Error("no applied decision");
    const signedDay = dateTimeWords(decision.lm);
    expect(signedDay).not.toBe(genesisDay);
    const signedBody = (await t.h.get(ALICE, "/settings?tab=watching")).body;
    expect(signedBody).toContain(
      `<p class="setting-value">Yes, signed in record ${record.body_sha256.slice(0, 12)} by AB on ${signedDay}.</p>`,
    );

    // When the decision for `by` is missing from state.decisions, say unavailable and never credit the founder.
    const authority = t.h.deps.authority as AuthorityConsoleDeps;
    t.h.deps.authority = {
      ...authority,
      fold: () =>
        Promise.resolve({
          ...signedFold,
          decisions: signedFold.decisions.filter((d) => d.body_sha256 !== record.body_sha256),
        }),
    };
    const missingBody = (await t.h.get(ALICE, "/settings?tab=watching")).body;
    expect(missingBody).toContain(
      `<p class="setting-value" aria-describedby="read-guidance-ledger">Yes, signed in record ${record.body_sha256.slice(0, 12)}; signer and signing time unavailable. The signature details are unconfirmed. Check the signed record.</p>`,
    );
    expect(missingBody).not.toContain(`signed in record ${record.body_sha256.slice(0, 12)} by AB`);
    expect(missingBody).not.toContain(genesisDay);

    // Once the expiring change lapses, it returns to its earlier value with the fold's lapse time, never as genesis.
    t.h.deps.authority = authority;
    t.L.wait(4 * 24 * 3600 * 1000);
    t.h.clock.now = new Date(t.L.t);
    const lapsedBody = (await t.h.get(ALICE, "/settings?tab=watching")).body;
    expect(lapsedBody).toContain(
      `<p class="setting-value">No, returned to its earlier value when the change lapsed on ${dateTimeWords(lapseMs)}.</p>`,
    );
    expect(lapsedBody).not.toContain("signed at the first signature");
    expect(lapsedBody).not.toContain(`by AB on ${genesisDay}`);
  });

  it("says ReconEnabled is signed by its hash only when genesis signs it without clear text, matching Parameters", async () => {
    const t = await setup([{ stack: "hub", name: "ReconEnabled", value_sha256: sha("yes"), shown: "" }]);
    const genesisFold = await t.h.deps.authority?.fold();
    if (genesisFold === undefined || genesisFold.install?.genesis_lm === undefined) throw new Error("no genesis");
    const genesisDay = dateTimeWords(genesisFold.install.genesis_lm);
    const settingsBody = (await t.h.get(ALICE, "/settings?tab=watching")).body;
    expect(settingsBody).toContain(
      `<p class="setting-value">Signed by its hash only at the first signature by AB on ${genesisDay}.</p>`,
    );
    expect(settingsBody).not.toContain("No choice is signed");
    const installBody = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    expect(rowOf(installBody, "hub", "ReconEnabled")).toContain(escHtml(PARAMS_WORDS.not_shown));

    // With no ReconEnabled parameter signed at all, Settings still says no choice is signed.
    const unsigned = await setup();
    expect((await unsigned.h.get(ALICE, "/settings?tab=watching")).body).toContain(
      '<p class="setting-value">No choice is signed: it keeps the value it was installed with.</p>',
    );
  });

  it("uses the effective key floor for parameter and setting waits when a second keeper sits below it", async () => {
    const t = await setup();
    const base = await t.h.deps.authority?.fold();
    const authority = t.h.deps.authority as AuthorityConsoleDeps;
    if (base === undefined) throw new Error("no fold");
    const k1 = base.roster.keepers[0];
    const c1 = k1?.credentials[0];
    if (k1 === undefined || c1 === undefined) throw new Error("no founder");
    const k2Key = newKey(keeperId(2), true);
    const raised = {
      ...base,
      policy: { ...base.policy, "assurance.key_floor.authority": "device_bound" },
      roster: {
        ...base.roster,
        keepers: [
          k1,
          {
            ...k1,
            keeper_id: keeperId(2),
            email_hmac: "c".repeat(64),
            display: "BC",
            credentials: [
              {
                ...c1,
                credential_id: k2Key.credential_id,
                spki: k2Key.spki,
                key_class: "synced" as const,
                backup_eligible: true,
                backed_up: true,
              },
            ],
            confirmed_seq: 1,
          },
        ],
      },
    };
    t.h.deps.authority = { ...authority, fold: () => Promise.resolve(raised) };

    const install = (await t.h.get(ALICE, "/install/reference/parameters")).body;
    const edgeRow = rowOf(install, "edge", "EdgeEnabled");
    expect(edgeRow).toContain('<p class="param-when">Takes effect 1 hour after the last approval');
    expect(edgeRow).not.toContain("12 hours after the last approval");

    const deployer = (await t.h.get(ALICE, "/settings/change/allowlists.deployer_principals")).body;
    expect(deployer).toContain("Adding a deployer needs 1 passkey signature. It waits 1 hour");
    expect(deployer).not.toContain("needs 2 passkey signatures");
    expect(deployer).not.toContain("waits 12 hours");
  });
});

describe("Install › Parameters beside Settings › Watching: the network sensor", () => {
  // The hub reads flow logs only from a named bucket: "on" beside an empty bucket reads nothing, which is what Settings
  // says ("The network sensor is off"), so the row says it too.
  const SENSOR_PARAMS = new Uint8Array(
    Buffer.from(
      `${JSON.stringify({
        v: 1,
        widening: [],
        time_boxed: [],
        never_replace: {},
        templates: {
          "wardensec-hub.yaml": {
            FlowLogBucket: entry("keeper", "quiets"),
            FlowLogsSensor: entry("keeper", "quiets"),
          },
        },
      })}\n`,
    ),
  );
  const sensorManifest = (): ParamsManifest => readParamsManifest(manifestJson(SENSOR_PARAMS)) as ParamsManifest;

  async function rowFor(bucket: string, flowLogs?: "on" | "off") {
    const { h } = await setup([
      { stack: "hub", name: "FlowLogsSensor", value_sha256: sha("on"), shown: "on" },
      { stack: "hub", name: "FlowLogBucket", value_sha256: sha(bucket), shown: bucket },
    ]);
    const state = await h.deps.authority?.fold();
    if (state === undefined) throw new Error("no fold");
    const html = paramsHtml({ state, manifest: sensorManifest(), release: RELEASE, intent: null, flowLogs });
    return rowOf(html, "hub", "FlowLogsSensor");
  }

  it("says no flow logs are read when the sensor is on and no bucket is named", async () => {
    const row = await rowFor("");
    expect(row).toContain("<code>on</code>");
    expect(row).toContain(escHtml(PARAMS_WORDS.sensor_no_bucket));
    expect(row).toContain("the network sensor is off");
  });

  it("shows the observed setting beside the signed value", async () => {
    const row = await rowFor("flow-logs-bucket", "off");
    expect(row).toContain("<code>on</code>");
    expect(row).toContain('<p class="warn">Warden&#39;s main stack holds off.</p>');
  });

  it("says once, for every signed parameter, whether the running stack holds what was signed", async () => {
    const { h } = await setup([
      { stack: "hub", name: "FlowLogsSensor", value_sha256: sha("on"), shown: "on" },
      { stack: "hub", name: "FlowLogBucket", value_sha256: sha("flow-logs-bucket"), shown: "flow-logs-bucket" },
    ]);
    const state = await h.deps.authority?.fold();
    if (state === undefined) throw new Error("no fold");
    const page = (live?: ReadonlyMap<string, string>) =>
      paramsHtml({ state, manifest: sensorManifest(), release: RELEASE, intent: null, ...(live ? { live } : {}) });
    const verdict = (html: string) => /<p class="(\w+)" data-live-verdict>([^<]*)<\/p>/.exec(html)?.slice(1) ?? [];
    expect(verdict(page())).toEqual([]);
    // The sensor is derived by the install service from a signed setting, so only the bucket is compared.
    const same = new Map([
      ["hub.FlowLogsSensor", "off"],
      ["hub.FlowLogBucket", "flow-logs-bucket"],
    ]);
    expect(verdict(page(same))).toEqual([
      "muted",
      "Compared with the running stacks: 1 of 1 signed parameters hold what was signed.",
    ]);
    expect(verdict(page(new Map([["hub.FlowLogBucket", "other-bucket"]])))).toEqual([
      "warn",
      escHtml(
        `Compared with the running stacks: 0 of 1 signed parameters hold what was signed. One holds a different value: ${paramLabel("FlowLogBucket")} (hub).`,
      ),
    ]);
    const missing = page(new Map());
    expect(missing).toContain(
      "<summary>1 running value unavailable</summary><p>The stack check did not return these values. Open a parameter to review the signed value.</p>",
    );
    expect(verdict(missing)).toEqual([
      "muted",
      "No signed parameter was compared with its running stack. 1 could not be compared: this console did not read its stack.",
    ]);
  });

  it("compares a parameter present without ParameterValue as empty string and reports its stack read", async () => {
    const { h } = await setup([{ stack: "hub", name: "FlowLogBucket", value_sha256: sha(""), shown: "" }]);
    const state = await h.deps.authority?.fold();
    if (state === undefined) throw new Error("no fold");
    const verdict = (html: string) => /<p class="(\w+)" data-live-verdict>([^<]*)<\/p>/.exec(html)?.slice(1) ?? [];
    const { cloudFormationClient } = await import("../../awslite/svc/cloudformation.js");
    const { serviceOptions, xmlAnswer } = await import("../../testing/__fixtures__/awslite-fake.js");
    const { hubParameterReader, verifiedParameterStacks } = await import("../routes/footprint.js");
    const installId = state.install?.instance_id ?? "";
    const client = cloudFormationClient(
      serviceOptions((req) => {
        const name = new URLSearchParams(Buffer.from(req.body ?? []).toString("utf8")).get("StackName") ?? "";
        if (name === "wardensec-hub") {
          return Promise.resolve(
            xmlAnswer(
              `<DescribeStacksResponse><DescribeStacksResult><Stacks><member>
              <StackId>arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/00000000-0000-4000-8000-000000000001</StackId>
              <StackName>wardensec-hub</StackName>
              <StackStatus>UPDATE_COMPLETE</StackStatus>
              <CreationTime>2026-01-01T00:00:00Z</CreationTime>
              <Parameters>
                <member><ParameterKey>InstallId</ParameterKey><ParameterValue>${installId}</ParameterValue></member>
                <member><ParameterKey>FlowLogBucket</ParameterKey></member>
              </Parameters>
            </member></Stacks></DescribeStacksResult></DescribeStacksResponse>`,
            ),
          );
        }
        return Promise.resolve({
          status: 400,
          headers: { "content-type": "text/xml" },
          body: Buffer.from(
            `<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack with id ${name} does not exist</Message></Error><RequestId>req-1</RequestId></ErrorResponse>`,
          ),
        });
      }),
    );
    const read = await verifiedParameterStacks(
      { deps: { hubParameterStack: hubParameterReader(client, installId, () => 0) } } as never,
      { kind: "none" },
    );
    const html = paramsHtml({ state, manifest: sensorManifest(), release: RELEASE, intent: null, live: read.live });
    expect(verdict(html)).toEqual([
      "muted",
      "Compared with the running stacks: 1 of 1 signed parameters hold what was signed.",
    ]);
  });

  it("passes live stack parameters through installView into the rendered Install parameters page", async () => {
    const t = await setup();
    const state = await t.h.deps.authority?.fold();
    if (state === undefined) throw new Error("no fold");
    const installId = state.install?.instance_id ?? "";
    const { StackDoesNotExist } = await import("../../awslite/query.js");
    const { hubParameterReader } = await import("../routes/footprint.js");
    const mkStack = (stackName: string, extra: readonly { key: string; value: string }[]) => ({
      stackId: `arn:aws:cloudformation:us-east-1:111111111111:stack/${stackName}/fixture`,
      creationTime: new Date(0),
      lastUpdatedTime: null,
      changeSetId: null,
      roleArn: null,
      enableTerminationProtection: false,
      driftStatus: null,
      capabilities: [],
      outputs: [],
      tags: [],
      stackName,
      stackStatus: "UPDATE_COMPLETE",
      parameters: [{ key: "InstallId", value: installId }, ...extra],
    });
    t.h.deps.hubParameterStack = hubParameterReader(
      {
        describeStacks: (name: string) => {
          if (name === "wardensec-hub") {
            return Promise.resolve({
              items: [
                mkStack(name, [
                  { key: "PagerEndpoint", value: "ops@example.com" },
                  { key: "OwnerEmail", value: "drifted@example.com" },
                ]),
              ],
              next: null,
            });
          }
          if (name === "wardensec-cluster") {
            return Promise.resolve({
              items: [mkStack(name, [{ key: "NodeGroupName", value: "wardensec" }])],
              next: null,
            });
          }
          if (name === "wardensec-edge") {
            return Promise.resolve({ items: [mkStack(name, [{ key: "EdgeEnabled", value: "yes" }])], next: null });
          }
          return Promise.reject(
            new StackDoesNotExist("cloudformation", "DescribeStacks", "client", 400, "ValidationError", null),
          );
        },
      },
      installId,
      () => 0,
    );
    const verdict = (html: string) => /<p class="(\w+)" data-live-verdict>([^<]*)<\/p>/.exec(html)?.slice(1) ?? [];
    const expected = [
      "warn",
      escHtml(
        `Compared with the running stacks: 2 of 3 signed parameters hold what was signed. One holds a different value: ${paramLabel("OwnerEmail")} (hub).`,
      ),
    ];
    const refPage = await t.h.get(ALICE, "/install/reference/parameters");
    expect(refPage.status).toBe(200);
    expect(verdict(refPage.body)).toEqual(expected);
    // After the first signature Install opens on health; its Parameters link, outside any fold, is one click to the
    // same comparison.
    const installPage = await t.h.get(ALICE, "/install");
    expect(installPage.status).toBe(200);
    const main = installPage.body.slice(installPage.body.indexOf("<main"), installPage.body.indexOf("</main>"));
    const pages = /<nav class="install-pages"[^>]*>([\s\S]*?)<\/nav>/.exec(
      main.replace(/<details\b[\s\S]*?<\/details>/g, ""),
    );
    const href = /<a href="([^"]+)">Parameters<\/a>/.exec(pages?.[1] ?? "")?.[1];
    expect(href).toBe("/install/reference/parameters");
    const followed = await t.h.get(ALICE, href ?? "");
    expect(verdict(followed.body)).toEqual(expected);
    expect(verdict(installPage.body)).toEqual([]);
  });

  it("says nothing more when a bucket is named", async () => {
    const row = await rowFor("flow-logs-bucket");
    expect(row).toContain("<code>on</code>");
    expect(row).not.toContain("reads no flow logs");
  });
});

it.each([
  ["no", "yes"],
  ["yes", "no"],
])("drafts management-read consent %s to %s on the ordinary console", async (before, after) => {
  const t = await setup([{ stack: "hub", name: "ReconEnabled", value_sha256: sha(before), shown: before }]);
  expect(rowOf((await t.h.get(ALICE, "/install/reference/parameters")).body, "hub", "ReconEnabled")).toContain(
    "Selected management reads",
  );
  const form = { name: "ReconEnabled", before: sha(before), value: after };
  const response = await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change(form), AUTHORITY_DRAFT_FORM);
  expect(response.status).toBe(200);
  expect(JSON.parse(linkOf(response.body).body).changes).toEqual([
    {
      stack: "hub",
      name: "ReconEnabled",
      before_sha256: sha(before),
      after_sha256: sha(after),
      shown: after,
      effect: "widens",
    },
  ]);
  expect(
    (await t.h.post(ALICE, PARAMS_DRAFT_ACTION, change({ ...form, value: "true" }), AUTHORITY_DRAFT_FORM)).status,
  ).toBe(422);
});

it.each([
  [undefined, "aws/wardensec-no-trail"],
  ["ecs", "aws/wardensec-no-trail"],
  [undefined, "org-trail-group"],
  ["ecs", "org-trail-group"],
] as const)(
  "omits trail alarm rows on hosting %s with group %s when setup did not install them",
  async (hosting, group) => {
    const { h } = await setup([
      { stack: "hub", name: "TrailLogGroupInAccount", shown: "false", value_sha256: sha("false") },
      { stack: "hub", name: "TrailLogGroupName", shown: group, value_sha256: sha(group) },
    ]);
    if (hosting !== undefined) h.deps.config = { ...h.deps.config, hosting };
    const record = buildTelemetry({ ...baseDraft(), alarms: [], alarms_read_at: null }, { scopeSize: 50 });
    h.deps.healthDetail = async () => ({ runs: [record], self: null });
    const body = (await h.get(VIEWER, "/install")).body;
    for (const alarm of ["unexpected_write", "error_burst"]) {
      expect(body).not.toContain(`data-alarm="${alarm}"`);
    }
    expect(body.match(/Warden was installed without its two trail alarms\./g)).toHaveLength(1);
    expect(body.includes("Setup found no trail log group in this account and Region.")).toBe(
      group === "aws/wardensec-no-trail",
    );
  },
);

it("draws no row of EKS's alone on an ECS install, and every one of them on EKS", async () => {
  const t = await setup();
  const state = await t.h.deps.authority?.fold();
  const manifest = await t.h.deps.authority?.paramsManifest?.(RELEASE);
  if (state === undefined || manifest === undefined || manifest === null) throw new Error("no fold");
  const view = { state, manifest, release: RELEASE, intent: null, installed: new Set(["hub", "base", "gate", "edge"]) };
  const eks = paramsHtml(view);
  const ecs = paramsHtml({ ...view, hosting: "ecs" });
  for (const key of ["cluster.NodeGroupName", "cluster.FootprintSize"]) {
    expect(eks, key).toContain(`data-param="${key}"`);
    expect(ecs, key).not.toContain(`data-param="${key}"`);
  }
  expect(ecs).toContain('data-param="hub.PagerEndpoint"');
  expect(paramRowKeys(view)?.has("cluster.NodeGroupName")).toBe(true);
  expect(paramRowKeys({ ...view, hosting: "ecs" })?.has("cluster.NodeGroupName")).toBe(false);
});

it.each(["false", "true"])(
  "shows the two missing trail alarms once in Install health only for a disabled hub (%s)",
  async (shown) => {
    const name = shown === "false" ? "aws/wardensec-no-trail" : "/aws/cloudtrail/org";
    const { h } = await setup([
      { stack: "hub", name: "TrailLogGroupInAccount", shown, value_sha256: sha(shown) },
      { stack: "hub", name: "TrailLogGroupName", shown: name, value_sha256: sha(name) },
    ]);
    const body = (await h.get(VIEWER, "/install")).body;
    expect(
      body.split(
        "Warden was installed without its two trail alarms. Setup found no trail log group in this account and Region.",
      ).length - 1,
    ).toBe(shown === "false" ? 1 : 0);
  },
);

it.each(["ecs", "eks"] as const)(
  "shows a timed admission read and drafts the signing page change on %s",
  async (hosting) => {
    const bytes = Buffer.from(
      JSON.stringify({
        v: 1,
        widening: [],
        time_boxed: [],
        never_replace: {},
        templates: {
          "wardensec-edge.yaml": {
            ConsoleIngressCidrs: entry("keeper", "widens"),
            SignerIngressCidrs: entry("keeper", "widens"),
          },
        },
      }),
    );
    const previous = "192.0.2.0/24";
    const live = "198.51.100.0/24";
    const selected = "203.0.113.0/24";
    const { L, h, key } = await setup(
      [{ stack: "edge", name: "SignerIngressCidrs", value_sha256: sha(previous), shown: previous }],
      true,
      bytes,
    );
    h.deps.config.hosting = hosting === "ecs" ? hosting : undefined;
    h.deps.hubParameterStack = async () => ({
      retryAt: L.t + 30_000,
      readAt: L.t,
      checks: {
        edge: {
          verified: true,
          params: {
            ConsoleIngressCidrs: "0.0.0.0/0",
            SignerIngressCidrs: live,
            AdministratorAlbSecurityGroupId: hosting === "eks" ? "sg-0123456789abcdef0" : "",
          },
        },
      },
    });
    const page = await h.get(ALICE, "/settings?tab=people");
    const panel = /<section aria-labelledby="console-admission">.*?<\/section>/s.exec(page.body)?.[0] ?? "";
    expect(panel).toContain(live);
    expect(panel).not.toContain(previous);
    expect(panel).toContain("CloudFormation (wardensec-edge)");
    expect(panel).toContain("after the last approval");
    expect(panel.includes('name="name" value="ConsoleIngressCidrs"')).toBe(hosting === "ecs");
    expect((await h.get(ALICE, "/settings?tab=alerts")).body).not.toContain('id="console-admission"');

    const signingStart = panel.indexOf("<summary>Change signing page source ranges</summary>");
    const signingForm = panel.slice(signingStart);
    expect(signingForm).toContain("blocks signers outside them from opening the signing page");
    expect(signingForm).toContain(
      "resets direct CloudFormation edits on wardensec-edge every 15 minutes and whenever a record is written",
    );
    expect(signingForm).toContain("requires two approvers when more than one is active plus a 24-hour wait");
    expect(signingForm).toContain("distinct IPv4 network ranges (no host bits or duplicates)");
    expect(signingForm).not.toContain("Once that approver can sign in, sign the intended ranges in Settings.");
    if (hosting === "ecs") {
      const consoleStart = panel.indexOf("<summary>Change console source ranges</summary>");
      const consoleForm = panel.slice(consoleStart, signingStart);
      expect(consoleForm).toContain("share one load balancer");
      expect(consoleForm).toContain(
        "resets direct CloudFormation edits on wardensec-edge every 15 minutes and whenever a record is written",
      );
      expect(consoleForm).toContain("requires two approvers when more than one is active plus a 24-hour wait");
      expect(consoleForm).toContain("distinct IPv4 network ranges (no host bits or duplicates)");
    }
    const values = fillDraftForm(signingForm, "install.params", {
      value: selected,
      note: "Restrict the signing page.",
    });
    const body = await checkDraft({ L, a: key, h }, "install.params", values);
    expect(body.changes).toEqual([
      {
        stack: "edge",
        name: "SignerIngressCidrs",
        before_sha256: sha(previous),
        after_sha256: sha(selected),
        shown: selected,
        effect: "widens",
      },
    ]);

    // During an upgrade the console is still on the earlier release: the values stay, without a form.
    const authority = h.deps.authority;
    h.deps.authority = { ...authority, release: { ...RUNNING, release_sha256: "9".repeat(64) } } as typeof authority;
    const held = await h.get(ALICE, "/settings?tab=people");
    const heldPanel = /<section aria-labelledby="console-admission">.*?<\/section>/s.exec(held.body)?.[0] ?? "";
    expect(heldPanel).toContain(live);
    expect(heldPanel).toContain(escHtml(PARAMS_FORM_WORDS.console_behind));
    expect(heldPanel).not.toContain("<form");
    h.deps.authority = authority;

    h.deps.hubParameterStack = async () => ({
      retryAt: L.t + 30_000,
      readAt: L.t,
      checks: { edge: { verified: false, failure: "AccessDenied" } },
    });
    const failed = await h.get(ALICE, "/settings?tab=people");
    const failedPanel = /<section aria-labelledby="console-admission">.*?<\/section>/s.exec(failed.body)?.[0] ?? "";
    expect(failedPanel).toContain("Read failed at");
    expect(failedPanel).toContain("denied");
    expect(failedPanel).not.toMatch(/192\.0\.2|198\.51\.100|<form/);
  },
);

it("shows a failed admission read in Settings when CloudFormation throws", async () => {
  const { h } = await setup();
  h.deps.hubParameterStack = () => {
    throw Object.assign(new Error("DescribeStacks denied"), { code: "AccessDenied" });
  };
  const result = await h.get(ALICE, "/settings?tab=people");
  const panel = /<section aria-labelledby="console-admission">.*?<\/section>/s.exec(result.body)?.[0] ?? "";
  expect(result.status).toBe(200);
  expect(panel).toContain("Read failed at");
  expect(panel).toContain("CloudFormation (wardensec-edge)");
  expect(panel).not.toMatch(/open to the internet|0\.0\.0\.0\/0|<form/);
});

it("keeps the confirmed access summary and shows a failed parameter definition read just once", async () => {
  const { h, L } = await setup();
  const authority = h.deps.authority;
  if (!authority) throw new Error("missing authority");
  h.deps.hubParameterStack = () =>
    Promise.resolve({
      retryAt: L.t + 30_000,
      readAt: L.t,
      checks: {
        edge: {
          verified: true,
          params: {
            ConsoleIngressCidrs: "192.0.2.0/24",
            SignerIngressCidrs: "198.51.100.0/24",
            AdministratorAlbSecurityGroupId: "",
          },
        },
      },
    });
  h.deps.authority = {
    ...authority,
    paramsManifest: () => Promise.reject(Object.assign(new Error("opaque"), { name: "AccessDenied" })),
  };
  const result = await h.get(ALICE, "/settings?tab=people");
  const panel = /<section aria-labelledby="console-admission">.*?<\/section>/s.exec(result.body)?.[0] ?? "";
  expect(result.status).toBe(200);
  expect(panel).toContain("198.51.100.0/24");
  expect(panel).toContain("The console role lacks permission. Ask an administrator to check its read permissions.");
  expect(panel).not.toMatch(/<form|opaque/);
  expect(result.body.match(/Install parameter definitions/g)).toHaveLength(1);
});
