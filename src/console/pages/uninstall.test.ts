import { describe, expect, it } from "vitest";
import { HEADER_FIELDS } from "../../authority/kernel/body.js";
import { parseCanonical } from "../../authority/kernel/canon.js";
import type { DecommissionView } from "../../authority/kernel/fold.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { eksRemovalScan, inventory, partialEksRemoval } from "../../footprint/__fixtures__/uninstall.js";
import {
  keptInClusterFacts,
  keptInClusterText,
  stepText,
  uninstallPlan,
  uninstallPlanLines,
  uninstallPreview,
} from "../../footprint/uninstall-plan.js";
import { initialProgress, type Progress } from "../../footprint/uninstall-progress.js";
import { SURVIVOR_SENTENCES } from "../../footprint/uninstall-words.js";
import { stackRows } from "../../install/removal-stack-binding.js";
import { UNINSTALL_STACKS } from "../../install/removal-target.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { escHtml } from "../../render/escape.js";
import { openLedgerWarrant } from "../../signer/__fixtures__/browser.js";
import { fillDraftForm, registerDraftWalk, verifySignedLeaves } from "../../signer/__fixtures__/draft-roundtrip.js";
import { HOUR } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { dumpViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { DAY, K1, Ledger, MIN, newKey, run } from "./__fixtures__/authority.js";
import { keptInClusterHtml, UNINSTALL_COMMAND, type UninstallView, uninstallSections } from "./uninstall.js";

// (inside the install's page, the route redirects): the dry run from the inventory, the Defend holds to undo first, the
// passkey-signed install.decommission under rules, the one command once it is in force, and the progress from
// uninstall/<id>/progress.json.

const REL = "a".repeat(64);
const NOW = Date.UTC(2026, 9, 22, 10, 0, 0);
const read = <T>(value: T) => ({ kind: "read" as const, value });
const unread = { kind: "unread" as const };
const clear = { on: false, live_items: 0 };
const preview = {
  region: "us-east-1",
  targets: Object.fromEntries(
    UNINSTALL_STACKS.map((name) => [
      name,
      name === "wardensec-hub" || name === "wardensec-base"
        ? `arn:aws:cloudformation:us-east-1:111111111111:stack/${name}/00000000-0000-0000-0000-000000000001`
        : null,
    ]),
  ),
  statuses: { "wardensec-hub": "CREATE_COMPLETE", "wardensec-base": "DELETE_FAILED" },
  singleAccount: false,
  issued_ms: NOW - 60_000,
  expires_ms: NOW + 9 * 60_000,
};
const stackTargets = stackRows(preview.targets, preview.region);
const stackDigest = removalStackDigest(stackTargets);
const decom = (status: DecommissionView["status"], o: Partial<DecommissionView> = {}): DecommissionView => ({
  body_sha256: "b".repeat(64),
  seq: 4,
  release_sha256: REL,
  stack_digest: stackDigest,
  stack_targets: stackTargets,
  reason: "retire",
  status,
  from_ms: status === "waiting" ? null : NOW + 3_600_000,
  until_ms: status === "waiting" ? null : NOW + 86_400_000,
  effective_at_ms: null,
  ...o,
});
const view = (o: Partial<UninstallView> = {}): UninstallView => ({
  genesis: read("founded"),
  bootstrapClose: "pending",
  defendNeverEnabled: false,
  installId: "abcd2345",
  inventory: read(inventory()),
  stackPreview: preview,
  defend: read(clear),
  decommissions: read([]),
  release_sha256: REL,
  progress: read(null),
  draft_intent: "intent-1",
  now_ms: NOW,
  approval: { count: 1, wait: 3600 },
  ...o,
});
const html = (o: Partial<UninstallView> = {}): string => `<main><h1>Footprint</h1>${uninstallSections(view(o))}</main>`;

function progress(o: Partial<Progress> = {}): Progress {
  const p = initialProgress(uninstallPlan({ inventory: inventory(), defend: clear }), {
    uninstall_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
    at: "2026-10-22T10:00:00Z",
    decommission: "in_force",
  });
  return { ...p, ...o };
}

function withCommands(html: string): string {
  return html.replace(
    /the command below(.*?)<div class="command-snippet">[\s\S]*?<code class="mono">([^<]+)<\/code> <button type="button" data-copy>Copy<\/button><\/pre>(?:<\/details>)?<\/div>/g,
    "$2$1",
  );
}

describe("the Uninstall sections", () => {
  it("omits only the empty stack handle from the console plan and preserves the terminal inventory", () => {
    const inv = eksRemovalScan();
    const handle = inv.rows.find((r) => r.name === "NothingToCreate");
    if (!handle) throw new Error("missing address handle");
    const other = { ...handle, name: "ServiceReady" };
    const copy = { ...inv, rows: [...inv.rows, other] };
    const page = html({ inventory: read(copy) });
    expect(page).not.toContain("NothingToCreate");
    expect(page).toContain("ServiceReady (AWS::CloudFormation::WaitConditionHandle)");
    expect(uninstallPlanLines(copy, { defend: clear }).join("\n")).toContain("NothingToCreate");
    expect(page).toContain('<pre class="panel-head"><code class="mono">warden footprint --uninstall-plan</code>');
  });

  it("points an install stopped before its first scan to the setup machine", () => {
    const page = html({ inventory: read(null) });
    expect(page).toContain('<code class="mono">warden uninstall</code> <button type="button" data-copy');
    expect(page).toContain("Runs on the setup machine");
    expect(page).not.toContain('action="/authority/install.decommission/draft"');
  });

  it.each([true, false])("shows the scanner stop on the ECS signing card and plan (ECS=%s)", (ecs) => {
    const page = html({ inventory: read(inventory({ ecs })) });
    const line = "Stop the scheduled scanner and any scanner task still running or waiting to start.";
    expect(page.split(line).length - 1).toBe(ecs ? 2 : 0);
  });
  it("shows the same unread places, trail uncertainty and incomplete survivor count as the launcher", () => {
    const inv = partialEksRemoval();
    const page = html({ inventory: read(inv) });
    const lines = uninstallPlanLines(inv, { defend: clear });
    for (const prefix of [
      "Refused: Warden could not read the complete install inventory",
      "Not read in 18 places",
      "wardensec-trail: not read",
      "Run warden footprint --after-uninstall",
    ]) {
      const line = lines.map((l) => l.trim().replace(/^\d+\. /, "")).find((l) => l.startsWith(prefix));
      expect(line).toBeDefined();
      const shown = withCommands(page);
      expect(shown).toContain(escHtml(line ?? ""));
    }
  });

  // A node group EKS did not answer for leaves its instances' owner unread: the refusal names the group and its cluster.
  it("names the node group EKS did not answer for in the refusal, on the console and in the terminal", () => {
    const base = inventory();
    const place = { account: "111111111111", region: "us-east-1" };
    const inv = { ...base, unread: [{ source: "tag" as const, place, node_groups: ["demo-eks/wardensec"] }] };
    const line =
      "Refused: Warden could not read the complete install inventory: EKS did not answer which instances belong to node group wardensec in cluster demo-eks. Nothing below starts until it can.";
    expect(uninstallPlanLines(inv, { defend: clear })).toContain(line);
    expect(html({ inventory: read(inv) })).toContain(escHtml(line));
  });

  it("shows the dry run: every step in order and what stays, with the terminal command that prints the same plan", () => {
    const h = html();
    const plan = uninstallPlan({ inventory: inventory(), defend: clear, stack_targets: preview.targets });
    const items = [...h.matchAll(/<ol class="uninstall-steps">([\s\S]*?)<\/ol>/g)][0]?.[1] ?? "";
    const rows = withCommands(items.replace(/<ul>[\s\S]*?<\/ul>/g, ""));
    expect([...rows.matchAll(/<li>(.*?)<\/li>/g)].map(([, words]) => words)).toEqual(
      plan.steps.map((step) => escHtml(stepText(step))),
    );
    const identityText = items.replaceAll("<wbr>", "");
    for (const step of plan.steps) {
      for (const id of step.kube_objects ?? []) {
        expect(identityText).toContain(`<code class="mono">${escHtml(id)}</code>`);
      }
    }
    expect(h).toMatch(/<h4>What stays<\/h4><ul class="uninstall-stays"><li>/);
    const stays = h.split('<ul class="uninstall-stays">')[1]?.split("</ul>")[0];
    expect(stays).toContain("your account permissions decide who can list the bucket and read its contents");
    for (const name of ["wd-AuthorityBucket", "wd-StateBucket"]) {
      expect(stays).toContain(
        `<li>${name} (S3 bucket) in 111111111111/us-east-1: ${escHtml(SURVIVOR_SENTENCES.object_lock)}`,
      );
    }
    expect(h).toContain("warden footprint --uninstall-plan");
    expect(dumpViolations(h)).toEqual([]);
  });

  it.each([false, true])("shows verified deletion order after signing and preview expiry: %s", (signed) => {
    const foundation =
      "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-release-foundation/00000000-0000-0000-0000-000000000001";
    const stackPreview = { ...preview, targets: { ...preview.targets, "wardensec-release-foundation": foundation } };
    const rows = stackRows(stackPreview.targets, stackPreview.region);
    const page = signed
      ? html({
          stackPreview: { ...stackPreview, expires_ms: NOW - 1 },
          decommissions: read([decom("in_force", { stack_targets: rows, stack_digest: removalStackDigest(rows) })]),
        })
      : html({ stackPreview });
    const steps = page.match(/<ol class="uninstall-steps">([\s\S]*?)<\/ol>/)?.[1] ?? "";
    const names = [...steps.matchAll(/Delete stack (wardensec-[\w-]+)/g)].map(([, name]) => name);
    expect(names.slice(-5)).toEqual([
      "wardensec-boundaries",
      "wardensec-base-sign-in",
      "wardensec-base",
      "wardensec-base-deploy",
      "wardensec-release-foundation",
    ]);
  });

  it("sends the approver to undo Defend's holds first and offers no signature while anything is held or unread", () => {
    const held = html({ defend: read({ on: true, live_items: 3 }) });
    expect(held).toContain("Defend is holding 3 items.");
    expect(held).toContain('href="/defend">Undo everything Defend is holding</a>');
    expect(held).not.toContain("<form");
    const notRead = html({ defend: unread });
    expect(notRead).toContain("could not read what Defend is holding");
    expect(notRead).not.toContain("<form");
  });

  it("copies the full command for each hold in the removal preview", () => {
    for (const acts of [undefined, [{ act12: "123456789abc", action: "hold" }]]) {
      const page = html({ defend: read({ on: true, live_items: 1, ...(acts ? { acts } : {}) }) });
      const blocks = page.match(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g) ?? [];
      const wait = blocks.find((b) => b.includes("warden uninstall --wait</code>"));
      expect(wait).toContain("Danger.");
      expect(wait).toContain("administrator");
      const command = acts ? "warden defend undo --print 123456789abc" : "warden verify --defend";
      const inspect = blocks.find((b) => b.includes(`>${command}</code>`));
      expect(inspect).toContain("wardensec-auditor");
      expect(inspect).not.toContain("analyst");
      expect(inspect).not.toContain("Danger.");
      expect(inspect).toContain("data-copy");
      expect(
        page.replaceAll(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g, ""),
      ).not.toMatch(/\bwarden (?:uninstall|verify --defend|defend undo)/);
      expect(page).not.toContain("<form");
    }
  });

  it("drafts install.decommission for an approver: root class, this release, reason retire, through the passkey signer", () => {
    const h = html();
    expect(h).toContain('<form method="post" action="/authority/install.decommission/draft">');
    expect(h).toContain('name="class" value="root"');
    expect(h).toContain(`2 stacks · SHA-256 ${stackDigest.slice(0, 12)}.`);
    expect(h).toContain("Administrator step · DELETE_FAILED");
    expect(h).toContain("Once removal starts, Warden stops protecting this account and cannot be restarted");
    expect(h).toContain("The lock lasts 1 hour, with notices on every channel");
    const fields = /name="fields" value="([^"]+)"/.exec(h)?.[1]?.replaceAll("&quot;", '"') ?? "";
    const parsed = parseCanonical(fields);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.value).toEqual({
        release_sha256: REL,
        stack_digest: stackDigest,
        stack_targets: stackTargets,
        reason: "retire",
        not_before: "2026-10-22T10:00:00Z",
        expires: "2026-11-05T10:00:00Z",
      });
    }
    expect(html({ draft_intent: null })).not.toContain("<form");
    expect(html({ release_sha256: null })).not.toContain("<form");
  });

  it("follows the decommission: waiting, scheduled, in force with the one command, and another release's", () => {
    const waiting = html({ decommissions: read([decom("waiting")]) });
    expect(waiting).toContain("The lock lasts 1 hour");
    expect(waiting).not.toContain(UNINSTALL_COMMAND);
    expect(html({ decommissions: read([decom("scheduled")]) })).toContain("takes effect at 2026-10-22T11:00:00Z");
    const inForce = html({ decommissions: read([decom("in_force")]) });
    expect(inForce).toContain(
      `<code class="mono">${UNINSTALL_COMMAND}</code> <button type="button" data-copy>Copy</button>`,
    );
    expect(inForce).toContain("sends the ending notice before closing delivery");
    expect(inForce).not.toContain("<form");
    const other = html({ decommissions: read([decom("in_force", { release_sha256: "c".repeat(64) })]) });
    expect(other).toContain("names another release");
    expect(other).not.toContain(UNINSTALL_COMMAND);
    expect(html({ decommissions: read([decom("ended"), decom("waiting")]) })).toContain("The lock lasts 1 hour");
    expect(html({ decommissions: unread })).toContain("could not read the signed record");
  });

  it("draws the progress in words, the report and the proof, and escapes every name", () => {
    const p = progress({ state: "running" });
    const steps = p.steps.map((s, i) =>
      i === 0
        ? { ...s, status: s.by === "keeper" ? ("keeper" as const) : ("done" as const) }
        : i === 1
          ? { ...s, target: "<script>x</script>", quarantined: true }
          : s,
    );
    const h = html({ progress: read({ ...p, steps, report_mailed_at: "2026-10-22T10:05:00Z" }) });
    expect(h).toContain("Running.");
    expect(h).toContain("The final report was mailed at 2026-10-22T10:05:00Z.");
    expect(h).not.toContain("<script>");
    expect(h).toContain("continue in your terminal");
    const done = html({
      progress: read(
        progress({
          state: "done",
          observation: 1,
          proof: { left: 2, stray: 0 },
          steps: p.steps.map((s) => ({ ...s, status: s.status === "keeper" ? "keeper" : "done" })),
        }),
      ),
    });
    expect(done).toContain("Reported by the uninstall command");
    expect(done).toContain("Done: nothing is left beyond what stays.");
    expect(done).toContain("After uninstall: 2 left, every one a survivor uninstall keeps.");
    expect(html({ progress: unread })).toContain("could not read the uninstall's progress");
    expect(html()).toContain("No uninstall has started.");
    expect(dumpViolations(done)).toEqual([]);
  });
});

describe("the route", () => {
  it("states the signed solo wait at uninstall", async () => {
    const h = await harness({ soloLock: 7200 });
    const res = await h.get(ALICE, "/install/reference/uninstall");
    expect(res.body).toContain("2 hours");
    expect(res.body).not.toContain("1-hour lock");
  });
  // `defendOff`: Defend was on and an approver turned it off, so its ledger may still hold something.
  async function harness(o: { soloLock?: number; defendOff?: boolean; unsigned?: boolean } = {}) {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    const s = run(L);
    const state =
      o.soloLock === undefined
        ? s
        : { ...s, policy: { ...s.policy, "assurance.solo_locks": { "install.decommission": o.soloLock } } };
    const defended =
      o.defendOff === true ? { ...state, defend: { on: null, off_by: "f".repeat(64), pending: [] } } : state;
    const folded = o.unsigned === true ? { ...defended, genesis: null } : defended;
    h.deps.authority = {
      fold: () => Promise.resolve(folded),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      release: { version: "v1.4.0", release_sha256: REL, kernel_sha256: "d".repeat(64) },
    };
    h.deps.footprint = () => Promise.resolve(inventory());
    h.deps.uninstall = {
      independentTargets: () => Promise.resolve(preview),
      defendLive: () => Promise.resolve(0),
      progress: () => Promise.resolve(JSON.parse(JSON.stringify(progress()))),
    };
    return h;
  }

  it("submits the whole rendered removal draft, signs it, and folds the submitted bytes", async () => {
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    const notary = createNotary(notaryDeps(L, new Clock(L.t)).deps);
    h.deps.authority = {
      fold: async () => run(L),
      invoke: (p) => notary(p),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      release: { version: "1.0.0", release_sha256: REL, kernel_sha256: "b".repeat(64) },
    };
    h.deps.footprint = async () => inventory();
    const allTargets = { ...preview.targets };
    for (let i = Object.keys(allTargets).length; i < 32; i++) {
      const name = `wardensec-preview-${i}`;
      allTargets[name] =
        `arn:aws:cloudformation:us-east-1:111111111111:stack/${name}/00000000-0000-0000-0000-000000000001`;
    }
    h.deps.uninstall = {
      independentTargets: async () => ({ ...preview, targets: allTargets, singleAccount: true }),
      defendLive: async () => 0,
      progress: async () => null,
    };
    const install = await h.get(ALICE, "/install/reference/uninstall");
    const action = "/authority/install.decommission/draft";
    const submitted = fillDraftForm(install.body, "install.decommission", { note: "Retire this install." });
    const fields = typeof submitted.fields === "string" ? submitted.fields : "";
    expect(JSON.parse(fields).stack_targets).toHaveLength(32);
    const review = await h.post(ALICE, action, submitted);
    expect(review.status).toBe(200);
    const { tab, body } = await openLedgerWarrant(review.body, L.instance, key, L.t + MIN);
    const signedFields = Object.fromEntries(
      Object.entries(JSON.parse(body)).filter(([name]) => !(HEADER_FIELDS as readonly string[]).includes(name)),
    );
    expect(signedFields).toEqual(JSON.parse(fields));
    expect(tab.sections()[0]?.rows.filter(([label]) => /^Removal stack \d+$/.test(label))).toHaveLength(32);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the signed removal record", () => tab.document.submissions.length > 0);
    const posted = tab.document.submissions[0];
    if (!posted) throw new Error("Missing signed removal record");
    expect(JSON.parse(posted.fields.record ?? "").body_c14n).toBe(body);
    expect((await h.post(ALICE, new URL(posted.action).pathname, posted.fields)).status).toBe(200);

    const sheet = tab.root.children.find((element) => element.className === "decision warrant");
    if (sheet === undefined) throw new Error("missing removal signing sheet");
    const signedBody = JSON.parse(JSON.parse(posted.fields.record ?? "").body_c14n);
    verifySignedLeaves(signedBody, sheet);
    registerDraftWalk({ body: signedBody, text: body }, submitted, run(L));

    const placed = run(L, 3 * DAY + 10 * MIN).install_records.decommissions[0];
    expect(placed?.status).toBe("in_force");
    expect(placed?.effective_at_ms).toBe(L.t + HOUR);
    expect(tab.sections()[0]?.rows).toContainEqual([
      "Removal can start",
      new Date(placed?.from_ms ?? 0).toISOString().replace(".000Z", "Z"),
    ]);
    expect(tab.sections()[0]?.rows).toContainEqual([
      "Removal must finish before",
      new Date(placed?.until_ms ?? 0).toISOString().replace(".000Z", "Z"),
    ]);
  });

  // The target changed: the sections are Install's now, and the old address answers 301 there.
  it("redirects /uninstall to the sections on the install's page", async () => {
    const h = await harness();
    const res = await h.get(VIEWER, "/uninstall");
    expect(res.status).toBe(301);
    expect(res.headers.location).toBe("/install#uninstall");
  });

  it("draws the sections one link from Install; only an approver gets the signing form; no raw dumps", async () => {
    const h = await harness();
    // Before the first signature Install draws the sections inline, the inventory before Uninstall.
    const unsigned = (await (await harness({ unsigned: true })).get(ALICE, "/install")).body;
    const inline = unsigned.slice(unsigned.indexOf("<main"));
    expect(inline.indexOf('id="footprint-inventory"')).toBeGreaterThan(-1);
    expect(inline.indexOf('id="footprint-inventory"')).toBeLessThan(inline.indexOf('id="uninstall"'));
    // After it Install opens on health, and Footprint, then Uninstall, are each one link away.
    const install = (await h.get(ALICE, "/install")).body;
    const list = /<nav class="install-pages"[^>]*>[\s\S]*?<\/nav>/.exec(install)?.[0] ?? "";
    expect(list.indexOf('href="/install/reference/footprint"')).toBeGreaterThan(-1);
    expect(list.indexOf('href="/install/reference/footprint"')).toBeLessThan(
      list.indexOf('href="/install/reference/uninstall"'),
    );
    expect((await h.get(ALICE, "/install/reference/footprint")).body).toContain('id="footprint-inventory"');
    const keeper = await h.get(ALICE, "/install/reference/uninstall");
    expect(keeper.status).toBe(200);
    const main = keeper.body.slice(keeper.body.indexOf("<main"));
    expect(main).toContain('action="/authority/install.decommission/draft"');
    expect(main).toContain("Running.");
    expect(main).toContain("Reported by the uninstall command");
    expect(dumpViolations(keeper.body)).toEqual([]);
    const viewer = await h.get(VIEWER, "/install/reference/uninstall");
    expect(viewer.body).toContain('id="uninstall"');
    expect(viewer.body).not.toContain("install.decommission/draft");
  });

  it.each(["done", "proving", "proof_not_read"] as const)(
    "withholds %s while removal steps are pending",
    async (state) => {
      const h = await harness();
      h.deps.uninstall = {
        defendLive: async () => 0,
        progress: async () => progress({ state, proof: state === "done" ? { left: 0, stray: 0 } : null }),
      };
      const page = await h.get(ALICE, "/install/reference/uninstall");
      expect(page.body).toMatch(/could not read the uninstall(&#39;|&#x27;|')s progress/);
      expect(page.body).not.toContain("Every step ran");
      expect(page.body).not.toContain("Done: nothing is left");
    },
  );

  it.each([
    ["absent", false],
    ["absent", true],
    ["confirmed", false],
    ["unread", false],
    ["denied", false],
  ] as const)(
    "checks ledger permission only when Defend may hold items (%s, formerly enabled %s)",
    async (stacks, defendOff) => {
      const h = await harness({ defendOff });
      let reads = 0;
      const denied = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
      h.deps.footprint = async () => eksRemovalScan();
      h.deps.defendDeployment = async () =>
        stacks === "denied"
          ? denied()
          : {
              at_ms: h.clock.now.getTime(),
              since_ms: stacks === "confirmed" ? h.clock.now.getTime() : null,
              stacks,
              record: null,
            };
      h.deps.uninstall = {
        defendLive: () => {
          reads++;
          return denied();
        },
        progress: async () => null,
      };
      const { body, status } = await h.get(ALICE, "/install");
      expect(status).toBe(200);
      const required = defendOff || stacks !== "absent";
      expect(reads).toBe(required ? 1 : 0);
      expect(body.includes("Current Defend holds read failed")).toBe(required);
    },
  );

  it("reports a denied holds read and throttled progress without inventing missing data", async () => {
    const h = await harness({ defendOff: true });
    h.deps.uninstall = {
      defendLive: () => Promise.reject(Object.assign(new Error("hidden detail"), { name: "AccessDenied" })),
      progress: () => Promise.reject(Object.assign(new Error("hidden detail"), { name: "ThrottlingException" })),
    };
    const html = (await h.get(ALICE, "/install/reference/uninstall")).body;
    const holds = html.split('id="uninstall-holds"')[1]?.split("</p>")[0] ?? "";
    const progress = html.split('id="uninstall-progress"')[1]?.split("</p>")[0] ?? "";
    expect(holds).toMatch(/denied|lacks permission/i);
    expect(progress).toMatch(/throttl/i);
    expect(html).not.toMatch(/action ledger is incomplete|returned no usable progress report|hidden detail/);
  });

  it("ERR-X19: says not read when the Defend items, the ledger or the progress cannot be read, never zero", async () => {
    const h = await harness({ defendOff: true });
    h.deps.uninstall = {
      defendLive: () => Promise.reject(new Error("head gone")),
      progress: () => Promise.resolve({ v: 2 }),
    };
    const body = (await h.get(ALICE, "/install/reference/uninstall")).body;
    expect(body).toContain("an unread check is never counted as nothing held");
    expect(body).toContain("could not read what Defend is holding");
    expect(body).toMatch(/could not read the uninstall(&#39;|&#x27;|')s progress/);
    expect(body).not.toContain("install.decommission/draft");
    // A progress read that throws is "not read", never "No uninstall has started." (principle 7).
    h.deps.uninstall = {
      independentTargets: () => Promise.resolve(preview),
      defendLive: () => Promise.resolve(0),
      progress: () => Promise.reject(new Error("throttled")),
    };
    const thrown = (await h.get(ALICE, "/install/reference/uninstall")).body;
    expect(thrown).toMatch(/could not read the uninstall(&#39;|&#x27;|')s progress/);
    expect(thrown).not.toContain("No uninstall has started.");
    expect(thrown).toContain("install.decommission/draft");
    // A reader that answers "none" is the one way to say no uninstall started.
    h.deps.uninstall = { defendLive: () => Promise.resolve(0), progress: () => Promise.resolve(null) };
    expect((await h.get(ALICE, "/install/reference/uninstall")).body).toContain("No uninstall has started.");
    h.deps.uninstall = undefined;
    const none = (await h.get(ALICE, "/install/reference/uninstall")).body;
    expect(none).toContain("could not read what Defend is holding");
  });
});

// What the cluster keeps is one set of facts said twice: the terminal's list with the exact kinds, names and delete
// commands, the console in its own plain words, pointing to that list for the commands.
describe("what the cluster keeps, in a terminal and on the console", () => {
  const inv = inventory();
  const facts = keptInClusterFacts(uninstallPlan({ inventory: inv, defend: clear }), inv);
  const terminal = uninstallPlanLines(inv, { defend: clear });
  const page = html({ inventory: read(inv) });

  it("is the namespace, Role and RoleBinding retire and the wardensec-retire pair, on an EKS install", () => {
    expect(facts.map((f) => f.what)).toEqual(["namespace", "namespaced_grants", "cluster_grants"]);
    expect(facts.flatMap((f) => f.objects.map((o) => `${o.kind} ${o.name}`))).toEqual([
      "Namespace wardensec",
      "Role retire",
      "RoleBinding retire",
      "ClusterRole wardensec-retire",
      "ClusterRoleBinding wardensec-retire",
    ]);
    expect(facts.map((f) => f.commands)).toEqual([
      ["kubectl delete namespace wardensec"],
      ["kubectl -n wardensec delete role/retire rolebinding/retire"],
      [
        "kubectl delete validatingadmissionpolicybinding/wardensec-guard-shared",
        "kubectl delete clusterrolebinding/wardensec-retire clusterrole/wardensec-retire",
      ],
    ]);
  });

  it("is named object by object in both, with the commands only in the terminal's list", () => {
    for (const f of facts) {
      const line = keptInClusterText(f);
      expect(terminal).toContain(line);
      for (const o of f.objects) {
        expect(line, `${o.kind} ${o.name}`).toContain(`${o.kind} ${o.name}`);
        expect(page, `${o.kind} ${o.name}`).toContain(`${o.kind} <code class="mono">${o.name}</code>`);
      }
      for (const c of f.commands) {
        expect(terminal.filter((l) => l.includes(c))).toHaveLength(1);
        expect(page).not.toContain(c);
      }
      expect(page).toContain(`<li>${keptInClusterHtml(f)}</li>`);
    }
    expect(terminal.join("\n")).toContain("the administrator removes cluster access objects by recorded UID");
    expect(page).toContain("the commands the terminal&#39;s list gives");
    // The console's lines are the facts' own, not the terminal's sentences a second time.
    expect(
      uninstallPreview(inv, clear, { keptInCluster: "omit" }).lines.some((l) => /kubectl|Namespace w/.test(l)),
    ).toBe(false);
  });

  it("passes the console's plain-words guards", () => {
    const text = screenText(page);
    expect(remnantViolations(text)).toEqual([]);
    expect(plainViolations(text, { keepers: 2 })).toEqual([]);
    for (const f of [
      ...facts,
      { what: "namespace_unchecked" as const, cluster: "prod", objects: facts[0]?.objects ?? [], commands: ["x"] },
    ]) {
      const one = screenText(`<li>${keptInClusterHtml(f)}</li>`);
      expect(remnantViolations(one)).toEqual([]);
      expect(plainViolations(one, { keepers: 1 })).toEqual([]);
    }
  });

  it("says nothing of a cluster on an ECS install", () => {
    const ecs = inventory({ ecs: true });
    expect(keptInClusterFacts(uninstallPlan({ inventory: ecs, defend: clear }), ecs)).toEqual([]);
    expect(html({ inventory: read(ecs) })).not.toContain("the commands the terminal's list gives");
  });
});

it("keeps every uninstall warning and retry next to its copy control", () => {
  const page = html({ progress: read(progress({ state: "stopped" })) });
  const progressSection = page.split('id="uninstall-progress"')[1] ?? "";
  expect(progressSection).toContain("warden uninstall</code>");
  const dryRun = html({ inventory: read(inventory({ chart: false })) });
  expect(dryRun).toContain("This scan has no live Kubernetes removal evidence.");
  for (const body of [
    page,
    dryRun,
    html({ inventory: read(null) }),
    html({ decommissions: read([decom("in_force")]) }),
  ]) {
    const blocks = body.match(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g) ?? [];
    const removals = blocks.filter((b) => b.includes(">warden uninstall"));
    expect(removals.length).toBeGreaterThan(0);
    for (const b of removals) {
      expect(b).toContain("Danger.");
      expect(b).toContain("administrator");
      expect(b).toContain("data-copy");
    }
    expect(
      body.replaceAll(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g, ""),
    ).not.toContain("warden uninstall");
  }
});

it("labels neither footprint read as destructive and keeps every post-removal check copyable", () => {
  for (const inv of [inventory(), partialEksRemoval()]) {
    const page = html({ inventory: read(inv) });
    const blocks = page.match(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g) ?? [];
    for (const flag of ["--after-uninstall", "--uninstall-plan"]) {
      const block = blocks.find((b) => b.includes(`warden footprint ${flag}</code>`));
      expect(block, flag).toContain("data-copy");
      expect(block, flag).toContain("administrator");
      expect(block, flag).not.toContain("Danger.");
    }
    expect(
      page.replace(/<div class="command-snippet">[\s\S]*?<\/button><\/pre>(?:<\/details>)?<\/div>/g, ""),
    ).not.toContain("warden footprint");
  }
});
