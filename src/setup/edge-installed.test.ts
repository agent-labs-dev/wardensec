import { describe, expect, it, vi } from "vitest";
import { edgeAdminRefusals } from "../../tools/edge-admin-fixture.js";
import { fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { footprintText } from "../cli/footprint-view.js";
import { terminalWidth } from "../cli/terminal.js";
import { invite } from "../console/pages/__fixtures__/authority.js";
import { stayText } from "../footprint/uninstall-plan.js";
import { HeadWorld, startingValues } from "../gate/__fixtures__/head-world.js";
import { verifyStocked } from "../gate/release-load.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { EDGE_LOG_BUCKET, uninstallEstate } from "../install/__fixtures__/uninstall-estate.js";
import { closeCredentialDigest } from "../install/window-close-authority.js";
import { sha256Hex } from "../model/primitives.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { releaseCommand } from "../release/command.js";
import {
  checkOfflineWarrant,
  placeDraftSubmission,
  registerOfflineDraftWalk,
} from "../signer/__fixtures__/draft-roundtrip.js";
import { jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { DAY, hex, keeperId, Ledger, MIN, newKey, RP_ID } from "../testing/authority-ledger.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { answersPath } from "./answers.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { signedEdgeSwitch } from "./edge-switch.js";
import * as uninstall from "./uninstall-entry.js";

function command(ecs: boolean, options: Parameters<typeof uninstallEstate>[0] = {}) {
  const estate = uninstallEstate({ ...options, decommission: false, ...(ecs ? { ecs: {} } : {}) });
  const answers = JSON.stringify({
    v: 3,
    hosting: "ecs",
    region: "us-east-1",
    zone: "wd.example.com",
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
  });
  const io = memoryIo();
  if (ecs) io.write(answersPath("/j"), answers);
  const lines: string[] = [];
  let clock = estate.clock();
  estate.clock = () => clock;
  const deps: SetupDeps = {
    dns: { query: () => Promise.resolve({ rcode: "NXDOMAIN", authoritative: false, values: [] }) },
    loader: estate.loader,
    awsTransport: estate.transport,
    now: estate.clock,
    sleep: (ms) => {
      clock += ms;
      return Promise.resolve();
    },
    env: { AWS_REGION: "us-east-1" },
    exists: () => false,
    isTTY: true,
    prompt: () => ({ ask: async () => "start", close: () => undefined }),
    files: io,
    stdout: (t) => lines.push(t),
    stderr: (t) => lines.push(t),
  };
  return {
    estate,
    io,
    deps,
    lines,
    run: (...args: string[]) => {
      lines.length = 0;
      return setupDispatch(["setup", ...args, "--journal", "/j"], deps);
    },
  };
}

/** An install with a signed console switch. `plan` is what `warden edge stop` and `warden edge start` run. */
async function endpoint(before: "yes" | "no", approvals: "one" | "two" = "one") {
  const w = new HeadWorld();
  w.genesis({
    license: false,
    snapshot: (params) => [
      ...params.filter((row) => (row as Record<string, Json>).stack !== "edge"),
      { stack: "edge", name: "EdgeEnabled", value_sha256: sha256Hex(before), shown: before },
    ],
  });
  const second = approvals === "two" ? newKey(keeperId(2)) : null;
  if (second !== null) {
    const invitation = invite(w.L, w.k, second.keeper);
    w.L.wait(DAY + 10 * MIN);
    const accepted = w.L.enrolling("keeper.accept", second.keeper, Ledger.ref(invitation), [second]);
    w.L.put(
      "keeper.confirm",
      w.k.keeper,
      {
        ...Ledger.ref(accepted),
        spki_sha256: [hex(Buffer.from(second.spki, "base64url"))],
      },
      { key: w.k },
    );
    w.L.wait(3 * DAY + 10 * MIN);
    w.L.put(
      "quorum.set",
      w.k.keeper,
      {
        quorum: { quiet: 2, access: 2, root: 2, defend: 2 },
      },
      { key: w.k },
    );
    w.L.wait(3 * DAY + 10 * MIN);
  }
  const result = await verifyStocked(
    { get: (key) => Promise.resolve(w.release.latest(key)?.body ?? null) },
    w.rel.sha,
    FIXTURE_ROOT_1,
    true,
  );
  if (!result.ok) throw new Error("missing verified endpoint release");
  const verified = result.release;
  const params = w.rel.contents.get("params.json");
  if (params === undefined) throw new Error("missing endpoint parameter manifest");
  const input = () =>
    w.L.input({
      trust: {
        models: [],
        release: { release_sha256: w.rel.sha, kernel_sha256: "b".repeat(64), params_sha256: sha256Hex(params) },
        manifests: new Map([[sha256Hex(params), params]]),
      },
    });
  const account = w.L.account;
  const region = "eu-west-1";
  const values = startingValues("edge", {
    InstallId: w.L.instance,
    Release: verified.text.release,
    SigningHostname: RP_ID,
    EdgeEnabled: before,
    SignerSignedKey: `code/${"a".repeat(64)}`,
    SignerCodeVersion: "pinned-test-version",
  });
  const console = { release: w.rel.sha as string | null };
  const canonOf = (name: string) => verified.text.canon.find((row) => row.name === name)?.sha256 ?? null;
  /** What the live endpoint stack and this machine hold. A case changes what it is about. */
  const held = { template: canonOf("wardensec-edge.yaml"), verified };
  const plan = (to: "yes" | "no", duringUpgrade?: boolean) =>
    signedEdgeSwitch(
      {
        account,
        region,
        now: new Date(w.L.t),
        release: { verified: held.verified, read: (name) => w.rel.contents.get(name) ?? null },
        live: () =>
          Promise.resolve({
            StackId: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-edge/01234567`,
            StackStatus: "CREATE_COMPLETE",
            Parameters: Object.entries(values).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
          }),
        ledger: () =>
          Promise.resolve({
            state: fold(input(), w.L.now()),
            snapshot: { input: input(), now: w.L.now(), aws_answers: 0 },
          }),
        reconcile: () => Promise.resolve(false),
        liveTemplate: () =>
          held.template === null ? Promise.reject(new Error("access denied")) : Promise.resolve(held.template),
        consoleRelease: () =>
          console.release === null ? Promise.reject(new Error("access denied")) : Promise.resolve(console.release),
      },
      to,
      duringUpgrade,
    );
  return { w, second, input, plan, console, held, values, release: verified };
}

type Endpoint = Awaited<ReturnType<typeof endpoint>>;

/** The last line of a draft: how the signed file is sent, and the command that reads the result. */
const submitLine = (to: "yes" | "no", again: string) =>
  `Run \`warden authority submit ${to === "no" ? "--closing " : ""}<signed-file>\`, then run \`${again}\` again.`;

async function checkEndpointSwitch(before: "yes" | "no", to: "yes" | "no", approvals: "one" | "two") {
  const { w, second, input, plan } = await endpoint(before, approvals);
  const draft = await plan(to);
  expect(draft.ok, draft.lines.join("\n")).toBe(true);
  const again = to === "no" ? "warden edge stop" : "warden edge start";
  expect(draft.lines.at(-1)).toBe(submitLine(to, again));
  const href = draft.lines.find((line) => line.includes("/warrant#"));
  if (!href) throw new Error("missing terminal switch warrant");
  const record = await checkOfflineWarrant("install.params", href, w.L.t, w.k, "console.wd.example.test");
  const placed = placeDraftSubmission(w.L, record);
  const accepted = fold(input(), w.L.now());
  expect(accepted.head?.hash).toBe(placed.hash);
  registerOfflineDraftWalk(record, accepted);
  expect(record.body.changes).toMatchObject([{ name: "EdgeEnabled", shown: to }]);
  if (second !== null) {
    const approval = await plan(to);
    expect(approval.ok, approval.lines.join("\n")).toBe(true);
    expect(approval.lines.at(-1)).toBe(submitLine(to, again));
    const link = approval.lines.find((line) => line.includes("/warrant#"));
    if (!link) throw new Error("missing second approver's warrant");
    const signed = await checkOfflineWarrant("approve", link, w.L.t, second, "console.wd.example.test");
    expect(signed.body.ref_body_c14n).toBe(record.text);
    const folded = placeDraftSubmission(w.L, signed);
    const state = fold(input(), w.L.now());
    expect(state.decisions.find(({ body_sha256 }) => body_sha256 === placed.body_sha256)?.counted).toContain(
      second.keeper,
    );
    registerOfflineDraftWalk(signed, state, folded);
  }
}

it.each([
  ["yes", "no", "one"],
  ["no", "yes", "one"],
  ["yes", "no", "two"],
  ["no", "yes", "two"],
] as const)("signs and folds an endpoint switch from %s to %s at the %s-approver threshold", checkEndpointSwitch);

describe("a console switch while an upgrade is not finished", () => {
  const links = (outcome: { lines: readonly string[] }) => outcome.lines.filter((line) => line.includes("/warrant#"));
  const consoles = [
    { what: "runs the earlier release", release: "e".repeat(64) },
    { what: "could not be read", release: null },
  ];

  it.each(consoles)("drafts nothing when the console $what", async ({ release }) => {
    for (const [before, to] of [
      ["yes", "no"],
      ["no", "yes"],
    ] as const) {
      const e = await endpoint(before);
      e.console.release = release;
      const outcome = await e.plan(to);
      expect(outcome).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
      expect(links(outcome)).toEqual([]);
      expect(outcome.lines.join("\n")).toContain("can sign nothing");
      expect(outcome.lines.join("\n")).toContain("Nothing was drafted.");
      expect(outcome.lines.join("\n").includes("--during-upgrade")).toBe(to === "no");
    }
  });

  it.each(consoles)("closes only with --during-upgrade, consequence first, when the console $what", async (c) => {
    const e = await endpoint("yes");
    e.console.release = c.release;
    const outcome = await e.plan("no", true);
    expect(outcome.ok, outcome.lines.join("\n")).toBe(true);
    expect(outcome.lines[0]).toContain("can sign nothing");
    expect(links(outcome)).toHaveLength(1);
    expect(outcome.lines.at(-1)).toBe(submitLine("no", "warden edge stop --during-upgrade"));
  });

  it("never opens the console, not even with the flag", async () => {
    const e = await endpoint("no");
    e.console.release = "e".repeat(64);
    const outcome = await e.plan("yes", true);
    expect(outcome).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(links(outcome)).toEqual([]);
  });

  it("gives the second approver no link either", async () => {
    const e = await endpoint("yes", "two");
    const href = links(await e.plan("no"))[0];
    if (href === undefined) throw new Error("missing the first approver's link");
    const record = await checkOfflineWarrant("install.params", href, e.w.L.t, e.w.k, "console.wd.example.test");
    placeDraftSubmission(e.w.L, record);
    e.console.release = "e".repeat(64);
    const refused = await e.plan("no");
    expect(refused).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(links(refused)).toEqual([]);
    expect(links(await e.plan("no", true))).toHaveLength(1);
  });

  // The install service applies a switch only on the template and the code of the release that the switch names. A link
  // that cannot be applied would cost the console its signing and leave it open.
  it.each([
    ["is still on the earlier release", (e: Endpoint) => void Object.assign(e.values, { Release: "v0.9.0" })],
    ["holds another template", (e: Endpoint) => void Object.assign(e.held, { template: "9".repeat(64) })],
    ["has a template that cannot be read", (e: Endpoint) => void Object.assign(e.held, { template: null })],
  ])("gives no link and names the way on when the endpoint %s", async (_what, change) => {
    const e = await endpoint("yes");
    e.console.release = "e".repeat(64);
    change(e);
    const outcome = await e.plan("no", true);
    expect(outcome).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(links(outcome)).toEqual([]);
    const text = outcome.lines.join("\n");
    expect(text).toContain("Nothing was drafted.");
    expect(text).toContain(`Run \`${releaseCommand("upgrade", undefined, [], e.release.text.release)}\` again`);
    expect(text).toContain("Then run `warden edge stop --during-upgrade` again.");
    // The way that needs no signature.
    expect(text).toContain("adds a priority 4 rule for the exact host");
    expect(text).toContain(String(e.values.ConsoleHostname));
    // Opening stays refused, with the flag and without it.
    for (const flag of [false, true]) expect(links(await e.plan("yes", flag))).toEqual([]);
  });

  it("gives the second approver no link when the endpoint went back to the earlier release", async () => {
    const e = await endpoint("yes", "two");
    e.console.release = "e".repeat(64);
    const href = links(await e.plan("no", true))[0];
    if (href === undefined) throw new Error("missing the first approver's link");
    const record = await checkOfflineWarrant("install.params", href, e.w.L.t, e.w.k, "console.wd.example.test");
    placeDraftSubmission(e.w.L, record);
    e.values.Release = "v0.9.0";
    const refused = await e.plan("no", true);
    expect(refused).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(links(refused)).toEqual([]);
  });

  it("names how to run with the approved release when this machine still has the earlier one installed", async () => {
    const e = await endpoint("yes");
    e.console.release = "e".repeat(64);
    e.held.verified = {
      ...e.release,
      release_sha256: "e".repeat(64),
      text: { ...e.release.text, release: "v0.9.0" },
    };
    const approved = `v${fold(e.input(), e.w.L.now()).trust.adopted?.version.replace(/^v/, "")}`;
    const closing = await e.plan("no", true);
    expect(closing).toMatchObject({ ok: false, code: "EDGE_REFUSED" });
    expect(closing.lines.join("\n")).toBe(
      `This command ran with v0.9.0, and ${approved} is approved. To close the console, run \`warden refresh\`, which records the approved release on this machine, then \`warden edge stop --during-upgrade\` again. Nothing was drafted.`,
    );
    const stop = await e.plan("no");
    expect(stop.lines.join("\n")).toContain(
      `Run \`${releaseCommand("upgrade", undefined, [], approved)}\` to finish that move first.`,
    );
    expect(stop.lines.join("\n")).toContain("then `warden edge stop --during-upgrade`");
    const other = await endpoint("no");
    other.held.verified = e.held.verified;
    const start = await other.plan("yes", true);
    expect(start.lines.join("\n")).toContain(
      `Run \`${releaseCommand("upgrade", undefined, [], approved)}\` to finish that move first.`,
    );
    expect(start.lines.join("\n")).not.toContain("--during-upgrade");
    for (const outcome of [closing, stop, start]) expect(links(outcome)).toEqual([]);
  });

  it("says nothing about an upgrade when the console runs the approved release", async () => {
    const outcome = await (await endpoint("yes")).plan("no", true);
    expect(outcome.lines.join("\n")).not.toMatch(/upgrade/);
    expect(links(outcome)).toHaveLength(1);
  });
});

it("shows the whole footprint and the setup certificate read scope when the gate excludes the listed sibling", async () => {
  const e = command(false);
  const base = "wardensec/q2r3s4t5/footprint/01JA0000000000000000000000.json";
  const sibling = `${base}.${sha256Hex(JSON.stringify(e.estate.inventory))}.extras.json`;
  e.deps.awsTransport = (req) => {
    if (req.host.startsWith("lambda.") && JSON.parse(req.body.toString()).op === "uninstall.footprint.list")
      return Promise.resolve(jsonAnswer({ ok: true, data: { keys: [base, sibling], next: null } }));
    return e.estate.transport(req);
  };
  expect(await e.run("footprint")).toBe(0);
  const output = e.lines.join("");
  expect(output).toContain(footprintText(e.estate.inventory, terminalWidth()).join("\n"));
  expect(output).toContain(
    "Setup does not read certificate details. See Install › Footprint in the console, or run warden\nfootprint in the deployed CLI.",
  );
  expect(output).not.toMatch(/Certificate details could not be read|invalid JSON/);
  expect(e.estate.uninstallCalls.map((req) => req.key)).toEqual([base]);
});

it("refuses to report an installed footprint when ECS foundations exist without a hub", async () => {
  const e = command(true);
  expect(e.estate.stacks.has("wardensec-base")).toBe(true);
  expect(e.estate.stacks.delete("wardensec-hub")).toBe(true);

  expect(await e.run("footprint")).not.toBe(0);
  expect(e.lines.join("")).toContain("FOOTPRINT_NO_HUB");
  expect(e.estate.uninstallCalls).toEqual([]);
  expect(e.estate.deletes).toEqual([]);
  expect(e.estate.stacks.has("wardensec-base")).toBe(true);
});

describe.each(["EKS", "ECS"])("the installed %s edge", (hosting) => {
  it("switches the installed endpoint in both directions", async () => {
    const e = command(hosting === "ECS");
    for (const [verb, value] of [
      ["stop", "no"],
      ["start", "yes"],
    ] as const) {
      expect(await e.run("edge", verb), e.lines.join("")).toBe(0);
      expect(e.lines.join("")).toContain(`EdgeEnabled=${value}`);
      expect(e.estate.uninstallCalls).toEqual([]);
    }
    expect(edgeAdminRefusals(e.estate.calls, e.estate.stackIdOf, true)).toEqual([]);
    expect(edgeAdminRefusals(e.estate.calls, e.estate.stackIdOf, false)).toContainEqual(
      expect.stringMatching(/cloudformation:CreateChangeSet .*AdminDoor/),
    );
  });
  const removeWithScopedInventory = async (scope: "edge" | "address") => {
    const e = command(hosting === "ECS");
    const args = scope === "address" ? ["--address"] : [];
    if (scope === "address") e.estate.stacks.delete("wardensec-edge");
    const expires = new Date(e.estate.clock() + 3_600_000);
    const issuedAt = e.estate.clock() - 1000;
    const removal = vi.spyOn(uninstall, "frontDoorRemoval");
    e.deps.env = { ...e.deps.env, WARDEN_SESSION_EXPIRES: expires.toISOString() };
    e.deps.bootstrapSource = () => ({
      aws: recordingAws({}),
      window: new WindowWorld().port(),
      issuedAt,
      credentialDigest: closeCredentialDigest(hosting === "ECS" ? "ASIAEXAMPLE" : "ASIAOTHER", "t"),
    });
    const versions = e.estate.buckets.get(EDGE_LOG_BUCKET);
    expect(versions).toBeGreaterThan(0);
    expect(await e.run("edge", "remove", ...args), e.lines.join("")).toBe(0);
    const evidence = removal.mock.calls[0]?.[0];
    expect(evidence?.sessionEnds).toEqual(expires);
    expect(evidence?.serialSessionIssued).toBe(hosting === "ECS" ? issuedAt : undefined);
    expect(e.lines.join("")).toContain(EDGE_LOG_BUCKET);
    expect(e.lines.join("")).toContain("who reached the console");
    expect(e.lines.join("")).toContain("your account permissions protect the logs");
    expect(e.lines.join("")).toContain(
      stayText({ name: EDGE_LOG_BUCKET, kind: "AWS::S3::Bucket", reason: "access_logs" }),
    );
    expect(e.estate.buckets.get(EDGE_LOG_BUCKET)).toBe(versions);
    expect(
      e.estate.calls.filter((c) => c.input.Bucket === EDGE_LOG_BUCKET || c.input.Prefix === EDGE_LOG_BUCKET),
    ).toEqual([]);
    expect(e.estate.uninstallCalls.map((c) => c.op)).toEqual(["uninstall.footprint.list", "uninstall.footprint.get"]);
    expect(e.estate.stacks.has(`wardensec-${scope}`)).toBe(false);
    expect(e.estate.deletes).toContain(`admin stack wardensec-${scope}`);
    expect(edgeAdminRefusals(e.estate.calls, e.estate.stackIdOf, true)).toEqual([]);
    expect(edgeAdminRefusals(e.estate.calls, e.estate.stackIdOf, false)).toContainEqual(
      expect.stringMatching(/cloudformation:DeleteStack .*AdminDoor/),
    );
  };

  for (const scope of ["edge", "address"] as const) {
    // Under load edge removal took 17.4 s, including scoped inventory and stack deletion.
    it(`removes the ${scope} with the scoped inventory reader`, () => removeWithScopedInventory(scope), 55_000);
  }
  it.each([true, false])(
    "keeps the base-owned zone on address removal and retry (customer record: %s)",
    async (foreignZoneRecord) => {
      const e = command(hosting === "ECS", { foreignZoneRecord });
      e.estate.stacks.delete("wardensec-edge");
      const [id] = e.estate.zones;
      if (!id) throw new Error("missing hosted zone");
      const write = e.io.append;
      e.io.append = (file, bytes) => {
        expect(e.estate.stacks.has("wardensec-address")).toBe(true);
        write(file, bytes);
      };
      expect(await e.run("edge", "remove", "--address"), e.lines.join("")).toBe(0);
      expect(e.estate.stacks.has("wardensec-address")).toBe(false);
      expect(e.estate.stacks.has("wardensec-base")).toBe(true);
      expect(e.estate.zones.has(id)).toBe(true);
      const deletes = [...e.estate.deletes];
      expect(await e.run("edge", "remove", "--address"), e.lines.join("")).toBe(0);
      expect(e.lines.join("")).toContain(id);
      expect(e.estate.calls.some((c) => c.action === "DeleteHostedZone")).toBe(false);
      expect(e.estate.deletes).toEqual(deletes);
    },
  );
  it("names the kept logs on an address retry after both stacks have gone", async () => {
    const e = command(hosting === "ECS");
    e.estate.stacks.delete("wardensec-edge");
    e.estate.stacks.delete("wardensec-address");
    expect(await e.run("edge", "remove", "--address")).toBe(1);
    expect(e.lines.join("")).toContain("no record of the approved zone");
    expect(e.lines.join("")).toContain(EDGE_LOG_BUCKET);
    expect(e.estate.deletes).toEqual([]);
    expect(e.estate.uninstallCalls).toEqual([]);
  });
  it.each(["denied", "missing", "truncated", "wrong install"])(
    "refuses both removals when the inventory is %s",
    async (fault) => {
      const e = command(hosting === "ECS", {
        denyRead: (action, input) =>
          fault === "denied" && action === "GetObject" && String(input.Key).includes("/footprint/"),
        written: (inv) => (fault === "wrong install" ? { ...inv, install_id: "aaaaaaaa" } : inv),
      });
      e.deps.awsTransport = (req) => {
        if (
          req.host.startsWith("lambda.") &&
          JSON.parse(req.body.toString()).op === "uninstall.footprint.list" &&
          ["missing", "truncated"].includes(fault)
        ) {
          return Promise.resolve(
            jsonAnswer({ ok: true, data: { keys: [], next: fault === "missing" ? null : "again" } }),
          );
        }
        return e.estate.transport(req);
      };
      for (const args of [["remove"], ["remove", "--address"]]) {
        if (args.length === 2) e.estate.stacks.delete("wardensec-edge");
        const count = e.estate.uninstallCalls.length;
        expect(await e.run("edge", ...args)).toBe(1);
        if (fault === "denied" || fault === "wrong install")
          expect(e.estate.uninstallCalls.slice(count).map((c) => c.op)).toEqual([
            "uninstall.footprint.list",
            "uninstall.footprint.get",
          ]);
        expect(e.lines.join("")).toMatch(/inventory .*could not be read/i);
        expect(e.lines.join("")).toContain("warden footprint");
        expect(e.lines.join("")).toContain("hub administrator");
        expect(e.lines.join("")).not.toMatch(/fixed 503|: removed|\n\s+at /);
        expect(e.estate.deletes).toEqual([]);
      }
    },
  );
});
