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

async function checkEndpointSwitch(before: "yes" | "no", to: "yes" | "no", approvals: "one" | "two") {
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
  const plan = () =>
    signedEdgeSwitch(
      {
        account,
        region,
        now: new Date(w.L.t),
        release: { verified, read: (name) => w.rel.contents.get(name) ?? null },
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
      },
      to,
    );
  const draft = await plan();
  expect(draft.ok, draft.lines.join("\n")).toBe(true);
  const href = draft.lines.find((line) => line.includes("/warrant#"));
  if (!href) throw new Error("missing terminal switch warrant");
  const record = await checkOfflineWarrant("install.params", href, w.L.t, w.k, "console.wd.example.test");
  const placed = placeDraftSubmission(w.L, record);
  const accepted = fold(input(), w.L.now());
  expect(accepted.head?.hash).toBe(placed.hash);
  registerOfflineDraftWalk(record, accepted);
  expect(record.body.changes).toMatchObject([{ name: "EdgeEnabled", shown: to }]);
  if (second !== null) {
    const approval = await plan();
    expect(approval.ok, approval.lines.join("\n")).toBe(true);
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
] as const)("signs and folds an endpoint switch from %s to %s at the %s-approver threshold", checkEndpointSwitch);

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
