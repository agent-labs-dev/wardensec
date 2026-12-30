import { GetObjectCommand, ListObjectsV2Command, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { expectedFromTemplate } from "../footprint/expected.js";
import { buildInventory, type InstallInventory } from "../footprint/inventory.js";
import { uninstallPlanLines } from "../footprint/uninstall-plan.js";
import { ECS_RELEASE_STORE, RELEASE_STORE_WHAT, whereItLives } from "../footprint/where.js";
import { whySentence } from "../footprint/why.js";
import { obs } from "../log.js";
import { parseArgv } from "./args.js";
import { COMMANDS } from "./commands.js";
import {
  AFTER_NOT_READ_LINE,
  type FootprintCliDeps,
  footprintCommand,
  footprintCommandWith,
  footprintText,
  isSurvivor,
  storedInventoryReader,
} from "./footprint.js";
import { FOOTPRINT_WORDS } from "./words.js";

// `warden footprint` prints the same rows as the console's Footprint section as a table (PLACE KIND NAME WHY
// $/MONTH UNINSTALL); --json, --uninstall-plan that changes nothing, and --after-uninstall that lists what the tag
// search still finds and names anything that should not be there.

const HUB = { account: "111111111111", region: "us-east-1" };
const body = { Resources: { HubRole: { Type: "AWS::IAM::Role" }, StateBucket: { Type: "AWS::S3::Bucket" } } };

function inventory(tagged: string[] = []): InstallInventory {
  return buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected: expectedFromTemplate({ template: "hub", stack: "wardensec-hub", place: HUB, body }),
    live: {
      stacks: new Map([
        [
          "wardensec-hub",
          {
            place: HUB,
            resources: [
              {
                logical_id: "HubRole",
                physical_id: "Wardensec-Hub",
                type: "AWS::IAM::Role",
                status: "CREATE_COMPLETE",
              },
              {
                logical_id: "StateBucket",
                physical_id: "wd-state-q2r3s4t5",
                type: "AWS::S3::Bucket",
                status: "CREATE_COMPLETE",
              },
            ],
          },
        ],
      ]),
      k8s: new Map(),
      tagged: [{ place: HUB, resources: tagged.map((arn) => ({ arn })) }],
      gaps: [],
    },
  }).inventory;
}

async function run(argv: string[], deps: Partial<FootprintCliDeps>) {
  const out: string[] = [];
  const err: string[] = [];
  const r = await footprintCommandWith({ uninstallPlan: uninstallPlanLines, ...deps })({
    command: parseArgv(argv),
    log: obs,
    stdout: (t) => out.push(t),
    stderr: (t) => err.push(t),
  });
  return { code: r.kind === "exit" ? r.code : -1, out: out.join(""), err: err.join("") };
}

const reads = (inv: unknown) => () => Promise.resolve(JSON.parse(JSON.stringify(inv)) as unknown);

describe("warden footprint", () => {
  it("is a landed command that takes at most one of its three flags", () => {
    expect(COMMANDS.footprint).toBeTypeOf("function");
    expect(parseArgv(["footprint"])).toEqual({ name: "footprint", view: "table" });
    expect(parseArgv(["footprint", "--after-uninstall"])).toEqual({ name: "footprint", view: "after_uninstall" });
    expect(() => parseArgv(["footprint", "--json", "--uninstall-plan"])).toThrow();
    expect(() => parseArgv(["footprint", "--yes"])).toThrow();
  });

  it("prints the rows as a table with the sentence, the price and the fate, then the totals and the drift", async () => {
    const { code, out } = await run(["footprint"], { read: reads(inventory()) });
    expect(code).toBe(0);
    const lines = out.split("\n");
    expect(lines[0]).toMatch(/^PLACE\s+KIND\s+NAME\s+WHY\s+\$\/MONTH\s+UNINSTALL$/);
    const bucket = lines.find((l) => l.includes("StateBucket")) ?? "";
    expect(bucket).toContain("111111111111/us-east-1");
    expect(bucket).toContain(whySentence("hub/StateBucket"));
    expect(bucket).toMatch(/0\.00\s+kept$/);
    expect(out).toContain("Total: $");
    expect(out).toContain("Drift: none.");
  });

  it("switches layouts only when the complete grid no longer fits", () => {
    const inv = inventory();
    const width = Math.max(
      ...footprintText(inv)
        .slice(0, 3)
        .map((line) => line.length),
    );
    expect(footprintText(inv, width)[0]).toMatch(/^PLACE +KIND/);
    expect(footprintText(inv, width - 1)[0]).toMatch(/^PLACE: +111111111111/);
  });

  it.each([60, 80, 100])("keeps each resource and its wrapped details together at %i columns", async (columns) => {
    const { out } = await run(["footprint"], { read: reads(inventory()), columns });
    expect(out.split("\n").every((line) => line.length <= columns)).toBe(true);
    const blocks = out.split("\n\n");
    expect(blocks.slice(0, 2).every((block) => block.startsWith("PLACE:"))).toBe(true);
    const bucket = blocks.find((block) => block.includes("StateBucket")) ?? "";
    expect(bucket.replace(/\s+/g, " ")).toContain(whySentence("hub/StateBucket"));
    expect(bucket).toMatch(/\$\/MONTH: +0\.00\nUNINSTALL: +kept/);
    expect(bucket.indexOf("0.00") - bucket.indexOf("$/MONTH:")).toBe(
      bucket.indexOf("kept") - bucket.indexOf("UNINSTALL:"),
    );
    expect(out).toContain("Total: $");
    expect(out).toContain("Drift: none.");
  });

  it.each([0, 1, 2])("inflects stack, account and Region counts for %i", (n) => {
    const inv = inventory();
    const totals = { ...inv.totals, stacks: n, accounts: n, regions: n };
    const suffix = n === 1 ? "" : "s";
    expect(footprintText({ ...inv, totals }).join("\n")).toContain(
      `${n} stack${suffix}, ${n} account${suffix}, ${n} Region${suffix}`,
    );
  });

  it("wraps plain, after-uninstall and uninstall-plan views to columns, and sets columns on deployed FOOTPRINT_DEPS", async () => {
    const plainWide = await run(["footprint", "--plain"], { read: reads(inventory()) });
    const plainNarrow = await run(["footprint", "--plain"], { read: reads(inventory()), columns: 60 });
    expect(plainWide.out.split("\n").some((l) => l.length > 60)).toBe(true);
    expect(
      plainNarrow.out.split("\n").every(
        (l) =>
          l.length <= 60 ||
          l
            .trim()
            .split(/\s+/)
            .some((w) => w.length > 60),
      ),
    ).toBe(true);

    const planWide = await run(["footprint", "--uninstall-plan"], { read: reads(inventory()) });
    const planNarrow = await run(["footprint", "--uninstall-plan"], { read: reads(inventory()), columns: 60 });
    expect(planWide.out.split("\n").some((l) => l.length > 60)).toBe(true);
    expect(
      planNarrow.out.split("\n").every(
        (l) =>
          l.length <= 60 ||
          l
            .trim()
            .split(/\s+/)
            .some((w) => w.length > 60),
      ),
    ).toBe(true);

    const tagSearch = () =>
      Promise.resolve([
        {
          account: "111111111111",
          region: "us-east-1",
          arn: "arn:aws:s3:::wardensec-state-111111111111-abcd1234",
          record: { state: "pending_deletion", until: Date.UTC(2026, 11, 1) },
        },
      ]);
    const afterWide = await run(["footprint", "--after-uninstall"], { read: reads(inventory()), tagSearch });
    const afterNarrow = await run(["footprint", "--after-uninstall"], {
      read: reads(inventory()),
      tagSearch,
      columns: 60,
    });
    expect(afterWide.out.split("\n").some((l) => l.length > 60)).toBe(true);
    expect(
      afterNarrow.out.split("\n").every(
        (l) =>
          l.length <= 60 ||
          // A copied command keeps a flag and its value on one row.
          /^ *--\S+ \S+(?: \\)?$/.test(l) ||
          l
            .trim()
            .split(/\s+/)
            .some((w) => w.length > 60),
      ),
    ).toBe(true);

    const { FOOTPRINT_DEPS } = await import("./footprint.js");
    expect(FOOTPRINT_DEPS.columns).toBeGreaterThanOrEqual(20);
  });

  it("prints drift names fenced, with no control or bidi character reaching the terminal", async () => {
    const evil = `arn:aws:iam::111111111111:role/x${String.fromCharCode(0x1b)}[31m${String.fromCharCode(0x202e)}y`;
    const { out } = await run(["footprint"], { read: reads(inventory([evil])) });
    const line = out.split("\n").find((l) => l.startsWith("Drift: not declared")) ?? "";
    expect(line).toContain("AWS::IAM::Role");
    expect(line).toMatch(/‹.*›/);
    expect([...out].some((c) => c === String.fromCharCode(0x1b) || c === String.fromCharCode(0x202e))).toBe(false);
  });

  it("prints the re-validated inventory with --json", async () => {
    const inv = inventory();
    const { code, out } = await run(["footprint", "--json"], { read: reads(inv) });
    expect(code).toBe(0);
    expect(JSON.parse(out)).toEqual(JSON.parse(JSON.stringify(inv)));
  });

  it("says not read and exits 1 when unwired, failing or outside the shape", async () => {
    for (const deps of [
      {},
      { read: () => Promise.reject(new Error("x")) },
      { read: () => Promise.resolve({ v: 2 }) },
    ]) {
      for (const view of [[], ["--json"], ["--plain"], ["--uninstall-plan"], ["--after-uninstall"]]) {
        const { code, out, err } = await run(["footprint", ...view], deps);
        expect([code, out], view.join("")).toEqual([1, ""]);
        expect(err).toMatch(
          /^warden footprint: stopped \(FOOTPRINT_UNREAD\): .*(inventory|Install inventory read failed)/i,
        );
      }
    }
    // No inventory yet is its own code with its own next step, never the unreadable one.
    const none = await run(["footprint"], { read: () => Promise.resolve(null) });
    expect(none).toEqual({
      code: 1,
      out: "",
      err: "warden footprint: stopped (FOOTPRINT_NOT_YET): No full scan has written an install inventory yet. The first full scan after setup writes it; run warden footprint again then.\n",
    });
  });

  it("prints the uninstall plan without running it, and says so when the plan is not in this build", async () => {
    const seen: InstallInventory[] = [];
    const plan = (inv: InstallInventory) => {
      seen.push(inv);
      return ["1. Kubernetes: the namespace"];
    };
    const r = await run(["footprint", "--uninstall-plan"], { read: reads(inventory()), uninstallPlan: plan });
    expect(r).toEqual({ code: 0, out: "1. Kubernetes: the namespace\n", err: "" });
    expect(seen).toHaveLength(1);
    const failed = await run(["footprint", "--uninstall-plan"], {
      read: reads(inventory()),
      uninstallPlan: () => Promise.reject(new Error("x")),
    });
    expect([failed.code, failed.out]).toEqual([1, ""]);
    expect(failed.err).toMatch(/^warden footprint: stopped \(/);
  });

  it("after uninstall, marks the ledger's survivors kept and names anything else, exit 0 only when all survive", async () => {
    const inv = inventory();
    const left = [
      { ...HUB, arn: "arn:aws:s3:::wd-state-q2r3s4t5" },
      { ...HUB, arn: "arn:aws:cloudtrail:us-east-1:111111111111:trail/wardensec-trail" },
    ];
    const ok = await run(["footprint", "--after-uninstall"], {
      read: reads(inv),
      tagSearch: () => Promise.resolve(left),
    });
    expect(ok.code).toBe(0);
    expect(ok.out).toContain(
      "After uninstall: 2 left; 0 of them should not be there; 0 are AWS's records of deleted resources.",
    );
    const stray = [...left, { ...HUB, arn: "arn:aws:iam::111111111111:role/Wardensec-Hub" }];
    const bad = await run(["footprint", "--after-uninstall"], {
      read: reads(inv),
      tagSearch: () => Promise.resolve(stray),
    });
    expect(bad.code).toBe(1);
    expect(bad.out).toMatch(/^SHOULD-NOT\s+111111111111\/us-east-1 ‹arn:aws:iam::111111111111:role\/Wardensec-Hub›/m);
    expect(bad.out).toContain("After uninstall: 3 left; 1 of them should not be there; 0 are AWS's records");
    // A role named like the bucket is not the bucket.
    expect(isSurvivor("arn:aws:iam::111111111111:role/wd-state-q2r3s4t5", inv)).toBe(false);
    // An object in another bucket whose key ends in the survivor's name is not the survivor.
    expect(isSurvivor("arn:aws:s3:::other-bucket/wd-state-q2r3s4t5", inv)).toBe(false);
    expect(isSurvivor("arn:aws:s3:::wd-state-q2r3s4t5", inv)).toBe(true);
    const unread = await run(["footprint", "--after-uninstall"], { read: reads(inv) });
    expect(unread).toEqual({
      code: 1,
      out: "",
      err: `warden footprint: stopped (AFTER_UNINSTALL_UNREAD): ${AFTER_NOT_READ_LINE}\n`,
    });
    const failed = await run(["footprint", "--after-uninstall"], {
      read: reads(inv),
      tagSearch: () => Promise.reject(new Error("x")),
    });
    expect([failed.code, failed.out]).toEqual([1, ""]);
    expect(failed.err).toMatch(/^warden footprint: stopped \(/);
    // Something left behind is the report, whatever the exit.
    expect([ok.err, bad.err]).toEqual(["", ""]);
  });
});

describe("a bucket the removal keeps, whose own read AWS refused", () => {
  const search = (id: string, inv: InstallInventory, why: { denied?: true } = { denied: true }) =>
    run(["footprint", "--after-uninstall"], {
      read: reads(inv),
      tagSearch: () =>
        Promise.resolve([
          {
            ...HUB,
            arn: `arn:aws:s3:::${id}`,
            unread: `aws s3api get-bucket-tagging --region ${HUB.region} --bucket ${id} --expected-bucket-owner ${HUB.account}`,
            ...why,
          },
        ]),
    });

  it("is not verified, so the check does not pass", async () => {
    const r = await search("wd-state-q2r3s4t5", inventory());
    expect(r.code).toBe(1);
    expect(r.out).toMatch(
      /^UNCHECKED\s+111111111111\/us-east-1 ‹arn:aws:s3:::wd-state-q2r3s4t5›: its state could not be/m,
    );
    expect(r.out).not.toMatch(/^KEPT/m);
    expect(r.out).toContain("After uninstall: 1 left; 0 of them should not be there; 1 could not be checked;");
  });

  it("is said as the custodian's to verify when its kept policy refuses every other session", async () => {
    const inv = inventory();
    const state = inv.rows.find((r) => r.name === "StateBucket");
    if (state === undefined) throw new Error("the inventory has no state bucket");
    const journal = {
      ...state,
      name: "ApplierJournal",
      id: "wardensec-apply-1",
      origin: "stack:wardensec-applier" as const,
    };
    const applier = { ...journal, part: "applier" as const, uninstall: "keeper_task" as const };
    const kept = { ...inv, rows: [...inv.rows, applier] };
    // The policy explains a refusal. It explains no other failure, which leaves the bucket unchecked.
    const failed = await search("wardensec-apply-1", kept, {});
    expect(failed.code).toBe(1);
    expect(failed.out).toContain("0 of them should not be there; 1 could not be checked;");
    expect(failed.out).not.toContain("custodian");
    const r = await search("wardensec-apply-1", kept);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(
      /^UNCHECKED .*Warden did not verify that it still stands\. The custodian checks it with: aws s3api/m,
    );
    expect(r.out).not.toMatch(/^KEPT/m);
    expect(r.out).toContain("1 kept for the deployment custodian could not be verified;");
  });
});

describe("what warden footprint --after-uninstall says its count does not cover", () => {
  const search = (inv: InstallInventory) =>
    run(["footprint", "--after-uninstall"], { read: reads(inv), tagSearch: () => Promise.resolve([]) });

  it("names the account and Regions searched, and how to look for an isolation group", async () => {
    const r = await search(inventory());
    expect(r.code).toBe(0);
    expect(r.out).toContain("After uninstall: 0 left");
    expect(r.out).toContain(
      "The count covers only resources that carry this install's tag in account 111111111111, Region us-east-1.",
    );
    // The group carries no install tag, so an empty search never says it is gone.
    expect(r.out).toContain("a security group named wardensec-isolation can still be in that instance's VPC");
    expect(r.out).toContain("the final search cannot list it");
    expect(r.out).toContain("A match is a candidate, not proof that this install made it");
    expect(r.out).not.toContain("Not searched:");
  });

  it("names each account another administrator clears, with the search to run there", async () => {
    const inv = inventory();
    const [row] = inv.rows;
    if (row === undefined) throw new Error("the inventory has no row");
    const elsewhere = {
      ...row,
      origin: "stack:wardensec-org" as const,
      place: { account: "222222222222", region: "us-east-1" },
    };
    const r = await search({ ...inv, rows: [...inv.rows, elsewhere] });
    expect(r.out).toContain("Not searched: accounts where another administrator removes Warden's stacks.");
    expect(r.out).toContain(
      `222222222222: aws resourcegroupstaggingapi get-resources --region us-east-1 --tag-filters Key=wardensec:install,Values=${inv.install_id}`,
    );
  });
});

// `warden footprint --plain` prints the same Where it lives the console draws, then who else can change Warden
// as the newest sweep read it, and says not read (exit 1) when it has not.
describe("warden footprint --plain", () => {
  const ADMIN = "arn:aws:iam::111122223333:user/admin";

  it("identifies the installed deploy role by the base resource's physical ID", async () => {
    const inv = inventory();
    const row = inv.rows.find((r) => r.kind === "AWS::IAM::Role");
    if (!row) throw new Error("missing role");
    const role = {
      ...row,
      name: "DeployRole",
      id: "Wardensec-DeployV2",
      part: "base",
      origin: "stack:wardensec-base",
      why: null,
    };
    const legacy = `arn:aws:iam::${HUB.account}:role/Wardensec-Deploy`;
    const { out } = await run(["footprint", "--plain"], {
      read: reads({ ...inv, rows: [...inv.rows, role] }),
      whoCanChange: () =>
        Promise.resolve({
          principals: [
            { arn: legacy, kinds: ["functions"] },
            { arn: legacy + "V2", kinds: ["functions"] },
          ],
          unread: [],
        }),
    });
    expect(out).toMatch(/Wardensec-Deploy›, ‹[^›]+› \(the deploy role/);
    expect(out).not.toContain("Wardensec-Deploy› (the deploy role");
  });
  it("prints observed stacks and the available permissions inventory", async () => {
    expect(parseArgv(["footprint", "--plain"])).toEqual({ name: "footprint", view: "plain" });
    const { code, out } = await run(["footprint", "--plain"], {
      read: reads(inventory()),
      whoCanChange: () =>
        Promise.resolve({
          principals: [
            { arn: ADMIN, kinds: ["administrator"] },
            { arn: "arn:aws:iam::111122223333:role/stackset-operator", kinds: ["stacksets"] },
          ],
          unread: [],
        }),
    });
    expect(code).toBe(0);
    expect(out).toContain(
      "principals allowed to drive Warden's StackSets, or to change, pass or assume its StackSets administration role: ",
    );
    expect(out).toContain("wardensec-hub");
    expect(out).not.toMatch(/wardensec-(ecs|org|flowlogs)/);
    for (const i of whereItLives().identities) expect(out, i.names[0]).toContain(`  ${i.names.join(", ")}\n`);
    // Each identity is named once, by name; what it reads, writes and never does is the console's, not this output's.
    expect(out).not.toMatch(/^ {2}(Used by|Reads|Writes|Never) {2}/m);
    expect(out).not.toContain("The account summary only");
    const outLines = out.split("\n");
    const detailStart = outLines.findIndex((l) => l.startsWith("What each identity reads"));
    expect(detailStart).toBeGreaterThan(0);
    expect(outLines[detailStart - 1]).toBe("");
    const detailEnd = outLines.indexOf("", detailStart);
    const detailLines = outLines.slice(detailStart, detailEnd);
    for (const line of detailLines) expect(line.length).toBeLessThanOrEqual(100);
    expect(detailLines.join(" ")).toBe(FOOTPRINT_WORDS.identitiesDetail);
    expect(out).not.toContain("Wardensec-Agent-Invoke");
    expect(out).toContain("WHO CAN CHANGE WARDEN");
    expect(out).toContain("administrators: ");
    expect(out).toContain("admin");
  });

  it("says not read and exits 1 when the row was never read or is not its shape", async () => {
    for (const [deps, words] of [
      [{}, "No inventory reader is configured"],
      [
        { read: reads(inventory()), whoCanChange: () => Promise.resolve({ principals: "x" }) },
        "permissions inventory could not be read",
      ],
    ] as const) {
      const { code, out, err } = await run(["footprint", "--plain"], deps);
      expect(code).toBe(1);
      expect(err).toContain(words);
      expect(out).not.toContain("stopped (");
      if ("read" in deps) expect(out).toContain("WHERE IT LIVES");
      else expect(out).toBe("");
    }
  });
});

// the command's reader is the newest inventory the full sweep stored, read with the caller's own session, the same
// object the console draws and the uninstall plan is built from.
describe("warden footprint: the stored inventory", () => {
  const BUCKET = "wardensec-state-111111111111-q2r3s4t5";
  const KEY = (run: string) => `wardensec/wardensec/footprint/${run}.json`;
  const loaded = { config: { state: { bucket: BUCKET }, instance_id: "wardensec" } } as never;

  function stored(objects: Record<string, unknown>) {
    const mock = mockClient(S3Client);
    mock.on(ListObjectsV2Command).callsFake((i: { Prefix?: string }) => ({
      Contents: Object.keys(objects)
        .filter((k) => k.startsWith(i.Prefix ?? ""))
        .map((Key) => ({ Key })),
      IsTruncated: false,
    }));
    mock.on(GetObjectCommand).callsFake((i: { Key?: string }) => {
      const body = JSON.stringify(objects[i.Key ?? ""]);
      return { Body: { transformToByteArray: () => Promise.resolve(Buffer.from(body)) }, ContentLength: body.length };
    });
    return mock;
  }

  async function run(view: "table" | "json" | "uninstall_plan", config = loaded, env = { AWS_REGION: "us-east-1" }) {
    const out: string[] = [];
    const err: string[] = [];
    const result = await footprintCommand({
      command: { name: "footprint", view },
      config,
      log: obs,
      env,
      stdout: (t) => out.push(t),
      stderr: (t) => err.push(t),
    });
    return { out: out.join(""), err: err.join(""), result };
  }

  it("prints the newest stored inventory, as a table, as JSON and as the uninstall plan", async () => {
    const newer = inventory(["arn:aws:iam::111111111111:role/Evil"]);
    const mock = stored({
      [KEY("01JAB3C4D5E6F7G8H9J0K1M2N3")]: { ...inventory(), at: "2026-10-19T08:00:00.000Z" },
      [KEY("01JAB3C4D5E6F7G8H9J0K1M2N4")]: newer,
    });
    try {
      const table = await run("table");
      expect(table.result).toEqual({ kind: "exit", code: 0 });
      expect(table.out).toContain("HubRole");
      expect(table.out).toContain("Drift: not declared");
      const json = await run("json");
      expect(JSON.parse(json.out)).toEqual(JSON.parse(JSON.stringify(newer)));
      const plan = await run("uninstall_plan");
      expect(plan.result).toEqual({ kind: "exit", code: 0 });
      expect(plan.out).not.toMatch(/not in this build/);
    } finally {
      mock.restore();
    }
  });

  it("says not read, and exits 1, with no inventory written, one that is not the shape, no config or no region", async () => {
    const empty = stored({});
    try {
      expect((await run("table")).err).toContain("No full scan has written an install inventory yet.");
    } finally {
      empty.restore();
    }
    const bad = stored({ [KEY("01JAB3C4D5E6F7G8H9J0K1M2N3")]: { v: 1 } });
    try {
      const r = await run("table");
      expect([r.out, r.err.trim(), r.result]).toEqual([
        "",
        "warden footprint: stopped (FOOTPRINT_UNREAD): The newest inventory has an unrecognized format. Open Install › Footprint, which reads it with the installed release.",
        { kind: "exit", code: 1 },
      ]);
    } finally {
      bad.restore();
    }

    expect((await run("table", loaded, {} as never)).err).toContain("No inventory reader is configured");
    expect(storedInventoryReader({ command: { name: "footprint", view: "table" }, log: obs })).toBeUndefined();
  });
});

it("prints ECS placement from the stored runtime stack for the plain footprint", async () => {
  const { inventory: deployed } = await import("../footprint/__fixtures__/uninstall.js");
  const { out } = await run(["footprint", "--plain"], { read: reads(deployed({ ecs: true })) });
  expect(out).toContain("wardensec-ecs");
  expect(out).not.toContain("The console pods");
  expect(out).not.toContain("YOUR EKS CLUSTER");
});

it("prints an ECS inventory's table in ECS words, with no pod count, and an EKS one as before", async () => {
  const { inventory: deployed } = await import("../footprint/__fixtures__/uninstall.js");
  const { out } = await run(["footprint"], { read: reads(deployed({ ecs: true })) });
  expect(out).toContain("Pages when the console has no healthy task behind the load balancer.");
  expect(out).toContain("Holds nothing on ECS, where the install service reads the signed release package");
  expect(out).toContain("Sends signed-in console requests to the console's tasks.");
  expect(out).not.toMatch(/healthy pod|Kubernetes install package|\b[0-9]+ pods\b/);
  expect(out).toMatch(/accounts?, [0-9]+ Regions?\.\n/);
  const eks = await run(["footprint"], { read: reads(deployed()) });
  expect(eks.out).toContain("Pages when the console has no healthy pod behind the load balancer.");
  expect(eks.out).toContain("Holds Warden's Kubernetes install package by digest, with tags that never move.");
  expect(eks.out).toMatch(/Regions?, [0-9]+ pods?\.\n/);
  const awsOnly = deployed();
  const withoutCluster = await run(["footprint"], {
    read: reads({ ...awsOnly, rows: awsOnly.rows.filter((row) => "account" in row.place) }),
  });
  expect(withoutCluster.out).toContain("pods not read by this scan");
});

it("says what the release store holds on ECS in the plain footprint, and keeps the EKS sentence", () => {
  const release = (hosting?: "ecs") =>
    whereItLives(undefined, hosting).stacks.find((s) => s.stack === "wardensec-release")?.what;
  expect(release("ecs")).toBe(ECS_RELEASE_STORE);
  expect(ECS_RELEASE_STORE).toContain("a second repository that stays empty on ECS");
  expect(ECS_RELEASE_STORE).toContain("left to IAM");
  expect(release()).toBe(RELEASE_STORE_WHAT);
});
