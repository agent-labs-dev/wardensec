import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { actIssues, costPerMonth } from "../../src/setup/act.js";
import { renderCard } from "../../src/setup/card.js";
import { bindCatalogue, CatalogueFile } from "../../src/setup/catalogue.js";
import { buildCatalogue } from "../acts.js";
import { type CfnObject, parseTemplate } from "../cfn.js";
import { ROOT } from "../plan.js";

// A02's card header must not say "CREATES nothing", "~$0.00 / month" or "IF IT FAILS Nothing here submits anything
// to AWS" above a body that creates its stacks with the person's session. The header is what a buyer and the skill read
// before the act, so it is built from the five templates the act submits, as a stack act's is from its own.

vi.setConfig({ testTimeout: 30_000 });

const catalogue = buildCatalogue({ release: "v0.0.0-test" });
const bound = bindCatalogue(CatalogueFile.parse(catalogue), { account: "111122223333", region: "us-east-1" });
if (!bound.ok) throw new Error(bound.lines.join("\n"));
const service = bound.catalogue.acts.find((a) => a.id === "A02");
if (!service) throw new Error("The install service step is missing");
const a02 = service;
const STACKS = [
  "wardensec-base",
  "wardensec-base-sign-in",
  "wardensec-boundaries",
  "wardensec-base-deploy",
  "wardensec-release",
  "wardensec-applier",
  "wardensec-gate",
] as const;
const resourcesOf = (stack: string): [string, CfnObject][] =>
  Object.entries(
    parseTemplate(readFileSync(resolve(ROOT, `infra/cloudformation/${stack}.yaml`), "utf8")).Resources as Record<
      string,
      CfnObject
    >,
  );

describe("A02's step summary header", () => {
  it("lists every unconditional resource and the VPC and zone options, each with its stack", () => {
    const want = STACKS.flatMap((stack) =>
      resourcesOf(stack)
        .filter(
          ([id, r]) =>
            r.Condition === undefined || (stack === "wardensec-base" && ["OwnVpc", "PublicZone"].includes(id)),
        )
        .map(([id, r]) => `${stack} ${id} ${String(r.Type)}`),
    );
    const got = a02.disclosure.creates.map((c) => `${c.name} ${c.logicalId} ${c.type}`);
    expect(got.sort()).toEqual(want.sort());
    expect(want.length).toBeGreaterThan(40);
    for (const c of a02.disclosure.creates) {
      expect(c.sentence).toMatch(/^in wardensec-(base|base-sign-in|boundaries|base-deploy|release|applier|gate), /);
      // The base and its policies are the person's own; the store and the gate run as the role.
      expect(c.sentence.endsWith("as Wardensec-Deploy inside a deploy window")).toBe(
        c.name === "wardensec-release" || c.name === "wardensec-gate",
      );
    }
  });

  it("prices what it creates: the install service's alarms by count, and says what is billed per use", () => {
    const alarms = resourcesOf("wardensec-gate").filter(([, r]) => r.Type === "AWS::CloudWatch::Alarm").length;
    const line = a02.disclosure.cost.find((c) => c.what === "CloudWatch alarms");
    expect(line).toMatchObject({ kind: "quoted", count: alarms, usdPerMonth: Math.round(alarms * 10) / 100 });
    expect(costPerMonth(a02.disclosure)).toBeGreaterThan(0);
    expect(a02.disclosure.cost.map((c) => (c.kind === "quoted" ? c.unit : "")).join(" ")).toContain("billed per use");
  });

  it("names usage-priced logs and the gate log retention from the template", () => {
    const logs = resourcesOf("wardensec-gate").find(([id]) => id === "GateLogGroup")?.[1];
    const retention = (logs?.Properties as CfnObject | undefined)?.RetentionInDays;
    expect(typeof retention).toBe("number");
    expect(a02.disclosure.cost).toContainEqual(
      expect.objectContaining({
        what: "CloudWatch log groups",
        unit: `resource, billed per use (gate logs kept for ${retention} days)`,
      }),
    );
  });

  it("says what a failure leaves and what happens next, and never that nothing reaches AWS", () => {
    const failure = a02.disclosure.onFailure.join(" ");
    expect(failure).not.toContain("Nothing here submits anything to AWS");
    expect(failure).toContain("first failed event");
    expect(failure).toContain("Wardensec-Deploy");
    // The gate or the store A02 left is no dead end, and a seal whose rollback stuck is finished.
    expect(failure).toContain("the release store or the install service A02 deletes itself on the next run");
    expect(failure).not.toContain("deletes nothing itself");
    expect(failure).toContain("if it cannot, the next run of warden setup finishes putting it back");
    expect(a02.disclosure.irreversible.join(" ")).toContain("service role");
    expect(a02.disclosure.irreversible.join(" ")).toContain("wardensec-base and wardensec-base-deploy never take it");
    expect(a02.disclosure.willNot).toContain("leave your session in the release store after A02 reports done");
    expect(a02.disclosure.willNot?.join(" ") ?? "").not.toContain("once the install service exists");
    expect(a02.disclosure.willNot?.join(" ") ?? "").not.toContain("run anything in your name");
    // A local act declares no change rows: AWS's own change list is shown at each step instead.
    expect(a02.disclosure.changes).toEqual([]);
    expect(actIssues(a02)).toEqual([]);
  });

  it("renders a header that says where it creates, what it costs and what a failure does", () => {
    const card = renderCard({
      act: a02,
      total: 24,
      actor: "arn:aws:sts::111122223333:assumed-role/Admin/you",
      sessionNote: "expiring in 1 h",
      release: "v0.0.0-test",
      capabilitiesSha256: null,
      actsSha256: null,
    });
    expect(card).toContain("CREATES  in your account and Region, with your own session and as Wardensec-Deploy:");
    expect(card).not.toContain("CREATES  this happens on your machine");
    expect(card).not.toMatch(/COSTS {6}~\$0\.00/);
    expect(card).not.toContain("IF IT FAILS  Nothing here submits anything to AWS");
    expect(a02.disclosure.retains).toContainEqual(
      expect.objectContaining({ logicalId: "FenceDenyPolicy", type: "AWS::IAM::ManagedPolicy" }),
    );
    expect(card).toContain("RETAINS    on delete:");
    expect(card).toContain("WILL USE     cloudformation:CreateChangeSet");
  });
  it("groups long resource lists by stack and execution context", () => {
    const card = renderCard({
      act: a02,
      total: 20,
      actor: "your AWS session",
      sessionNote: "active",
      release: "v0.0.0-test",
      capabilitiesSha256: null,
      actsSha256: null,
      long: true,
    });
    const creates = (card.split("CREATES")[1]?.split("MODIFIES")[0] ?? "").replace(/\s+/g, " ");
    expect(creates.match(/as Wardensec-Deploy inside a deploy window/g)).toHaveLength(2);
    for (const resource of a02.disclosure.creates) {
      expect(creates).toContain(`${resource.logicalId} (${resource.type})`);
    }
  });
});
