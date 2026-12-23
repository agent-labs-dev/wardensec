import { readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { HUB, inventory, ROOT, templateBody } from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import { LEFT_BY_DELETE } from "../../footprint/survivors.js";
import { KEEPER_DECIDES, STACK_RETAINS, SURVIVOR_SENTENCES, survivorsOf, type TrailFacts } from "./survivors.js";

// (step 6 and 4.4; 2.7 step 8): what an uninstall leaves is said before anything starts, derived from the inventory and
// the trail facts, and is exactly what the stacks really leave.

const TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/wardensec-trail";
const trail = (other: number | null, created = true): TrailFacts => ({
  place: HUB,
  arn: TRAIL_ARN,
  warden_created: created,
  other_trails: other,
});

const names = (inv: InstallInventory, ...a: Parameters<typeof survivorsOf> extends [unknown, ...infer R] ? R : never) =>
  survivorsOf(inv, ...a).survivors.map((s) => `${s.name}:${s.reason}`);

describe("the survivors", () => {
  it("keeps the ledger buckets and their key, and the trail when it is the account's only trail", () => {
    const inv = inventory();
    const r = survivorsOf(inv, trail(0));
    expect(r.survivors.map((s) => `${s.name}:${s.reason}`).sort()).toEqual(
      [
        "AuthorityBucket:object_lock",
        ...(inv.rows.some((row) => row.name === "ImageCacheRule")
          ? ["AWSServiceRoleForECRPullThroughCache:ecr_service_linked_role"]
          : []),
        "CodeSigningProfile:canceled_signing_profile",
        "EdgeLogBucket:access_logs",
        "StateBucket:object_lock",
        "SecretsKey:scheduled_secrets_key",
        "LogsKey:scheduled_secrets_key",
        "LedgerKey:ledger_key",
        "LedgerKeyAlias:ledger_key",
        "OidcProvider:keeper_decides",
        "PodIdentityAgent:keeper_decides",
        "wardensec-trail:only_trail",
      ].sort(),
    );
    expect(r.trail).toEqual({ state: "kept", reason: "only_trail" });
    const t = r.survivors.find((s) => s.name === "wardensec-trail");
    expect(t).toMatchObject({ kind: "AWS::CloudTrail::Trail", id: TRAIL_ARN, place: HUB, quarantined: false });
  });

  it("names the ECR service-linked role only when the installed gate has a cache rule", () => {
    const inv = inventory();
    const rows = inv.rows.filter((row) => row.name !== "ImageCacheRule");
    expect(names({ ...inv, rows })).not.toContain("AWSServiceRoleForECRPullThroughCache:ecr_service_linked_role");
    expect(
      names({
        ...inv,
        rows: [
          ...rows,
          {
            place: HUB,
            kind: "AWS::ECR::PullThroughCacheRule",
            name: "ImageCacheRule",
            id: "wardensec-cache",
            part: "gate",
            origin: "stack:wardensec-gate",
            why: null,
            usd_month: null,
            usd_basis: "",
            uninstall: "removed",
            state: "present",
            quarantined: false,
          },
        ],
      }),
    ).toContain("AWSServiceRoleForECRPullThroughCache:ecr_service_linked_role");
  });

  it("removes the trail by default when the account has another, and the keeper may choose either way", () => {
    const inv = inventory();
    expect(survivorsOf(inv, trail(2)).trail).toEqual({
      state: "removed",
      place: HUB,
      arn: TRAIL_ARN,
      leaves_none: false,
    });
    expect(names(inv, trail(2))).not.toContain("wardensec-trail:only_trail");
    expect(survivorsOf(inv, trail(2), "keep").trail).toEqual({ state: "kept", reason: "trail_kept" });
    expect(names(inv, trail(2), "keep")).toContain("wardensec-trail:trail_kept");
    // Removing the only trail is the keeper's explicit choice, and the outcome says it leaves none.
    expect(survivorsOf(inv, trail(0), "remove").trail).toEqual({
      state: "removed",
      place: HUB,
      arn: TRAIL_ARN,
      leaves_none: true,
    });
  });

  it("never removes a trail when the other-trail count was not read, nor one the install did not create", () => {
    const inv = inventory();
    expect(survivorsOf(inv, trail(null), "remove").trail).toEqual({ state: "kept", reason: "only_trail" });
    expect(survivorsOf(inv, trail(0, false)).trail).toEqual({ state: "none" });
    expect(names(inv, trail(0, false))).not.toContain("wardensec-trail:only_trail");
    expect(survivorsOf(inv, null).trail).toEqual({ state: "not_read" });
    expect(survivorsOf(inv).trail).toEqual({ state: "none" });
    expect(() =>
      survivorsOf(inv, { ...trail(0), arn: "arn:aws:cloudtrail:us-east-1:999999999999:trail/wardensec-trail" }),
    ).toThrow();
    expect(() =>
      survivorsOf(inv, { ...trail(0), arn: "arn:aws:cloudtrail:us-east-1:111111111111:trail/other" }),
    ).toThrow();
  });

  it("separates retained records from resources the plan deletes", () => {
    const got = names(inventory());
    for (const gone of [
      "SpoolBucket",
      "AdvisoriesBucket",
      "SignedCodeBucket",
      "LedgerLogGroup",
      "SecretsKeyAlias",
      "Zone",
    ]) {
      expect(got.some((n) => n.startsWith(`${gone}:`))).toBe(false);
    }
    // marks the bucket policies retained, but nothing retains them on stack deletion: they are not survivors.
    expect(got.some((n) => n.startsWith("StateBucketPolicy:"))).toBe(false);
  });

  it("names what the tag search found that no template declares, quarantined, for a person to look at", () => {
    const stray = "arn:aws:iam::111111111111:role/wardensec‮evil";
    const r = survivorsOf(inventory({ tagged: [{ arn: stray }] }));
    const u = r.survivors.filter((s) => s.reason === "undeclared");
    expect(u).toHaveLength(1);
    expect(u[0]?.quarantined).toBe(true);
    expect(u[0]?.id).toMatch(/^arn:aws:iam::111111111111:role\/wardensec/);
  });

  it("has a sentence for every reason", () => {
    for (const s of survivorsOf(inventory({ tagged: [{ arn: "arn:aws:sns:us-east-1:111111111111:x" }] }), trail(0))
      .survivors) {
      expect(SURVIVOR_SENTENCES[s.reason]).toMatch(/^[A-Z].*\.$/);
    }
  });

  it("knows every resource a template retains on stack deletion (checked against the templates)", () => {
    const retained = new Set<string>();
    for (const f of readdirSync(join(ROOT, "infra/cloudformation"))) {
      const m = /^wardensec-(.+)\.yaml$/.exec(f);
      if (m === null) continue;
      const body = templateBody(m[1] as string) as { Resources: Record<string, { DeletionPolicy?: string }> };
      for (const [id, r] of Object.entries(body.Resources)) {
        if (r.DeletionPolicy === "Retain" || r.DeletionPolicy === "RetainExceptOnCreate") retained.add(`${m[1]}/${id}`);
      }
    }
    // The retired address-stack zone remains in the inventory for older installs. The ECS revisions
    // and edge association are retained during replacement and cleaned separately at uninstall.
    const current = [...STACK_RETAINS].filter((key) => key !== "address/Zone");
    expect([...current, ...LEFT_BY_DELETE, "edge/WebAclAlbAssociation"].sort()).toEqual([...retained].sort());
    for (const k of KEEPER_DECIDES) expect(STACK_RETAINS.has(k)).toBe(true);
  });
});

it("gives every retained applier bucket and policy its own published disposition and lists only declared trails", async () => {
  const { staysText, uninstallPlan, uninstallPlanText } = await import("../../footprint/uninstall-plan.js");
  const ecs = inventory({ ecs: true });
  const sample = ecs.rows.find((row) => row.name === "StateBucket");
  if (!sample) throw new Error("missing state bucket fixture");
  const rows: (typeof sample)[] = [];
  const { readFileSync } = await import("node:fs");
  const published = JSON.parse(readFileSync(join(ROOT, "data/site/install-inventory.json"), "utf8"));
  const trails = [];
  const retained = [];
  const reasons = new Set<string>();
  for (const file of readdirSync(join(ROOT, "infra/cloudformation"))) {
    const part = /^wardensec-(.+)\.yaml$/.exec(file)?.[1];
    if (!part) continue;
    const body = templateBody(part) as { Resources: Record<string, { Type: string; DeletionPolicy?: string }> };
    for (const [name, resource] of Object.entries(body.Resources)) {
      const entry = { template: file, logical_id: name, type: resource.Type };
      if (resource.Type === "AWS::CloudTrail::Trail") trails.push(entry);
      if (resource.DeletionPolicy !== "Retain" && resource.DeletionPolicy !== "RetainExceptOnCreate") continue;
      retained.push(entry);
      if (part !== "applier") continue;
      const id = `wardensec-${name.startsWith("Applier") ? "apply" : "templates"}-${HUB.account}-${HUB.region}-abcd2345`;
      rows.push({ ...sample, name, id, kind: resource.Type, origin: "stack:wardensec-applier", part: "applier" });
      const reason = published.applier_dispositions[name];
      const topics: Record<string, RegExp> = {
        ApplierJournal: /journal keeps deployment claims and results/i,
        ApplierJournalCustody: /journal policy keeps deployment records/i,
        DeploymentArtifacts: /artifacts bucket keeps deployment templates and code/i,
        DeploymentArtifactCustody: /artifacts policy protects the stored templates and code/i,
      };
      expect(reason, name).toMatch(topics[name] ?? /$^/);
      expect(reason).not.toMatch(/cluster|something Warden/);
      expect(reason.includes("policy")).toBe(resource.Type === "AWS::S3::BucketPolicy");

      reasons.add(reason);
    }
  }
  expect(reasons.size).toBe(4);
  const inv = { ...ecs, rows };
  const plan = uninstallPlan({ inventory: inv, defend: { on: false, live_items: 0 } });
  for (const report of [uninstallPlanText(plan), staysText(plan, inv)]) {
    for (const row of rows) {
      const reason = published.applier_dispositions[row.name];
      expect(
        report.some((line) => line.includes(row.id) && line.includes(reason)),
        row.name,
      ).toBe(true);
    }
  }
  expect(published.trails).toEqual(trails);
  expect(published.template_retention).toHaveLength(retained.length);
  for (const entry of retained) expect(published.template_retention).toContainEqual(expect.objectContaining(entry));
});
