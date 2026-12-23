import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { Finding as FindingSchema } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import { ADMIN_ARN, S3_READ_DOC, WILDCARD_ADMIN_DOC } from "../__fixtures__/V-010.js";
import { agentRole, agentUser, aiInput, endpointRecord, functionArn, v034Fixtures } from "../__fixtures__/V-034.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { loadTemplates } from "../templates.js";
import { TITLES, V034, V034_CHECKS } from "./V-034.js";

function run(input: ReturnType<typeof aiInput>) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const out = runEngine([V034], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-034 AI and agent surface: ENDPOINT_OPEN", () => {
  it("flags an open function URL and cites exactly the fields it judged", () => {
    const rec = endpointRecord("mcp-server-tools", { tooling: "mcp-server", auth: "NONE", cors: true });
    const out = run(aiInput([rec]));
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as NonNullable<(typeof out.findings)[0]>;
    expect(f).toMatchObject({
      rule_id: "V-034",
      mode: "state",
      state: "NEW",
      title: TITLES.ENDPOINT_OPEN,
      remediation_template: "R-13",
      severity: { floor: "high", ceiling: "high", assigned: "high" },
      exposure: { internet: true, external_principal: false },
      attack: { attck: ["T1190"], sources: ["aws SP-05"] },
    });
    expect(f.facts).toEqual({
      check: V034_CHECKS.endpoint,
      tooling: "mcp-server",
      auth_type: "NONE",
      cors_open: true,
      endpoint_h: rec.resource.stable_id_h,
    });
    expect(f.evidence).toEqual([
      {
        ref: rec.eid,
        fields: ["material.AuthType", "material.Tooling", "material.CorsOpen"],
        ahash_at_eval: rec.ahash,
      },
    ]);
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V034.fingerprint(f)).toBe(f.fingerprint);
  });

  it("ranks every class HIGH: an open URL is the internet's whatever it serves, and the class rides as a fact", () => {
    const out = run(
      aiInput(
        (["model-server", "mcp-server", "agent-builder", "notebook", "agent-ui", "ml-platform"] as const).map((t) =>
          endpointRecord(`fn-${t}`, { tooling: t, auth: "NONE" }),
        ),
      ),
    );
    expect(out.findings.map((f) => [f.facts.tooling, f.severity.floor]).sort()).toEqual(
      ["agent-builder", "agent-ui", "mcp-server", "ml-platform", "model-server", "notebook"].map((t) => [t, "high"]),
    );
  });

  it("is silent for a signed URL, and CORS changes no severity", () => {
    const out = run(
      aiInput([
        endpointRecord("signed", { tooling: "model-server", auth: "AWS_IAM", cors: true }),
        endpointRecord("open", { tooling: "notebook", auth: "NONE", cors: false }),
        endpointRecord("open-cors", { tooling: "notebook", auth: "NONE", cors: true }),
      ]),
    );
    expect(out.findings).toHaveLength(2);
    expect(new Set(out.findings.map((f) => f.severity.floor))).toEqual(new Set(["high"]));
  });

  it("calibrates inside the band: the internet modifier is recorded and clamped at the HIGH ceiling", () => {
    const out = run(aiInput([endpointRecord("ui", { tooling: "agent-ui", auth: "NONE" })]));
    const [f] = calibrateAll(out.findings, new Map(), ["core"]).findings;
    expect(f?.severity).toEqual({ floor: "high", ceiling: "high", assigned: "high", reasons: ["internet"] });
  });

  it("keys the fingerprint on the endpoint: stable across runs, distinct per function and region", () => {
    const a = run(aiInput([endpointRecord("a", { tooling: "mcp-server", auth: "NONE" })])).findings[0];
    const again = run(aiInput([endpointRecord("a", { tooling: "mcp-server", auth: "NONE", cors: true })])).findings[0];
    const b = run(aiInput([endpointRecord("b", { tooling: "mcp-server", auth: "NONE" })])).findings[0];
    expect(a?.fingerprint).toBe(again?.fingerprint);
    expect(a?.fingerprint).not.toBe(b?.fingerprint);
    expect(functionArn("a")).not.toBe(functionArn("a", "us-west-2"));
  });

  it("is UNOBSERVED, never clean, when the ai-surface collector failed (I9)", () => {
    const out = run(
      baseInput({
        evidence: [endpointRecord("open", { tooling: "mcp-server", auth: "NONE" })],
        receipts: [...healthyReceipts(), receipt("ai-surface", { status: "FAILED", reason: "AccessDenied" })],
      }),
    );
    expect(out.findings).toEqual([]);
    expect(out.unobserved.map((u) => u.need)).toContain("ai.endpoint");
  });

  it("is UNOBSERVED when there is no ai-surface receipt at all", () => {
    const out = run(aiInput([endpointRecord("open", { tooling: "mcp-server", auth: "NONE" })], false));
    expect(out.findings).toEqual([]);
  });
});

describe("V-034 AI and agent surface: AGENT_WRITE_ACCESS", () => {
  it("flags a coding-agent role and user whose grants resolve to admin", () => {
    const role = agentRole("claude-code-ci", { inline: [WILDCARD_ADMIN_DOC] });
    const user = agentUser("codex-bot", { attached: [ADMIN_ARN] });
    const out = run(aiInput([role, user]));
    expect(out.findings.map((f) => f.facts)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ check: "AGENT_WRITE_ACCESS", tier: "admin", principal_kind: "role" }),
        expect.objectContaining({ check: "AGENT_WRITE_ACCESS", tier: "admin", principal_kind: "user" }),
      ]),
    );
    expect(out.findings).toHaveLength(2);
    for (const f of out.findings) {
      expect(f).toMatchObject({
        title: TITLES.AGENT_WRITE_ACCESS,
        severity: { floor: "high" },
        exposure: { internet: false, external_principal: false },
        attack: { attck: ["T1078.004"] },
      });
      expect(V034.fingerprint(f)).toBe(f.fingerprint);
    }
  });

  it("leaves alone a scoped agent, a quarantined one, a non-agent admin and a role that is not customer-made", () => {
    const sl = agentRole("copilot-slr", { inline: [WILDCARD_ADMIN_DOC] });
    sl.material.RoleClass = "service_linked";
    const out = run(
      aiInput([
        agentRole("cursor-reader", { inline: [S3_READ_DOC] }),
        agentRole("devin-old", { inline: [WILDCARD_ADMIN_DOC], quarantined: true }),
        agentRole("platform-admin", { inline: [WILDCARD_ADMIN_DOC], plain: true }),
        sl,
      ]),
    );
    expect(out.findings).toEqual([]);
  });

  it("is UNOBSERVED when the iam receipt failed", () => {
    const out = run(
      baseInput({
        evidence: [agentRole("claude-code-ci", { inline: [WILDCARD_ADMIN_DOC] })],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
          receipt("ai-surface"),
        ],
      }),
    );
    expect(out.findings).toEqual([]);
  });
});

describe("V-034 contract", () => {
  it("does not infer ECS or Bedrock agent inventory from Lambda receipts", () => {
    const out = run(aiInput([]));
    expect(out.unobserved.map((gap) => gap.check)).toEqual(
      expect.arrayContaining(["ECS_AGENT_INVENTORY", "BEDROCK_AGENT_INVENTORY"]),
    );
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-034.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|material\.name|tags/);
  });

  it("satisfies the rule contract, its catalog row and its remediation template", () => {
    expect(ruleContractViolations(V034)).toEqual([]);
    expect(catalogMismatches(V034, catalogEntry(loadCatalog(), "V-034"))).toEqual([]);
    expect(loadTemplates().templates["R-13"]?.for).toContain("V-034");
  });

  it("runs its generated fixtures green, and the scenario file names exactly the rule's fixture set", () => {
    const declared = [...V034.fixtures.positive, ...V034.fixtures.negative, ...V034.fixtures.empty].sort();
    expect(
      v034Fixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const [kind, paths] of Object.entries(V034.fixtures)) {
      for (const path of paths) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe("V-034");
        expect(runFixture(V034, fixture).failures).toEqual([]);
      }
    }
  });
});
