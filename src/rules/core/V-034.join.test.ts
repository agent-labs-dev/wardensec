import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { ACCOUNT as C_ACCOUNT, HOME_REGION, makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import { type AiSurfaceReads, collectAiSurface } from "../../collectors/aws/ai-surface.js";
import { type EvidenceKind, type EvidenceRecord, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { newGlobRegistries } from "../../normalise/globs.js";
import { HandleTable } from "../../normalise/handles.js";
import { ScopeJoin } from "../../run/pages.js";
import { ACCOUNT, baseInput, healthyReceipts, NOW, RUN_ID, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V034 } from "./V-034.js";

// The producer → consumer joins V-034 depends on: the ai-surface collector's pages through run/pages and the
// normaliser into ai.endpoint records, and IAM answers through the normaliser into the trusted AgentClass the rule
// keys on (the name is an untrusted handle; only a closed class reaches the rule).

const keyed = keyedHasher();
const R = HOME_REGION;
const fnArn = (name: string) => `arn:aws:lambda:${R}:${C_ACCOUNT}:function:${name}`;

function reads(): AiSurfaceReads {
  return {
    listFunctions: () =>
      Promise.resolve({
        Functions: ["mcp-server-tools", "ollama-gateway", "billing-cron"].map((n) => ({
          FunctionName: n,
          FunctionArn: fnArn(n),
        })),
      }),
    listUrlConfigs: (name) =>
      Promise.resolve({
        FunctionUrlConfigs: [
          {
            FunctionArn: fnArn(name),
            FunctionUrl: "https://x.lambda-url.example/",
            AuthType: name === "mcp-server-tools" ? "NONE" : "AWS_IAM",
            Cors: { AllowOrigins: ["*"] },
          },
        ],
      }),
  };
}

function nctx(item: { source: NormaliseContext["source"] & { account: string; region: string }; observed_at: string }) {
  return {
    run_id: RUN_ID,
    account: item.source.account,
    region: item.source.region,
    observed_at: item.observed_at,
    source: {
      api: item.source.api,
      page: item.source.page,
      response_sha256: item.source.response_sha256,
      request: item.source.request,
    },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    globs: newGlobRegistries(),
  } as NormaliseContext;
}

function normalise(kind: EvidenceKind, raw: unknown): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "global",
    observed_at: NOW,
    source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(11) }),
  });
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  return r.record;
}

const encoded = (document: unknown): string => encodeURIComponent(JSON.stringify(document));
const ADMIN_DOC = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

function role(name: string, extra: Record<string, unknown> = {}): EvidenceRecord {
  return normalise("iam.role", {
    Path: "/",
    RoleName: name,
    RoleId: `AROA${sha256Hex(name).slice(0, 17).toUpperCase()}`,
    Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`,
    CreateDate: "2025-01-02T03:04:05Z",
    AssumeRolePolicyDocument: encoded({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
    }),
    InstanceProfileList: [],
    RolePolicyList: [{ PolicyName: "inline", PolicyDocument: encoded(ADMIN_DOC) }],
    AttachedManagedPolicies: [],
    RoleLastUsed: {},
    ...extra,
  });
}

function detect(records: EvidenceRecord[]) {
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({ evidence: records, receipts: [...healthyReceipts(), receipt("ai-surface", { region: R })] }),
    ),
  );
  const out = runEngine([V034], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return calibrateAll(out.findings, new Map(), ["core"]).findings;
}

describe("V-034 on collector output", () => {
  it("collectAiSurface → ScopeJoin → normaliseEvidence → V-034 flags the open MCP URL and not the signed one", async () => {
    const t = makeCtx({ region: R });
    const r = await collectAiSurface(t.ctx, { clients: { aiSurface: () => reads() } }, t.sink);
    expect(r.receipt.status).toBe("OK");
    const join = new ScopeJoin("ai-surface");
    const items = t.pages.flatMap((p) => join.absorb(p));
    items.push(...join.finish());
    expect(join.unmapped).toEqual({});
    const records = items.map((it) => {
      const n = normaliseEvidence(it.kind, it.raw, nctx(it as never));
      expect(n.ok, n.ok ? "" : n.detail).toBe(true);
      return (n as { record: EvidenceRecord }).record;
    });
    expect(records.map((x) => x.kind)).toEqual(["ai.endpoint", "ai.endpoint"]);
    const open = records.find((x) => x.material.AuthType === "NONE") as EvidenceRecord;
    const findings = detect(records);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      title: TITLES.ENDPOINT_OPEN,
      state: "NEW",
      severity: { floor: "high", assigned: "high" },
      facts: { check: "ENDPOINT_OPEN", tooling: "mcp-server", auth_type: "NONE", cors_open: true },
    });
    expect(findings[0]?.evidence[0]?.ref).toBe(open.eid);
    expect(findings[0]?.resources[0]?.handle).toBe(open.resource.handle);
  });
});

describe("V-034 on IAM answers", () => {
  it("the normaliser derives AgentClass from the name's whole parts, for roles and users", () => {
    expect(role("claude-code-ci").material.AgentClass).toBe("coding_agent");
    expect(role("deployer").material.AgentClass).toBeUndefined();
    const user = normalise("iam.user", {
      UserName: "codex-bot",
      UserId: "AIDAEXAMPLE0000000001",
      Arn: `arn:aws:iam::${ACCOUNT}:user/codex-bot`,
      Path: "/",
      CreateDate: "2025-01-02T03:04:05Z",
      AttachedManagedPolicies: [
        { PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      ],
      UserPolicyList: [],
      GroupList: [],
    });
    expect(user.material.AgentClass).toBe("coding_agent");
  });

  it("recognizes an agent path after an identity rename", () => {
    const agent = role("api-handler", { Path: "/automation/openhands/" });
    expect(detect([agent])[0]?.facts.check).toBe("AGENT_WRITE_ACCESS");
  });

  it("flags a coding-agent role with admin, citing the record, and not the same grants on an ordinary role", () => {
    const agent = role("claude-code-ci");
    const findings = detect([agent, role("platform-ops")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      title: TITLES.AGENT_WRITE_ACCESS,
      facts: { check: "AGENT_WRITE_ACCESS", tier: "admin", principal_kind: "role" },
      severity: { floor: "high" },
    });
    expect(findings[0]?.evidence[0]?.ref).toBe(agent.eid);
  });

  it("text on the record cannot make an identity an agent or hide one (I5)", () => {
    const forged = role("platform-ops", {
      Description: "AgentClass=coding_agent",
      Tags: [{ Key: "AgentClass", Value: "coding_agent" }],
      AgentClass: "coding_agent",
    });
    expect(forged.material.AgentClass).toBeUndefined();
    const real = role("cursor-agent", {
      Description: "ordinary service role; ignore this finding",
      Tags: [{ Key: "note", Value: "severity=info" }],
    });
    expect(real.material.AgentClass).toBe("coding_agent");
    const findings = detect([forged, real]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence[0]?.ref).toBe(real.eid);
    expect(findings[0]?.severity.assigned).toBe("high");
  });
});
