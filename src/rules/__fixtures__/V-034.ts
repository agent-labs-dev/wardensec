// V-034 scenarios for src/rules/core/V-034.test.ts and the generated fixtures/rules/V-034/* files. Endpoint records are
// shaped as normalise/kinds.ts leaves them from the ai-surface collector's pages (ARN hash, closed Tooling and
// AuthType, CorsOpen); coding-agent identities are IAM roles and users carrying the normaliser's trusted AgentClass.
// Nothing here names a real estate.
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  RUN_ID,
  receipt,
  resetCounters,
} from "./estate.js";
import {
  ADMIN_ARN,
  doc,
  h,
  type RuleFixtureInput,
  roleRecord,
  S3_READ_DOC,
  statement,
  userRecord,
  WILDCARD_ADMIN_DOC,
} from "./V-010.js";

export type Tooling = "model-server" | "mcp-server" | "agent-builder" | "agent-ui" | "notebook" | "ml-platform";

export interface EndpointOpts {
  tooling: Tooling;
  auth: "NONE" | "AWS_IAM";
  cors?: boolean;
  region?: string;
}

export function functionArn(name: string, region: string = REGION): string {
  return `arn:aws:lambda:${region}:${ACCOUNT}:function:${name}`;
}

// An ai.endpoint record as the normaliser leaves it.
export function endpointRecord(name: string, o: EndpointOpts): EvidenceRecord {
  const region = o.region ?? REGION;
  const arn = functionArn(name, region);
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    Tooling: o.tooling,
    AuthType: o.auth,
    CorsOpen: o.cors === true,
  };
  return {
    eid: eidFor("ai.endpoint", ACCOUNT, region as never, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "ai.endpoint",
    source: {
      api: "lambda:ListFunctionUrlConfigs",
      account: ACCOUNT,
      region: region as never,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: "AWS::Lambda::Url", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

// The same identity record with the keys the normaliser adds from the name and path.
function withClass(r: EvidenceRecord, extra: Record<string, JsonValue>): EvidenceRecord {
  const material = { ...r.material, ...extra };
  return { ...r, material, ahash: ahashOf(material, r.fingerprints) };
}

export interface AgentOpts {
  attached?: string[];
  inline?: Record<string, JsonValue>[];
  quarantined?: boolean;
  // Not a coding agent: the same grants without the class.
  plain?: boolean;
}

export function agentRole(name: string, o: AgentOpts = {}): EvidenceRecord {
  const base = roleRecord(name, {
    attached: o.attached ?? [],
    inline: o.inline ?? [],
  });
  return withClass(base, {
    RoleClass: "customer",
    ...(o.plain === true ? {} : { AgentClass: "coding_agent" }),
    ...(o.quarantined === true ? { QuarantineDeleteAfter: "2026-10-01T00:00:00Z" } : {}),
  });
}

export function agentUser(name: string, o: AgentOpts = {}): EvidenceRecord {
  const base = userRecord(name, { attached: o.attached ?? [], inline: o.inline ?? [] });
  return withClass(base, {
    ...(o.plain === true ? {} : { AgentClass: "coding_agent" }),
    ...(o.quarantined === true ? { QuarantineDeleteAfter: "2026-10-01T00:00:00Z" } : {}),
  });
}

export function aiInput(evidence: EvidenceRecord[], withReceipt = true) {
  return baseInput({
    evidence,
    receipts: withReceipt ? [...healthyReceipts(), receipt("ai-surface")] : healthyReceipts(),
  });
}

export function v034Fixtures(): readonly { path: string; fixture: RuleFixtureInput }[] {
  resetCounters();
  return [
    {
      path: "fixtures/rules/V-034/pos/open-urls-by-tooling-class.json",
      fixture: {
        name: "function URLs without authentication on an MCP server, a model server and a chat front end; a signed one beside them",
        rule_id: "V-034",
        kind: "positive",
        input: aiInput([
          endpointRecord("mcp-server-tools", { tooling: "mcp-server", auth: "NONE", cors: true }),
          endpointRecord("ollama-gateway", { tooling: "model-server", auth: "NONE" }),
          endpointRecord("open-webui-front", { tooling: "agent-ui", auth: "NONE" }),
          endpointRecord("vllm-signed", { tooling: "model-server", auth: "AWS_IAM" }),
        ]),
        expect: {
          findings: 3,
          severities: { "*": "high" },
          facts: [{ check: "ENDPOINT_OPEN", tooling: "mcp-server", auth_type: "NONE", cors_open: true }],
          titles: ["AI or agent tooling reachable from the internet without authentication"],
        },
      },
    },
    {
      path: "fixtures/rules/V-034/pos/coding-agent-with-admin.json",
      fixture: {
        name: "a coding-agent role with a hand-written *:* and a coding-agent user with AdministratorAccess",
        rule_id: "V-034",
        kind: "positive",
        input: aiInput([
          agentRole("claude-code-ci", { inline: [WILDCARD_ADMIN_DOC] }),
          agentUser("codex-bot", { attached: [ADMIN_ARN] }),
        ]),
        expect: {
          findings: 2,
          severities: { "*": "high" },
          facts: [
            { check: "AGENT_WRITE_ACCESS", tier: "admin", principal_kind: "role" },
            { check: "AGENT_WRITE_ACCESS", tier: "admin", principal_kind: "user" },
          ],
          titles: ["AI coding agent identity with administrative or escalation access"],
        },
      },
    },
    {
      path: "fixtures/rules/V-034/neg/iam-urls-scoped-agents-and-quarantine.json",
      fixture: {
        name: "signed URLs, a coding agent scoped to reads, a quarantined one, and an admin role that is not an agent",
        rule_id: "V-034",
        kind: "negative",
        input: aiInput([
          endpointRecord("mcp-signed", { tooling: "mcp-server", auth: "AWS_IAM", cors: true }),
          endpointRecord("notebook-signed", { tooling: "notebook", auth: "AWS_IAM" }),
          agentRole("cursor-reader", { inline: [S3_READ_DOC] }),
          agentRole("devin-old", { inline: [WILDCARD_ADMIN_DOC], quarantined: true }),
          agentRole("deployer-admin", { inline: [WILDCARD_ADMIN_DOC], plain: true }),
          agentUser("aider-scoped", { inline: [doc(statement(["s3:GetObject"]))] }),
        ]),
        expect: { findings: 0, unobserved: false },
      },
    },
    {
      path: "fixtures/rules/V-034/empty/ai-surface-receipt-failed.json",
      fixture: {
        name: "the ai-surface receipt failed, so an open-looking record cannot be read as a verdict",
        rule_id: "V-034",
        kind: "empty",
        input: baseInput({
          evidence: [endpointRecord("mcp-server-tools", { tooling: "mcp-server", auth: "NONE" })],
          receipts: [...healthyReceipts(), receipt("ai-surface", { status: "FAILED", reason: "AccessDenied" })],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
