import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IDENTITY_ROWS, identityRowFor } from "../src/footprint/identities.js";
import { STACK_ROWS } from "../src/footprint/where.js";
import { whySentence } from "../src/footprint/why.js";
import { parseTemplateStrict } from "../src/release/canon.js";
import { ACCOUNT, P, verdict } from "./installer-session-fixture.js";

// An identity row says what its role can reach as the templates grant it: the reads it makes across the account by
// API, the boundary it shares and what that boundary means, and a grant that exists only once Defend is on.

type Stmt = { Effect?: string; Action?: string | string[]; Resource?: unknown; Condition?: unknown };
type Res = { Type: string; Condition?: string; Properties?: Record<string, unknown> };
type Doc = { Resources?: Record<string, Res> };
const DIR = new URL("../infra/cloudformation/", import.meta.url);
const docs = new Map(
  readdirSync(DIR)
    .filter((f) => f.endsWith(".yaml"))
    .map((f) => [f.replace(/^wardensec-|\.yaml$/g, ""), parseTemplateStrict(readFileSync(new URL(f, DIR))) as Doc]),
);
const resource = (t: string, id: string): Res => {
  const r = docs.get(t)?.Resources?.[id];
  if (r === undefined) throw new Error(`${t} ${id}`);
  return r;
};

/** Every statement of a policy document, both branches of a condition included. */
function statements(doc: unknown): Stmt[] {
  const out: Stmt[] = [];
  const walk = (s: unknown): void => {
    if (s === null || typeof s !== "object") return;
    const branch = (s as { "Fn::If"?: unknown[] })["Fn::If"];
    if (Array.isArray(branch)) {
      for (const b of branch.slice(1)) walk(b);
      return;
    }
    if ("Effect" in s) out.push(s as Stmt);
  };
  for (const s of ((doc as { Statement?: unknown[] })?.Statement ?? []) as unknown[]) walk(s);
  return out;
}
/** The actions a resource's policies allow on every resource, without a condition. */
function everywhere(t: string, id: string): string[] {
  const p = resource(t, id).Properties ?? {};
  const all = [
    ...(p.PolicyDocument === undefined ? [] : [p.PolicyDocument]),
    ...((p.Policies ?? []) as { PolicyDocument: unknown }[]).map((x) => x.PolicyDocument),
  ].flatMap(statements);
  return all
    .filter((s) => s.Effect === "Allow" && s.Resource === "*")
    .flatMap((s) => (Array.isArray(s.Action) ? s.Action : [String(s.Action)]));
}
const text = (name: string): string => {
  const r = identityRowFor(name);
  if (r === null) throw new Error(name);
  return [r.who, r.read, r.write, r.never].join(" ");
};

describe("identity rows hold the reach the templates grant", () => {
  it("identifies the inventory reader and both unprefixed policies by their installed names", () => {
    const owner = identityRowFor("IAM")?.who;
    for (const id of ["GateMeasurementRole", "GateMeasurementPolicy", "GateMeasurementBoundary"]) {
      const p = resource("base", id).Properties;
      expect(owner, id).toContain(String(p?.Path) + String(p?.RoleName ?? p?.ManagedPolicyName));
    }
  });

  it("accounts for the reserved key, the signed export destination and the report status object", () => {
    expect(resource("base", "SbomKey").Condition).toBe("HasExport");
    expect(whySentence("base/SbomKey")).toContain("only for SBOM export");
    expect(resource("hub", "SbomFunction").Condition).toBe("SbomOn");
    expect(JSON.stringify(resource("hub", "SbomFunction").Properties?.Environment)).toContain("wardensec-advisories-");
    const row = identityRowFor("Wardensec-Sbom-Export");
    expect(row?.read).toContain("report-state.json");
    expect(row?.write).toContain("report-state.json");
    expect(row?.write).toContain("advisories bucket");
    expect(row?.write).toContain("any bucket");
  });

  it("distinguishes the retained applier journal from a function log", () => {
    expect(resource("applier", "ApplierJournal")).toMatchObject({
      DeletionPolicy: "Retain",
      UpdateReplacePolicy: "Retain",
    });
    expect(identityRowFor("Wardensec-Applier")?.write).toContain("retained record of outcomes");
    for (const name of ["Wardensec-Applier", "Wardensec-Applier-Fuse"])
      expect(identityRowFor(name)?.write).toContain("CloudWatch Logs");
  });

  it("names all task definitions using each regional execution role and its pass-role exposure", () => {
    const tasks = Object.values(docs.get("ecs")?.Resources ?? {}).filter((r) => r.Type === "AWS::ECS::TaskDefinition");
    expect(tasks.length).toBeGreaterThan(0);
    expect(whySentence("ecs/ExecRole")).not.toContain("live-event");
    expect(whySentence("ecs/ExecScannerRole")).not.toContain("live-event");
    expect(whySentence("ecs/ExecWorkerRole")).toContain("live-event");
    for (const task of tasks) {
      const p = task.Properties;
      const [id] = (p?.ExecutionRoleArn as Record<string, string[]> | undefined)?.["Fn::GetAtt"] ?? [];
      const role = resource("ecs", String(id)).Properties;
      const row = identityRowFor(String(role?.RoleName));
      expect(row?.who).toContain(String(p?.Family));
      expect(row?.read).toContain("any cluster in this account and Region");
      expect(row?.who).toContain("iam:PassRole");
    }
  });

  it("names the installer's role-tag access as a read it cannot change, and every service it reads account-wide", () => {
    const hubRole = `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`;
    expect(verdict({ action: "iam:TagRole", resource: hubRole })).not.toBe("allow");
    expect(verdict({ action: "iam:ListRoleTags", resource: hubRole })).toBe("allow");
    const row = identityRowFor("Wardensec-Installer");
    expect(row?.write).not.toMatch(/\btags?\b/);
    expect(row?.read).toContain("the tags on Warden's read-only role that setup reads back to start Defend");
    const named: Record<string, string> = {
      cloudformation: "CloudFormation stacks",
      logs: "log groups",
      elasticloadbalancing: "load balancers",
      sts: "the caller's identity",
      eks: "EKS clusters",
      ecs: "ECS clusters",
      ec2: "EC2 networks",
      iam: "IAM roles, users, groups and policies",
      organizations: "the organization",
      route53: "Route 53 hosted zones",
      cloudtrail: "CloudTrail trails",
      cloudwatch: "CloudWatch metric data",
      acm: "certificates",
      lambda: "Lambda account settings",
      "cognito-idp": "user pools and their users",
      sns: "SNS topics",
      wafv2: "web ACLs",
    };
    const services = new Set(everywhere("base", "InstallerBoundary").map((a) => a.split(":")[0] ?? ""));
    expect(services.size).toBeGreaterThan(10);
    for (const svc of services) expect(row?.read, svc).toContain(named[svc] ?? `(${svc} is not named)`);
  });

  it("names each account-wide read of the install service's head by its API", () => {
    const reads = [
      ...everywhere("gate", "GateRole"),
      ...everywhere("gate", "GateRegionalAuditPolicy"),
      ...everywhere("gate", "GateMeasurementAccess"),
    ].filter((a) => !a.startsWith("kms:")); // decrypts only through Secrets Manager and Lambda, by condition
    expect(reads.length).toBeGreaterThan(5);
    const read = identityRowFor("Wardensec-Gate")?.read ?? "";
    for (const a of reads) expect(read, a).toContain(a.startsWith("ec2:Describe") ? "ec2:Describe calls" : a);
  });

  it("says which boundary each install service role holds, and that the shared one is the union of their duties", () => {
    let roles = 0;
    for (const [id, r] of Object.entries(docs.get("gate")?.Resources ?? {})) {
      if (r.Type !== "AWS::IAM::Role") continue;
      roles += 1;
      const boundary = JSON.stringify(r.Properties?.PermissionsBoundary).match(/policy\/([\w-]+)/)?.[1] ?? "";
      const row = text(String(r.Properties?.RoleName));
      expect(row, id).toContain(boundary);
      if (boundary === "Wardensec-Boundary-Gate") expect(row, id).toMatch(/shared by .*union of their duties/);
    }
    expect(roles).toBe(5);
  });

  it("says the spoke role writes only where it holds the hub account grants", () => {
    const boundary = everywhere("spoke", "Boundary");
    expect(boundary).toEqual(expect.arrayContaining(["s3:PutObject", "logs:PutLogEvents"]));
    const spoke = resource("spoke", "SpokeRole").Properties ?? {};
    expect(spoke.Policies).toBeUndefined();
    const row = identityRowFor("Wardensec-Spoke-ReadOnly");
    expect(row?.write).toContain("Nothing in a member account");
    expect(row?.write).toContain("In Warden's account");
    for (const action of ["s3:PutObject", "logs:PutLogEvents"]) expect(row?.write).toContain(action);
  });

  it("counts the secrets reader's secrets from its policy, the same set in its IAM and Kubernetes rows", () => {
    const names = new Set(
      JSON.stringify(resource("hub", "SecretsReaderRole").Properties?.Policies).match(
        /secret:wardensec\/\$\{InstallId\}\/[a-z-]+?(?=-\*|-\?)/g,
      ) ?? [],
    );
    expect([...names].map((n) => n.split("/").pop()).sort()).toEqual(["embers", "push-staged", "scanner"]);
    for (const name of ["wardensec-secrets-reader", "k8s:wardensec-secrets-reader"]) {
      const read = identityRowFor(name)?.read ?? "";
      expect(read, name).toMatch(/^Three of Warden's secrets/);
      for (const word of ["scanner's keys", "decoy identifiers", "push step's staged values"])
        expect(read, name).toContain(word);
    }
  });

  it("admits only the heartbeat for the signer throughout activation", () => {
    const found: boolean[] = []; // one per mention of the signer: whether a DefendOn branch holds it
    const walk = (v: unknown, defend: boolean): void => {
      if (typeof v === "string") return void (v.includes("role/wardensec-signer") && found.push(defend));
      if (v === null || typeof v !== "object") return;
      const branch = (v as { "Fn::If"?: unknown[] })["Fn::If"];
      if (Array.isArray(branch)) {
        branch.slice(1).forEach((b, i) => {
          walk(b, defend || (branch[0] === "DefendOn" && i === 0));
        });
        return;
      }
      for (const x of Object.values(v)) walk(x, defend);
    };
    walk(resource("hub", "StateBucketPolicy").Properties?.PolicyDocument, false);
    expect(found.length).toBeGreaterThan(0);
    expect(found.every((conditional) => !conditional)).toBe(true);
    expect(identityRowFor("wardensec-signer")?.read).toMatch(
      /^Only the verifier's heartbeat object, including during activation/,
    );
  });

  it("never says a role deletes nothing where it holds a scoped or signed deletion", () => {
    for (const r of IDENTITY_ROWS) expect(r.never, r.names[0]).not.toMatch(/\b(any )?delet(e|ion)s?\b(?! of)/i);
    const deploy = identityRowFor("Wardensec-Deploy")?.who ?? "";
    expect(deploy).toContain("The applier applies signed changes after founding.");
    expect(deploy).toContain("The approved setup session applies the initial stacks before founding.");
    expect(deploy).toContain("Retirement uses the role for signed deletions of Warden stacks.");
    expect(identityRowFor("Wardensec-BootstrapDeployment")?.write).toContain("one named initial stack");
    expect(identityRowFor("Wardensec-Gate-Retire")?.write).toContain(
      "only under an effective, unexpired signed decommission",
    );
  });
});

describe("the stack rows", () => {
  it("describe the global stack's event rules and topic, never an alarm, and its DNS rules only with zone IDs", () => {
    const row = STACK_ROWS.find((s) => s.template === "wardensec-hub-global.yaml");
    expect(row?.what).not.toMatch(/alarm/i);
    expect(row?.what).toContain("send to a topic that needs a subscriber");
    expect(row?.what).toContain("adds the DNS event rules when you supply the console zone IDs");
    const resources = Object.values(docs.get("hub-global")?.Resources ?? {});
    expect(resources.filter((r) => r.Type === "AWS::CloudWatch::Alarm")).toEqual([]);
    expect(resource("hub-global", "EdgeZoneWatcherRule").Condition).toBe("WatchEdgeZones");
  });
});

describe("the release store row", () => {
  it("names each setting its policies deny to all but one role, and says the rest follows the account's IAM", () => {
    const managed = (id: string) =>
      statements(
        resource("release", id).Properties?.[id === "ReleaseBucketPolicy" ? "PolicyDocument" : "RepositoryPolicyText"],
      )
        .filter((s) => s.Effect === "Deny" && (s as { Sid?: string }).Sid === "OnlyDeployManages")
        .flatMap((s) => (Array.isArray(s.Action) ? s.Action : [String(s.Action)]));
    const words: Record<string, string> = {
      "s3:PutBucketPolicy": "policy",
      "s3:DeleteBucketPolicy": "policy",
      "s3:PutLifecycleConfiguration": "lifecycle",
      "s3:PutBucketVersioning": "versioning",
      "s3:PutReplicationConfiguration": "replication",
      "s3:PutBucketNotification": "notifications",
      "s3:PutEncryptionConfiguration": "encryption",
      "s3:PutBucketOwnershipControls": "ownership",
      "ecr:SetRepositoryPolicy": "change a repository's policy",
      "ecr:DeleteRepositoryPolicy": "change a repository's policy",
      "ecr:DeleteRepository": "delete a repository",
    };
    const actions = [...managed("ReleaseBucketPolicy"), ...managed("ImageRepository"), ...managed("ChartRepository")];
    expect(new Set(actions).size).toBe(Object.keys(words).length);
    for (const row of STACK_ROWS.filter((s) => s.template === "wardensec-release.yaml")) {
      for (const a of actions) expect(row.what, a).toContain(a.startsWith("s3:") ? a : words[a]);
      expect(row.what).not.toMatch(/only the deploy role manages|managed only by/);
      expect(row.what).toMatch(/other operations follow your account's IAM/i);
    }
  });
});
