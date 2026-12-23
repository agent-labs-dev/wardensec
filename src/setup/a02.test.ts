import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { shippedTemplate } from "../../tools/release/shipped.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { closeCredentialDigest } from "../install/window-close-authority.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_BUCKET } from "./__fixtures__/bootstrap-estate.js";
import { type Handler, recordingAws, sha256, verifiedWith } from "./__fixtures__/verified.js";
import {
  type A02Values,
  a02DeployRoleSuffix,
  a02Lines,
  a02Plan,
  changeListRow,
  drawInstallId,
  ecsA02Ready,
  installerTrustOf,
  readA02Values,
  readBootstrapRow,
  runEcsA02,
  serialSetupGrant,
  walkA02,
} from "./a02.js";
import { Answers } from "./answers.js";
import { bootstrapChangeSetName, deployRoleGeneration } from "./bootstrap/index.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import { OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE } from "./operator-roles.js";
import { existingTargets, templateResources } from "./template-intent.js";

// Setup's own A02: the values it reads with setup's door, the bootstrap tree it runs, and R0b reading the result.

const enc = (s: string) => new TextEncoder().encode(s);
const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n"),
  "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
  "wardensec-boundaries.yaml": enc("Resources: {}\n"),
  "wardensec-base-deploy.yaml": enc(
    "AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {}\n",
  ),
  "wardensec-release.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: store\nResources: {}\n"),
  "wardensec-gate.yaml": readFileSync("infra/cloudformation/wardensec-gate.yaml"),
  "wardensec-gate.zip": enc("PK zip"),
};
const release = verifiedWith({
  "wardensec-base.yaml": { bytes: FILES["wardensec-base.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base-sign-in.yaml": { bytes: FILES["wardensec-base-sign-in.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: FILES["wardensec-boundaries.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: FILES["wardensec-base-deploy.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: FILES["wardensec-release.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: FILES["wardensec-gate.yaml"] as Uint8Array, delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: FILES["wardensec-gate.zip"] as Uint8Array },
});
const ANSWERS = Answers.parse({
  v: 2,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});
const SSO = `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`;
const SSO_ROLE = `arn:aws:iam::${ESTATE_ACCOUNT}:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123456789abcdef`;

function setupReads(o: { org?: boolean; roles?: readonly string[]; stack?: Handler; users?: Handler } = {}) {
  return recordingAws({
    "cloudtrail:DescribeTrails": () => ({ trailList: [] }),
    // The operator roles A02 would make: none of them exist, unless the case names them.
    "iam:GetRole": (input) => {
      if (o.roles?.includes(String(input.RoleName)) === true) {
        return {
          Role: {
            RoleName: input.RoleName,
            Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/${String(input.RoleName)}`,
            AssumeRolePolicyDocument: encodeURIComponent(
              JSON.stringify({
                Version: "2012-10-17",
                Statement: [{ Effect: "Allow", Principal: { AWS: SSO_ROLE }, Action: "sts:AssumeRole" }],
              }),
            ),
          },
        };
      }
      throw new AwsCallError("iam", "GetRole", "NoSuchEntity", 404);
    },
    // No wardensec-base yet: the first run.
    "cloudformation:DescribeStacks":
      o.stack ??
      (() => {
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      }),
    "iam:ListUsers":
      o.users ??
      (() => ({
        Users: [{ Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:user/team/bob`, UserName: "bob", Path: "/team/" }],
        IsTruncated: false,
      })),
    "iam:ListRoles": () => ({
      Roles: [
        { RoleName: "Other", Path: "/" },
        { RoleName: "eks-node", Path: "/", Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/eks-node` },
        { RoleName: "AWSReservedSSO_Admin_0123456789abcdef", Path: "/aws-reserved/sso.amazonaws.com/eu-west-1/" },
      ],
      IsTruncated: false,
    }),
    "eks:DescribeCluster": () => ({
      cluster: {
        resourcesVpcConfig: { vpcId: "vpc-0123456789abcdef0", clusterSecurityGroupId: "sg-0123456789abcdef0" },
      },
    }),
    "ec2:DescribeManagedPrefixLists": () => ({
      PrefixLists: [
        { PrefixListId: "pl-6ea54007", PrefixListName: "com.amazonaws.eu-central-1.s3", OwnerId: "AWS" },
        { PrefixListId: "pl-00000000", PrefixListName: "com.amazonaws.eu-central-1.s3", OwnerId: "999999999999" },
      ],
    }),
    "organizations:DescribeOrganization": () => {
      if (o.org === false)
        throw new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400);
      return { Organization: { Id: "o-abcdefghij" } };
    },
  });
}

const read = (aws = setupReads(), subnet: string | null = "subnet-0123456789abcdef0", orgId = "o-abcdefghij") =>
  readA02Values({
    aws,
    privateSubnets: async () => subnet,
    answers: ANSWERS,
    orgId,
    region: "eu-central-1",
    callerArn: SSO,
  });

it("name the scope of the cluster rule and the one-subnet choice", async () => {
  const result = await read();
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.notes).toContain(
    "The administrator checks TCP 443 access from the install and removal functions’ security group to EKS API group sg-0123456789abcdef0.",
  );
  expect(result.notes).toContain(
    "Setup chooses one private subnet with a working NAT route for both install functions.",
  );
});

describe("the installer trust A02 picks from the caller", () => {
  it("is the caller's own shape: an IAM user, a permission set, or a role with its path", () => {
    const user = `arn:aws:iam::${ESTATE_ACCOUNT}:user/alice`;
    expect(installerTrustOf(user, null)).toMatchObject({
      ok: true,
      base: { InstallerTrust: "iam-user-mfa", InstallerPrincipals: user },
      principalArn: user,
    });
    expect(installerTrustOf(SSO, "/aws-reserved/sso.amazonaws.com/")).toMatchObject({
      ok: true,
      base: {
        InstallerTrust: "identity-center",
        PermissionSetName: "Admin",
        InstallerPrincipals: "",
      },
      principalArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`,
    });
    const role = `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Ops/session`;
    expect(installerTrustOf(role, "/")).toMatchObject({
      ok: true,
      base: {
        InstallerTrust: "role",
        InstallerPrincipals: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Ops`,
      },
    });
    // A role whose path was not read is not guessed: the bucket policy compares the full role ARN.
    expect(installerTrustOf(role, null)).toMatchObject({ ok: false });
    expect(installerTrustOf("arn:aws:sts::123:federated-user/x", null)).toMatchObject({ ok: false });
  });

  it("draws an install id of eight characters [a-z2-7]", () => {
    expect(drawInstallId(() => new Uint8Array([0, 1, 25, 26, 31, 32, 255, 7]))).toBe("abz27a7h");
  });
});

describe("A02's values", () => {
  it("are read with setup's own door, reads only, and decide nothing the tree decides", async () => {
    const aws = setupReads();
    const v = await read(aws);
    expect(v).toMatchObject({
      ok: true,
      base: {
        InstallerTrust: "identity-center",
        PermissionSetName: "Admin",
        OrgId: "o-abcdefghij",
      },
      gate: {
        ClusterName: "demo-cluster",
        VpcId: "vpc-0123456789abcdef0",
        ClusterSecurityGroupId: "sg-0123456789abcdef0",
        PrivateSubnetIds: "subnet-0123456789abcdef0",
        S3PrefixListId: "pl-6ea54007",
        OwnerEmail: "you@example.com",
      },
    });
    expect(aws.calls.every((c) => /^(List|Describe|Get)/.test(c.action))).toBe(true);
  });

  it("names A11 as the close and shows the EKS grant before approval", async () => {
    const values = await read(setupReads());
    if (!values.ok) throw new Error("A02 values are unreadable");
    const plan = a02Plan(release, values);
    if (!plan.ok) throw new Error(plan.unread);
    expect(plan.lines.join("\n")).toContain(
      "HandsAccessEntry maps the executor to wardensec-gate without an EKS access policy.",
    );
    const done = a02Lines({
      state: "done",
      installId: "abc234de",
      releaseBucket: "fixture-store",
      gateVersions: [],
      steps: [],
    });
    expect(done.join("\n")).toContain("when A11 closes the marker or 72 hours after the gate stack was created");
    expect(done.join("\n")).not.toContain("cluster-admin");
    expect(done.join("\n")).not.toContain("A12");
    const ecs = a02Lines(
      { state: "done", installId: "abc234de", releaseBucket: "fixture-store", gateVersions: [], steps: [] },
      "ecs",
    ).join("\n");
    expect(ecs).toContain("when A11e closes the marker or 72 hours after the gate stack was created");
    expect(ecs).not.toMatch(/when A11 closes the marker|A12/);
  });

  it("shows each Pod Identity association's attested target role in a02Plan's structured changes and CREATES / MODIFIES lines", async () => {
    const values = await read(setupReads());
    if (!values.ok) throw new Error("A02 values are unreadable");
    const signInBytes = readFileSync("infra/cloudformation/wardensec-base-sign-in.yaml");
    const files: Record<string, Uint8Array> = { ...FILES, "wardensec-base-sign-in.yaml": signInBytes };
    const withSignIn = verifiedWith({
      "wardensec-base.yaml": { bytes: files["wardensec-base.yaml"] as Uint8Array, delivery: ["inline"] },
      "wardensec-base-sign-in.yaml": { bytes: signInBytes, delivery: ["inline"] },
      "wardensec-boundaries.yaml": { bytes: files["wardensec-boundaries.yaml"] as Uint8Array, delivery: ["inline"] },
      "wardensec-base-deploy.yaml": { bytes: files["wardensec-base-deploy.yaml"] as Uint8Array, delivery: ["inline"] },
      "wardensec-release.yaml": { bytes: files["wardensec-release.yaml"] as Uint8Array, delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: files["wardensec-gate.yaml"] as Uint8Array, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: files["wardensec-gate.zip"] as Uint8Array },
    });
    const plan = a02Plan(withSignIn, values, {
      release: { verified: withSignIn, read: (name) => files[name] ?? null },
      region: "eu-central-1",
      account: ESTATE_ACCOUNT,
      partition: "aws",
      long: true,
    });
    if (!plan.ok) throw new Error(plan.unread);
    const resources = (plan.changes.resources as Record<string, unknown[]>)["wardensec-base-sign-in.yaml"];
    expect(resources).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          logicalId: "ScannerPodIdentity",
          targets: expect.objectContaining({
            RoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec-pod-scanner`,
            TargetRoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Hub-ReadOnly`,
          }),
        }),
        expect.objectContaining({
          logicalId: "ConsolePodIdentity",
          targets: expect.objectContaining({
            RoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec-pod-console`,
            TargetRoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Console`,
          }),
        }),
      ]),
    );
    const scannerTarget = `TargetRoleArn="arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Hub-ReadOnly"`;
    const consoleTarget = `TargetRoleArn="arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Console"`;
    const signInStart = plan.inventory.findIndex((l) => l.startsWith("CREATES in wardensec-base-sign-in "));
    const modifiesStart = plan.inventory.indexOf("MODIFIES existing resources", signInStart);
    const nextCreates = plan.inventory.findIndex((l, i) => i > modifiesStart && l.startsWith("CREATES in "));
    const createsBlock = plan.inventory.slice(signInStart, modifiesStart).join("\n");
    const modifiesBlock = plan.inventory.slice(modifiesStart, nextCreates === -1 ? undefined : nextCreates).join("\n");
    expect(createsBlock).toContain(scannerTarget);
    expect(createsBlock).toContain(consoleTarget);
    expect(modifiesBlock).toContain(scannerTarget);
    expect(modifiesBlock).toContain(consoleTarget);
  });

  // the roles wardensec-base would make are read by name; a create over roles that exist fails at the change set.
  it("keep the operator roles the account already holds, say they were read from IAM, and set OperatorRoles themselves", async () => {
    const v = await read(
      setupReads({ roles: ["wardensec-analyst", "wardensec-auditor", "wardensec-iac-deploy", "wardensec-operator"] }),
    );
    expect(v).toMatchObject({ ok: true, base: { OperatorRoles: "existing", OperatorPermissionSets: "" } });
    if (!v.ok) throw new Error("not ok");
    expect(v.notes.join("\n")).toContain(
      "read from IAM: the roles wardensec-analyst, wardensec-iac-deploy, wardensec-operator exist in this account, so this step keeps them",
    );
    for (const role of OPERATOR_ROLE_NAMES) expect(v.notes.join("\n")).toContain(`${role} trusts ${SSO_ROLE}`);
  });

  it("are refused before any plan when some of the roles exist and some do not", async () => {
    const v = await read(setupReads({ roles: ["wardensec-operator"] }));
    expect(v).toMatchObject({ ok: false });
    if (v.ok) throw new Error("ok");
    expect(v.unread).toContain("holds wardensec-operator but not wardensec-analyst, wardensec-iac-deploy");
  });

  it("stop before anything is written when a fact cannot be read", async () => {
    expect(await read(setupReads(), null)).toMatchObject({ ok: false });
    const noOrg = await read(setupReads(), undefined, "");
    expect(noOrg).toMatchObject({ ok: true, base: { OrgId: "" } });
  });
});

// The deploy role passes a borrowed node role only as the base names it, and only A02's administrator sets the base.
describe("A02 and a borrowed node role", () => {
  const withRole = (nodeRoleArn: string) =>
    readA02Values({
      aws: setupReads(),
      privateSubnets: async () => "subnet-0123456789abcdef0",
      answers: Answers.parse({ ...ANSWERS, nodeRoleArn }),
      orgId: "",
      region: "eu-central-1",
      callerArn: SSO,
    });

  it("writes the nodeRoleArn answer into the base and the gate, and none without it", async () => {
    const borrowed = `arn:aws:iam::${ESTATE_ACCOUNT}:role/eks-node`;
    const v = await withRole(borrowed);
    expect(v).toMatchObject({ ok: true, base: { NodeRoleArn: borrowed }, gate: { NodeRoleArn: borrowed } });
    expect(v.ok && v.notes.join("\n")).toContain(`the node group borrows ${borrowed}`);
    expect(await read()).toMatchObject({ ok: true, base: { NodeRoleArn: "" }, gate: { NodeRoleArn: "" } });
  });

  it("refuses a node role that does not exist or is another account's, before anything is written", async () => {
    expect(await withRole(`arn:aws:iam::${ESTATE_ACCOUNT}:role/missing`)).toMatchObject({
      ok: false,
      unread: expect.stringContaining("does not exist"),
    });
    expect(await withRole("arn:aws:iam::999999999999:role/eks-node")).toMatchObject({
      ok: false,
      unread: expect.stringContaining("not in this account"),
    });
  });
});

describe("A02 and the operator roles", () => {
  const withAnswers = (extra: Record<string, string>) => {
    const roles =
      extra.operatorRoles !== "existing"
        ? []
        : extra.policyCheckRepository === undefined
          ? OPERATOR_ROLE_NAMES
          : [...OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE];
    return readA02Values({
      aws: setupReads({ roles }),
      privateSubnets: async () => "subnet-0123456789abcdef0",
      answers: Answers.parse({ ...ANSWERS, ...extra }),
      orgId: "",
      region: "eu-central-1",
      callerArn: SSO,
    });
  };

  it("has the base make them, for Identity Center sign-ins only, unless the answers say the account holds them", async () => {
    expect(await read()).toMatchObject({
      ok: true,
      base: { OperatorRoles: "create", PolicyCheckSubjects: "", GitHubOidcProviderArn: "" },
    });
    expect(await withAnswers({ operatorRoles: "existing" })).toMatchObject({
      ok: true,
      base: { OperatorRoles: "existing", PolicyCheckSubjects: "" },
    });
  });

  it("pins the policy-check role to the one repository's main branch, and to none when the roles exist", async () => {
    expect(await withAnswers({ policyCheckRepository: "example-org/warden" })).toMatchObject({
      base: { OperatorRoles: "create", PolicyCheckSubjects: "repo:example-org/warden:ref:refs/heads/main" },
    });
    expect(await withAnswers({ operatorRoles: "existing", policyCheckRepository: "example-org/warden" })).toMatchObject(
      {
        base: { PolicyCheckSubjects: "" },
      },
    );
    expect(() => Answers.parse({ ...ANSWERS, policyCheckRepository: "example-org/warden:*" })).toThrow();
  });

  it("narrows the human roles to the permission sets named, and to none when the roles exist", async () => {
    expect(await read()).toMatchObject({ base: { OperatorPermissionSets: "Admin" } });
    expect(await withAnswers({ operatorPermissionSets: "Admins,Auditors" })).toMatchObject({
      base: { OperatorRoles: "create", OperatorPermissionSets: "Admins,Auditors" },
    });
    expect(await withAnswers({ operatorRoles: "existing", operatorPermissionSets: "Admins" })).toMatchObject({
      base: { OperatorPermissionSets: "" },
    });
    for (const bad of ["Admins,", "A,B,C,D,E", "Admins*", "Ad mins", `${"a".repeat(33)}`])
      expect(() => Answers.parse({ ...ANSWERS, operatorPermissionSets: bad }), bad).toThrow();
  });
});

describe("A02 at the keyboard", () => {
  const port = (aws: ReturnType<typeof bootstrapEstate>["aws"]) => ({
    aws,
    window: new WindowWorld().port(),
    region: "us-east-1",
    release: { verified: release, read: (n: string) => FILES[n] ?? null },
  });
  const run = async (e: ReturnType<typeof bootstrapEstate>, typed: string) => {
    const said: string[] = [];
    const asked: string[] = [];
    const values = (await read()) as Extract<A02Values, { ok: true }>;
    const out = await walkA02({
      port: port(e.aws),
      dnsChanges: dnsChangeJournal(makeTempDir("apex-change-")),
      values,
      account: ESTATE_ACCOUNT,
      ask: (q) => {
        asked.push(q);
        return Promise.resolve(typed);
      },
      say: (l) => said.push(...l),
      drawBytes: () => new Uint8Array(8),
      sleep: () => Promise.resolve(),
    });
    return { out, said, asked };
  };

  it("creates the base and the gate on the typed act id, and R0b then reads them as done", async () => {
    const e = bootstrapEstate();
    expect(await readBootstrapRow(e.aws, new Date(0))).toMatchObject({ id: "R0b", status: "needs_you" });
    const { out, said, asked } = await run(e, "A02");
    expect(out.state).toBe("done");
    expect(said).toContain(
      "After the base settles, this administrator session enables deletion protection on the sign-in pool and sets any created public zone's apex NS TTL to 300 seconds, then reads them back.",
    );
    expect(said.join("\n")).toContain("AWS's change list for wardensec-base");
    expect(said.join("\n")).toContain("A02 is done: install aaaaaaaa");
    // The deploy role's policies, beside the base and before the gate.
    expect(said.join("\n")).toContain("  wardensec-base-deploy: created");
    expect(asked).toContain("Type A02 to create wardensec-base-deploy, anything else to stop: ");
    // The subject changed: the release store is created naming your session as the bootstrap, then A02 removes it.
    const created = [...e.changeSets.values()].find((c) => c.stack === "wardensec-release" && c.update !== true);
    expect(created?.parameters.BootstrapPrincipalArn).toBe(
      `arn:aws:iam::${ESTATE_ACCOUNT}:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123456789abcdef`,
    );
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    expect(e.stacks.get("wardensec-base")?.parameters).not.toHaveProperty("BootstrapPrincipalArn");
    expect(asked).toContain("Type A02 to create wardensec-release, anything else to stop: ");
    expect(asked.at(-1)).toContain("Type A02 to remove your session from wardensec-release");
    expect(said.join("\n")).toContain(
      "wardensec-release: your session removed; only the installer may put release files (sha256/, stock/, releases/); Gate alone writes index/ and gate/, and door/ has its own single writer",
    );
    expect(e.objects.has(`sha256/${sha256(FILES["wardensec-gate.zip"] as Uint8Array)}`)).toBe(true);
    // The gate's template is read by CloudFormation from the release bucket, and checked before the question.
    const tkey = `sha256/${sha256(FILES["wardensec-gate.yaml"] as Uint8Array)}`;
    expect(e.objects.has(tkey)).toBe(true);
    const text = said.join("\n");
    expect(text).toContain(`  ${tkey}: put`);
    const gateList = text.indexOf("AWS's change list for wardensec-gate");
    const checked = text.indexOf(
      `  wardensec-gate.yaml: CloudFormation read it from the release bucket (${tkey}, version ${e.objects.get(tkey)?.version}); its sha256 is the verified file's.`,
    );
    expect(checked).toBeGreaterThan(gateList);
    expect(await readBootstrapRow(e.aws, new Date(0))).toMatchObject({ id: "R0b", status: "done" });
  });

  it("executes nothing on any other answer", async () => {
    const e = bootstrapEstate();
    const { out } = await run(e, "a02 ");
    expect(out.state).toBe("not_executed");
    expect(e.stacks.size).toBe(0);
  });

  it("refuses blank OperatorPermissionSets for non-SSO callers when creating operator roles and honors explicit * opt-in", async () => {
    const roleCaller = `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Other/you`;
    const refused = await readA02Values({
      aws: setupReads(),
      privateSubnets: () => Promise.resolve("subnet-0123456789abcdef0"),
      answers: { ...ANSWERS, operatorRoles: "create" },
      orgId: "",
      region: "eu-central-1",
      callerArn: roleCaller,
    });
    expect(refused).toMatchObject({
      ok: false,
      unread: expect.stringContaining("warden setup answers --expert --operator-roles existing"),
    });
    if (!refused.ok)
      expect(refused.unread).toContain("warden setup answers --expert --operator-permission-sets <names>");

    const wildcard = await readA02Values({
      aws: setupReads(),
      privateSubnets: () => Promise.resolve("subnet-0123456789abcdef0"),
      answers: { ...ANSWERS, operatorRoles: "create", operatorPermissionSets: "*" },
      orgId: "",
      region: "eu-central-1",
      callerArn: roleCaller,
    });
    expect(wildcard).toMatchObject({
      ok: true,
      base: { OperatorRoles: "create", OperatorPermissionSets: "*" },
    });
  });

  it("tags every taggable A02 resource with wardensec:install and prints tag coverage and cost allocation note in the plan", async () => {
    const { templateResources, templateTagCoverage } = await import("./template-intent.js");
    const templates: readonly [string, Record<string, string>][] = [
      [
        "wardensec-base.yaml",
        {
          Hosting: "eks",
          InstallerTrust: "identity-center",
          OperatorRoles: "create",
          OperatorPermissionSets: "Admin",
          DefendProduct: "watch",
        },
      ],
      [
        "wardensec-base-sign-in.yaml",
        { ConsoleHostname: "console.example.com", OperatorRoles: "create", OperatorPermissionSets: "Admin" },
      ],
      [
        "wardensec-boundaries.yaml",
        { Hosting: "eks", DefendProduct: "watch", OrgId: "", AgentModelArns: "", AgentRoutedModelArns: "" },
      ],
      ["wardensec-base-deploy.yaml", {}],
      ["wardensec-base-deploy-ecs.yaml", {}],
      ["wardensec-release.yaml", { Retiring: "no" }],
      ["wardensec-applier.yaml", { ApplierZipVersion: "v1" }],
      [
        "wardensec-gate.yaml",
        {
          Hosting: "eks",
          InstallId: "abcd2345",
          PagerEmail: "a@example.com",
          BreakglassPrincipals: "",
          SbomKeyArn: `arn:aws:kms:eu-central-1:${ESTATE_ACCOUNT}:key/11111111-1111-1111-1111-111111111111`,
          LogsKeyArn: `arn:aws:kms:eu-central-1:${ESTATE_ACCOUNT}:key/22222222-2222-2222-2222-222222222222`,
          EdgeUserPoolArn: `arn:aws:cognito-idp:eu-central-1:${ESTATE_ACCOUNT}:userpool/eu-central-1_abc`,
          EdgeUserPoolId: "eu-central-1_abc",
          EdgeClientId: "client123",
          EdgeDomain: "wardensec-edge-abcd2345",
          EdgeWebAclArn: `arn:aws:wafv2:eu-central-1:${ESTATE_ACCOUNT}:regional/webacl/wardensec-edge/11111111-1111-1111-1111-111111111111`,
          ClusterName: "demo-cluster",
          ClusterSecurityGroupId: "sg-0123456789abcdef0",
          VpcId: "vpc-0123456789abcdef0",
          PrivateSubnetIds: "subnet-0123456789abcdef0,subnet-0123456789abcdef1",
          S3PrefixListId: "pl-01234567",
          GateZipKey: "stock",
          GateZipVersion: "v1",
          GateZipSha256: "0".repeat(64),
          ReleaseBucket: `wardensec-release-${ESTATE_ACCOUNT}-abcd2345`,
        },
      ],
    ];
    for (const [name, params] of templates) {
      const bytes = readFileSync(`infra/cloudformation/${name}`);
      const active = templateResources(bytes, params, {
        region: "eu-central-1",
        account: ESTATE_ACCOUNT,
        partition: "aws",
      });
      const cov = templateTagCoverage(name.slice(0, -5), bytes, active);
      expect(cov.untagged, name).toEqual([]);
    }
    const values = (await read()) as Extract<A02Values, { ok: true }>;
    const plan = a02Plan(release, values);
    expect(plan.ok).toBe(true);
    if (plan.ok) {
      expect(plan.lines.join("\n")).toContain("Activate the wardensec:install cost allocation tag");
    }
  });

  it("discloses a resumed apex TTL write before asking the administrator to approve it", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ListResourceRecordSets") {
        throw new AwsCallError("route53", "ListResourceRecordSets", "Throttling", 429);
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    expect((await run(e, "A02")).out).toMatchObject({ state: "refused", code: "BOOTSTRAP_ZONE_TTL" });

    e.aws.call = call;
    const { out, said, asked } = await run(e, "stop");
    expect(out).toMatchObject({ state: "not_executed" });
    expect(said).toContain(
      "If needed, enable deletion protection on the sign-in pool and set the apex NS TTL for wardensec.example.com to 300 seconds.",
    );
    expect(asked).toEqual(["Type A02 to approve these changes, anything else to stop: "]);
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
  });

  it("discloses the Route 53 apex NS TTL write in a02Plan and ecsA02Ready when PublicZone is created", async () => {
    const ttlDisclosure =
      "After the base settles, the administrator sets the created public zone's apex NS TTL to 300 seconds and verifies readback.";
    const realFiles: Record<string, Uint8Array> = {
      ...FILES,
      "wardensec-base.yaml": shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml")),
      "wardensec-base-deploy-ecs.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n"),
    };
    const realVerified = verifiedWith(
      Object.fromEntries(
        Object.entries(realFiles).map(([name, bytes]) => [
          name,
          { bytes, delivery: name === "wardensec-gate.yaml" || name.endsWith(".zip") ? ["bucket"] : ["inline"] },
        ]),
      ),
    );
    const localRelease = { verified: realVerified, read: (n: string) => realFiles[n] ?? null };
    const values = await read(setupReads());
    if (!values.ok) throw new Error(values.unread);

    const createdPlan = a02Plan(realVerified, values, {
      release: localRelease,
      region: "eu-central-1",
      account: ESTATE_ACCOUNT,
      partition: "aws",
    });
    if (!createdPlan.ok) throw new Error(createdPlan.unread);
    expect(createdPlan.inventory).toContain(ttlDisclosure);
    expect(createdPlan.lines).toContain(ttlDisclosure);

    const existingZonePlan = a02Plan(
      realVerified,
      { ...values, base: { ...values.base, PublicZoneName: "", ExistingPublicZoneId: "Z0CUSTOMERZONE1" } },
      { release: localRelease, region: "eu-central-1", account: ESTATE_ACCOUNT, partition: "aws" },
    );
    if (!existingZonePlan.ok) throw new Error(existingZonePlan.unread);
    expect(existingZonePlan.inventory).not.toContain(ttlDisclosure);
    expect(existingZonePlan.lines).not.toContain(ttlDisclosure);

    const e = bootstrapEstate();
    const ecsReady = await ecsA02Ready({
      port: {
        aws: e.aws,
        window: new WindowWorld().port(),
        region: "eu-central-1",
        release: localRelease,
      },
      read: setupReads(),
      answers: ANSWERS,
      account: ESTATE_ACCOUNT,
      callerArn: SSO,
    });
    expect(ecsReady.ok).toBe(true);
    if (ecsReady.ok) expect(ecsReady.lines).toContain(ttlDisclosure);
  });
});

describe("AWS's change list in A02", () => {
  it("names the existing resource a row changes, and classifies security-group rules and routes by target rather than type alone", () => {
    const template = enc(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  CustomerGroupId:
    Type: String
  CustomerRouteTableId:
    Type: String
Resources:
  OwnGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: own
  OwnRouteTable:
    Type: AWS::EC2::RouteTable
    Properties:
      VpcId: !Ref OwnGroup
  OwnIngress:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !Ref OwnGroup
      IpProtocol: tcp
      FromPort: 443
      ToPort: 443
  CustomerIngress:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !Ref CustomerGroupId
      IpProtocol: tcp
      FromPort: 443
      ToPort: 443
  OwnEgress:
    Type: AWS::EC2::SecurityGroupEgress
    Properties:
      GroupId: !Ref OwnGroup
      IpProtocol: tcp
      FromPort: 443
      ToPort: 443
  CustomerEgress:
    Type: AWS::EC2::SecurityGroupEgress
    Properties:
      GroupId: !Ref CustomerGroupId
      IpProtocol: tcp
      FromPort: 443
      ToPort: 443
  OwnRoute:
    Type: AWS::EC2::Route
    Properties:
      RouteTableId: !Ref OwnRouteTable
      GatewayId: igw-0customer
      DestinationCidrBlock: 10.0.0.0/16
  CustomerRoute:
    Type: AWS::EC2::Route
    Properties:
      RouteTableId: !Ref CustomerRouteTableId
      DestinationCidrBlock: 10.1.0.0/16
`);
    const resources = templateResources(
      template,
      { CustomerGroupId: "sg-0customer", CustomerRouteTableId: "rtb-0customer" },
      { account: ESTATE_ACCOUNT, region: "eu-west-1", partition: "aws" },
    );
    const existing = new Set(existingTargets(resources).map((r) => r.logicalId));
    expect(changeListRow({ action: "Add", logicalId: "HandsAccessEntry", resourceType: "AWS::EKS::AccessEntry" })).toBe(
      "  Add HandsAccessEntry (AWS::EKS::AccessEntry) · changes who can reach your existing EKS cluster",
    );
    expect(
      changeListRow(
        { action: "Add", logicalId: "CustomerIngress", resourceType: "AWS::EC2::SecurityGroupIngress" },
        existing,
      ),
    ).toBe("  Add CustomerIngress (AWS::EC2::SecurityGroupIngress) · changes the rules of an existing security group");
    expect(
      changeListRow(
        { action: "Add", logicalId: "OwnIngress", resourceType: "AWS::EC2::SecurityGroupIngress" },
        existing,
      ),
    ).toBe("  Add OwnIngress (AWS::EC2::SecurityGroupIngress)");
    expect(
      changeListRow(
        { action: "Add", logicalId: "CustomerEgress", resourceType: "AWS::EC2::SecurityGroupEgress" },
        existing,
      ),
    ).toBe("  Add CustomerEgress (AWS::EC2::SecurityGroupEgress) · changes the rules of an existing security group");
    expect(
      changeListRow({ action: "Add", logicalId: "OwnEgress", resourceType: "AWS::EC2::SecurityGroupEgress" }, existing),
    ).toBe("  Add OwnEgress (AWS::EC2::SecurityGroupEgress)");
    expect(
      changeListRow({ action: "Add", logicalId: "CustomerRoute", resourceType: "AWS::EC2::Route" }, existing),
    ).toBe("  Add CustomerRoute (AWS::EC2::Route) · changes an existing route table");
    expect(changeListRow({ action: "Add", logicalId: "OwnRoute", resourceType: "AWS::EC2::Route" }, existing)).toBe(
      "  Add OwnRoute (AWS::EC2::Route)",
    );
    expect(changeListRow({ action: "Add", logicalId: "HandsRole", resourceType: "AWS::IAM::Role" }, existing)).toBe(
      "  Add HandsRole (AWS::IAM::Role)",
    );
  });

  it("R3-L2: A02 plan copy discloses two Lambda reservations (one each for applier and fuse clock)", async () => {
    const realFiles: Record<string, Uint8Array> = {
      ...FILES,
      "wardensec-base.yaml": shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml")),
      "wardensec-applier.yaml": readFileSync("infra/cloudformation/wardensec-applier.yaml"),
      "wardensec-applier.zip": enc("PK applier"),
    };
    const withApplier = verifiedWith(
      Object.fromEntries(
        Object.entries(realFiles).map(([name, bytes]) => [
          name,
          { bytes, delivery: name === "wardensec-gate.yaml" || name.endsWith(".zip") ? ["bucket"] : ["inline"] },
        ]),
      ),
    );
    const localRelease = { verified: withApplier, read: (n: string) => realFiles[n] ?? null };
    const values = await read(setupReads());
    if (!values.ok) throw new Error(values.unread);
    const plan = a02Plan(
      withApplier,
      {
        ...values,
        applierReservation: "yes",
      },
      { release: localRelease, region: "eu-central-1", account: ESTATE_ACCOUNT, partition: "aws" },
    );
    if (!plan.ok) throw new Error(plan.unread);
    expect(plan.inventory).toContain("CREATES in wardensec-applier (19)");
    const coverage = plan.inventory.find((line) => /^ {2}wardensec-applier\s+\d+ tagged/.test(line));
    expect(
      [...(coverage?.matchAll(/(\d+) (?:tagged|not taggable|untagged)/g) ?? [])].reduce(
        (total, [, count]) => total + Number(count),
        0,
      ),
    ).toBe(19);
    expect(plan.inventory).toContainEqual(
      expect.stringContaining("the second adds ApplierFunction and FuseClockFunction"),
    );
    expect(plan.inventory).toContainEqual(
      expect.stringMatching(/wardensec-applier uses shared account quotas .*Lambda.*2/),
    );
    expect(plan.lines.join("\n")).toContain(
      "Reserve two Lambda executions (one each for the deployment applier and fuse clock): yes.",
    );
  });
});

// The live stop: a fresh ECS plan checked PassRole for the legacy Wardensec-Deploy while its apply ran Wardensec-DeployV2,
// and the ECS apply was never handed the verified setup approval that role requires (BOOTSTRAP_PARAM_MISMATCH).
describe("the deploy role generation at plan and at apply", () => {
  const foundation = shippedTemplate(readFileSync("infra/cloudformation/wardensec-release-foundation.yaml"));
  const freshFiles: Record<string, Uint8Array> = {
    ...FILES,
    "wardensec-base.yaml": shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml")),
    "wardensec-base-deploy-ecs.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n"),
    "wardensec-release.yaml": Buffer.concat([
      readFileSync("infra/cloudformation/wardensec-release.yaml"),
      Buffer.from(`\nMetadata:\n  WardensecReleaseFoundation: "${foundation.toString("base64")}"\n`),
    ]),
  };
  const localOf = (files: Record<string, Uint8Array>) => {
    const verified = verifiedWith(
      Object.fromEntries(
        Object.entries(files).map(([name, bytes]) => [
          name,
          { bytes, delivery: name === "wardensec-gate.yaml" || name.endsWith(".zip") ? ["bucket"] : ["inline"] },
        ]),
      ),
    );
    return { verified, read: (n: string) => files[n] ?? null };
  };
  const passed = (calls: readonly { action: string; input: Record<string, unknown> }[]) =>
    calls.filter((c) => c.action === "SimulatePrincipalPolicy").map((c) => (c.input.ResourceArns as string[])[0]);
  const V2 = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-DeployV2`;
  const LEGACY = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
  const MISMATCH = "The fresh deployment role requires the verified setup approval and session.";
  const grant = {
    approval: { run: "a".repeat(32), plan: "b".repeat(64), identity: "c".repeat(64) },
    check: (owner: { Account: string; Arn: string }): never => {
      throw new Error(`verified past the generation check as ${owner.Arn}`);
    },
  };
  const ecsPlan = async (files: Record<string, Uint8Array>, e = bootstrapEstate(), region = "eu-central-1") => {
    const release = localOf(files);
    const reads = setupReads();
    const d = {
      port: { aws: e.aws, window: new WindowWorld().port(), region, release },
      read:
        region === "eu-central-1"
          ? reads
          : {
              ...reads,
              call: ((service, action, input, output, options) =>
                action === "DescribeManagedPrefixLists"
                  ? Promise.resolve(
                      output.parse({
                        PrefixLists: [
                          { PrefixListId: "pl-63a5400a", PrefixListName: `com.amazonaws.${region}.s3`, OwnerId: "AWS" },
                        ],
                      }),
                    )
                  : reads.call(service, action, input, output, options)) as typeof reads.call,
            },
      answers: ANSWERS,
      account: ESTATE_ACCOUNT,
      callerArn: SSO,
    };
    const ready = await ecsA02Ready(d);
    if (!ready.ok) throw new Error(ready.lines.join(" "));
    return { d, e, ready, release };
  };
  const io = (serialGrant?: typeof grant) => ({
    ask: async () => "A02",
    say: () => undefined,
    drawBytes: (n: number) => new Uint8Array(n),
    sleep: async () => undefined,
    plannedInstallId: "abcd2345",
    ...(serialGrant === undefined ? {} : { serialGrant }),
  });

  it("checks PassRole at plan time for the role the fresh ECS apply runs under, and admits it with the approval", async () => {
    const plan = await ecsPlan(freshFiles);
    const planned = passed(plan.e.aws.calls);
    expect(planned).toEqual([V2]);
    expect(plan.ready.changes).toMatchObject({ release_store: { role: "Wardensec-DeployV2" } });
    expect(plan.ready.lines.join("\n")).toContain(`iam:PassRole for ${V2}`);

    const without = await runEcsA02(plan.d, plan.ready, io());
    expect(without).toMatchObject({ state: "refused", detail: MISMATCH });
    expect(passed(plan.e.aws.calls).slice(planned.length)).toEqual([V2]);

    const again = await ecsPlan(freshFiles);
    // The apply reads the session back with its own caller, then checks it against the grant.
    const reads = recordingAws({ "sts:GetCallerIdentity": () => ({ Account: ESTATE_ACCOUNT, Arn: SSO }) });
    const withApproval = await runEcsA02({ ...again.d, read: reads }, again.ready, io(grant)).catch((error: Error) => ({
      state: "thrown",
      detail: error.message,
    }));
    // Past the generation check: the bootstrap asks the approved session to read back for deploy admission.
    expect(withApproval).toEqual({ state: "thrown", detail: `verified past the generation check as ${SSO}` });
    expect(reads.calls.map((c) => c.action)).toEqual(["GetCallerIdentity"]);
    expect(new Set(passed(again.e.aws.calls))).toEqual(new Set([V2]));
  });

  it.each(["eks", "ecs"] as const)(
    "names one deploy role generation at plan and at apply on a fresh %s estate",
    async (hosting) => {
      const e = bootstrapEstate();
      const release = localOf(freshFiles);
      const planned = await a02DeployRoleSuffix({ aws: e.aws, release });
      expect(planned).toEqual({ ok: true, suffix: "V2" });
      const values = await read();
      if (!values.ok) throw new Error(values.unread);
      const gate =
        hosting === "ecs"
          ? {
              ...values.gate,
              Hosting: "ecs",
              ClusterName: "",
              ClusterSecurityGroupId: "",
              VpcId: "",
              PrivateSubnetIds: "",
            }
          : values.gate;
      const out = await walkA02({
        ...(hosting === "ecs" ? { hosting } : {}),
        port: { aws: e.aws, window: new WindowWorld().port(), region: "eu-central-1", release },
        values: { ...values, gate },
        account: ESTATE_ACCOUNT,
        ...io(),
      });
      expect(out).toMatchObject({ state: "refused", detail: MISMATCH });
      expect(passed(e.aws.calls)).toEqual([V2]);
    },
  );

  it("keeps the legacy role at plan and at apply for a release without the foundation and for a standing legacy base", async () => {
    const plan = await ecsPlan({
      ...FILES,
      "wardensec-base-deploy-ecs.yaml": freshFiles["wardensec-base-deploy-ecs.yaml"] as Uint8Array,
    });
    expect(passed(plan.e.aws.calls)).toEqual([LEGACY]);
    expect(plan.ready.changes).toMatchObject({ release_store: { role: "Wardensec-Deploy" } });
    await runEcsA02(plan.d, plan.ready, io()).catch(() => null);
    expect(new Set(passed(plan.e.aws.calls))).toEqual(new Set([LEGACY]));

    const standing = (parameters: Record<string, string>) =>
      bootstrapEstate({
        stacks: {
          "wardensec-base": {
            status: "CREATE_COMPLETE",
            parameters: { InstallId: "abcd2345", ...parameters },
            outputs: {},
          },
        },
      });
    const release = localOf(freshFiles);
    expect(await a02DeployRoleSuffix({ aws: standing({}).aws, release })).toEqual({ ok: true, suffix: undefined });
    expect(await a02DeployRoleSuffix({ aws: standing({ DeployJournalVersion: "v1" }).aws, release })).toEqual({
      ok: true,
      suffix: "V2",
    });
    const baseTemplate = release.read("wardensec-base.yaml") ?? new Uint8Array();
    expect(deployRoleGeneration({ base: null, foundation: true, baseTemplate })).toBe("V2");
    expect(deployRoleGeneration({ base: null, foundation: false, baseTemplate })).toBeUndefined();
    expect(deployRoleGeneration({ base: {}, foundation: true, baseTemplate })).toBeUndefined();
    expect(deployRoleGeneration({ base: { journalVersion: "v1" }, foundation: false, baseTemplate })).toBe("V2");
  });

  it("hands every A02 apply that carries the approved foundation walk the verified setup approval, on EKS and ECS", () => {
    const source = readFileSync("src/setup/dispatch.ts", "utf8");
    const calls: string[] = [];
    for (const match of source.matchAll(/\b(?:walkA02|runEcsA02)\(/g)) {
      let depth = 0;
      let end = match.index + match[0].length - 1;
      for (; end < source.length; end++) {
        if (source[end] === "(") depth++;
        else if (source[end] === ")" && --depth === 0) break;
      }
      calls.push(source.slice(match.index, end + 1));
    }
    const walked = calls.filter((call) => call.includes("foundationWalk"));
    expect(walked.map((call) => call.split("(")[0])).toEqual(expect.arrayContaining(["walkA02", "runEcsA02"]));
    expect(walked.filter((call) => !/\bserial(Approval|Grant)\b/.test(call))).toEqual([]);
  });

  // Review: a standing legacy base with a release that carries the foundation. The plan's roles, parameters and
  // foundation steps must be the apply's legacy ones, not the release's, through to a finished apply.
  it.each(["ecs", "eks"] as const)(
    "plans and applies a standing legacy base on the legacy role alone, on %s",
    async (hosting) => {
      const region = "us-east-1";
      const local = localOf(freshFiles);
      const baseText = Buffer.from(freshFiles["wardensec-base.yaml"] as Uint8Array).toString("utf8");
      const e = bootstrapEstate({
        stacks: {
          "wardensec-base": {
            status: "CREATE_COMPLETE",
            changeSetId: `arn:aws:cloudformation:${region}:${ESTATE_ACCOUNT}:changeSet/${bootstrapChangeSetName(local.verified.release_sha256, "wardensec-base")}/1`,
            template: baseText,
            parameters: { InstallId: "abcd2345", Hosting: hosting, DeployJournalVersion: "" },
            outputs: {},
          },
        },
      });
      const port = { aws: e.aws, window: new WindowWorld().port(), region, release: local };
      // The base holds exactly the values this A02 decides, and the outputs a legacy run of it left.
      const standing = (decided: Record<string, string>) => {
        const base = e.stacks.get("wardensec-base");
        if (!base) throw new Error("missing standing base");
        base.parameters = { ...decided, Hosting: hosting, InstallId: "abcd2345", DeployJournalVersion: "" };
        const kms = (n: number) =>
          `arn:aws:kms:${region}:${ESTATE_ACCOUNT}:key/00000000-0000-4000-8000-00000000000${n}`;
        base.outputs = {
          InstallId: "abcd2345",
          ImageRepositoryUri: `${ESTATE_ACCOUNT}.dkr.ecr.${region}.amazonaws.com/wardensec/abcd2345/wardensec`,
          ReleaseBucketName: ESTATE_BUCKET,
          ...(hosting === "ecs" ? { OwnVpcId: "vpc-0123456789abcdef0" } : {}),
          DefendProduct: decided.DefendProduct ?? "watch",
          EdgeUserPoolId: `${region}_Example123`,
          EdgeUserPoolArn: `arn:aws:cognito-idp:${region}:${ESTATE_ACCOUNT}:userpool/${region}_Example123`,
          EdgeClientId: "abc123456def",
          EdgeDomain: "wardensec-edge-abcd2345",
          ...(decided.SbomSourceAccount ? { SbomSourceAccount: decided.SbomSourceAccount, SbomKeyArn: kms(3) } : {}),
          SecretsKeyArn: kms(4),
          LedgerKeyArn: kms(1),
          DeployWindowProtocol: "1",
          DeployRoleArn: LEGACY,
          InstallerRoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Installer`,
          ...(decided.PublicZoneName
            ? {
                PublicZoneName: decided.PublicZoneName,
                CreatedPublicZoneId: "Z0ESTATEPUBLICZONE1",
                ApprovedPublicZoneId: "Z0ESTATEPUBLICZONE1",
                PublicZoneNameServers: "ns-1.awsdns-01.org,ns-2.awsdns-02.co.uk,ns-3.awsdns-03.com,ns-4.awsdns-04.net",
              }
            : {}),
        };
      };
      const run = { ...io(), dnsChanges: dnsChangeJournal(makeTempDir("apex-change-")) };
      let changes: Record<string, unknown>;
      let apply: () => Promise<unknown>;
      if (hosting === "ecs") {
        const { d, ready } = await ecsPlan(freshFiles, e, region);
        changes = ready.changes;
        standing(ready.values.base);
        apply = () => runEcsA02(d, ready, run);
      } else {
        const values = await read();
        if (!values.ok) throw new Error(values.unread);
        const generation = await a02DeployRoleSuffix(port);
        if (!generation.ok) throw new Error(generation.lines.join(" "));
        expect(generation.suffix).toBeUndefined();
        const plan = a02Plan(local.verified, values, {
          release: local,
          region,
          account: ESTATE_ACCOUNT,
          partition: "aws",
          generation: "legacy",
        });
        if (!plan.ok) throw new Error(plan.unread);
        changes = plan.changes;
        standing(values.base);
        apply = () => walkA02({ port, values, account: ESTATE_ACCOUNT, ...run });
      }
      expect(changes).toMatchObject({
        release_store: {
          role: "Wardensec-Deploy",
          parameters: { BootstrapPrincipalArn: expect.stringMatching(/^arn:/) },
        },
        gate: { role: "Wardensec-Deploy" },
        seal: { stack: "wardensec-release" },
      });
      expect(changes).not.toHaveProperty("release_foundation");
      expect(JSON.stringify(changes)).not.toContain("DeployV2");
      expect(JSON.stringify(changes)).not.toContain("DeployRoleSuffix");
      const planned = passed(e.aws.calls);
      if (hosting === "ecs") expect(planned).toEqual([LEGACY]);
      const out = await apply().catch((error: Error) => ({ thrown: error.message }));
      // The standing base is taken as already made, and the store, gate and seal run to the end on the legacy role.
      expect(out).toMatchObject({
        state: "done",
        steps: expect.arrayContaining([{ stack: "wardensec-base", state: "already" }]),
      });
      expect(new Set(passed(e.aws.calls))).toEqual(new Set([LEGACY]));
      // The caller-run stacks pass no role; the store, the gate and the seal are each made on Wardensec-Deploy alone,
      // and no release foundation change set is made.
      const writes = e.aws.calls.filter((c) => c.action === "CreateChangeSet");
      expect(writes.map((c) => [c.input.StackName, c.input.RoleARN])).toEqual([
        ["wardensec-base-sign-in", undefined],
        ["wardensec-boundaries", undefined],
        ["wardensec-base-deploy", undefined],
        ["wardensec-release", LEGACY],
        ["wardensec-gate", LEGACY],
        ["wardensec-release", LEGACY],
      ]);
    },
  );

  it("installs a fresh ECS base on the fresh role with the grant setup builds from its own inputs", async () => {
    const plan = await ecsPlan(freshFiles, bootstrapEstate({ eksAudit: true }), "us-east-1");
    const now = Date.now();
    const credentials = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", sessionToken: "session-token" };
    const walk = {
      approval: "c".repeat(64),
      approvalSha: "d".repeat(64),
      installId: "abcd2345",
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
      committed: {},
    };
    const serialGrant = serialSetupGrant({
      walk,
      credentials,
      sessionExpires: now + 3_600_000,
      approvalExpires: now + 3_600_000,
      account: ESTATE_ACCOUNT,
      arn: SSO,
      source: () => ({
        credentialDigest: closeCredentialDigest(credentials.accessKeyId, credentials.sessionToken),
        issuedAt: now - 1_000,
      }),
    });
    expect(serialGrant).toBeDefined();
    // Another session's digest gives no grant at all.
    expect(
      serialSetupGrant({
        walk,
        credentials,
        sessionExpires: now + 3_600_000,
        approvalExpires: now + 3_600_000,
        account: ESTATE_ACCOUNT,
        arn: SSO,
        source: () => ({ credentialDigest: closeCredentialDigest("ASIAOTHER", "other"), issuedAt: now - 1_000 }),
      }),
    ).toBeUndefined();
    const reads = recordingAws({ "sts:GetCallerIdentity": () => ({ Account: ESTATE_ACCOUNT, Arn: SSO }) });
    const out = await runEcsA02({ ...plan.d, read: reads }, plan.ready, {
      ...io(),
      walk,
      ...(serialGrant ? { serialGrant } : {}),
    }).catch((error: Error) => ({ thrown: error.message }));
    // The grant admits the fresh role: the apply read the session back with its own caller, entered the serial
    // admission and created the release foundation in its admit stage under it. (This estate fixture models no
    // protocol-3 journal versions past that write, so the run ends there, never on the fresh-role refusal.)
    expect(out).not.toMatchObject({ detail: MISMATCH });
    expect(reads.calls.map((c) => c.action)).toEqual(["GetCallerIdentity"]);
    const created = plan.e.aws.calls.filter((c) => c.action === "CreateChangeSet");
    expect(created.map((c) => c.input.StackName)).toEqual(["wardensec-release-foundation"]);
    expect(created[0]?.input.Parameters).toEqual(
      expect.arrayContaining([
        { ParameterKey: "ReleaseCustodyStage", ParameterValue: "admit" },
        { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
      ]),
    );
    expect(plan.e.aws.calls.some((c) => c.action === "ExecuteChangeSet")).toBe(true);
    expect(plan.e.aws.calls.some((c) => c.action === "PutObject" && c.input.Key === "deploy-window.json")).toBe(true);
  });

  // Review: the generation is read only from exact, conclusive evidence of the base.
  it.each([
    [
      "an unrelated ValidationError",
      () =>
        Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Rate exceeded")),
    ],
    ["an empty page with more to come", () => Promise.resolve({ Stacks: [], NextToken: "more" })],
    ["an empty last page", () => Promise.resolve({ Stacks: [] })],
    ["a refused read", () => Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403))],
    [
      "a base without its parameters",
      () => Promise.resolve({ Stacks: [{ StackName: "wardensec-base", StackStatus: "CREATE_COMPLETE" }] }),
    ],
    ...(
      [
        ["an InstallId without a value", [{ ParameterKey: "InstallId" }]],
        ["an empty InstallId", [{ ParameterKey: "InstallId", ParameterValue: "" }]],
        [
          "a journal version row without a value",
          [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }, { ParameterKey: "DeployJournalVersion" }],
        ],
      ] as const
    ).map(
      ([name, Parameters]) =>
        [
          `a base with ${name}`,
          () =>
            Promise.resolve({
              Stacks: [{ StackName: "wardensec-base", StackStatus: "CREATE_COMPLETE", Parameters }],
            }),
        ] as const,
    ),
    [
      "another stack's description",
      () =>
        Promise.resolve({
          Stacks: [
            {
              StackName: "wardensec-gate",
              StackStatus: "CREATE_COMPLETE",
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }],
            },
          ],
        }),
    ],
  ] as const)("reads no generation from %s, and the apply's survey refuses it too", async (_, answer) => {
    const e = bootstrapEstate();
    const aws: typeof e.aws = {
      ...e.aws,
      call: ((service, action, input, output, options) =>
        action === "DescribeStacks" && input.StackName === "wardensec-base"
          ? answer().then((raw) => output.parse(raw))
          : e.aws.call(service, action, input, output, options)) as typeof e.aws.call,
    };
    expect(await a02DeployRoleSuffix({ aws, release: localOf(freshFiles) })).toMatchObject({ ok: false });
    // The apply on the classic release: with a conclusive base read it writes; with this one it writes nothing.
    const values = await read();
    if (!values.ok) throw new Error(values.unread);
    const writesOf = (calls: readonly { action: string }[]) =>
      calls.filter((c) => ["CreateChangeSet", "ExecuteChangeSet", "PutObject"].includes(c.action));
    const control = bootstrapEstate();
    await walkA02({
      port: { aws: control.aws, window: new WindowWorld().port(), region: "eu-central-1", release: localOf(FILES) },
      values,
      account: ESTATE_ACCOUNT,
      ...io(),
    }).catch(() => null);
    expect(writesOf(control.aws.calls).length).toBeGreaterThan(0);
    const out = await walkA02({
      port: { aws, window: new WindowWorld().port(), region: "eu-central-1", release: localOf(FILES) },
      values,
      account: ESTATE_ACCOUNT,
      ...io(),
    }).catch((error: Error) => ({ state: "thrown", detail: error.message }));
    expect(out).not.toMatchObject({ state: "done" });
    expect(writesOf(e.aws.calls)).toEqual([]);
  });

  it("reads a legacy generation from a readable parameter list without the journal key", async () => {
    const legacy = await a02DeployRoleSuffix({
      aws: bootstrapEstate({
        stacks: {
          "wardensec-base": {
            status: "CREATE_COMPLETE",
            parameters: { InstallId: "abcd2345", Hosting: "ecs" },
            outputs: {},
          },
        },
      }).aws,
      release: localOf(freshFiles),
    });
    expect(legacy).toEqual({ ok: true, suffix: undefined });
    // The shipped legacy default is an explicit empty journal version: still the legacy role.
    const shipped = await a02DeployRoleSuffix({
      aws: bootstrapEstate({
        stacks: {
          "wardensec-base": {
            status: "CREATE_COMPLETE",
            parameters: { InstallId: "abcd2345", Hosting: "ecs", DeployJournalVersion: "" },
            outputs: {},
          },
        },
      }).aws,
      release: localOf(freshFiles),
    });
    expect(shipped).toEqual({ ok: true, suffix: undefined });
  });

  it("stops the plan when the base cannot be read for the generation, never guessing a role", async () => {
    const denied = recordingAws({});
    const out = await a02DeployRoleSuffix({ aws: denied, release: localOf(freshFiles) });
    expect(out).toMatchObject({ ok: false, lines: [expect.stringContaining("Nothing was written.")] });
  });
});

it("preapproves only a distinct second IAM user under the caller's MFA trust", async () => {
  const primary = `arn:aws:iam::${ESTATE_ACCOUNT}:user/alice`;
  const second = `arn:aws:iam::${ESTATE_ACCOUNT}:user/team/bob`;
  const answers = Answers.parse({ ...ANSWERS, secondInstallerArn: second, operatorRoles: "create" });
  const values = await readA02Values({
    aws: setupReads(),
    answers,
    region: "eu-central-1",
    callerArn: primary,
    orgId: "o-abcdefghij",
    privateSubnets: async () => "subnet-0123456789abcdef0",
  });
  expect(values).toMatchObject({
    ok: true,
    principalArn: primary,
    base: {
      InstallerTrust: "iam-user-mfa",
      InstallerPrincipals: `${primary},${second}`,
      PermissionSetName: "",
    },
  });
  if (!values.ok) throw new Error(values.unread);
  expect(values.notes).toContain(`the installer trusts only ${primary} and ${second} with MFA`);
  expect(values.notes).toContainEqual(
    expect.stringContaining(`each trusting only ${primary} and ${second} with MFA present`),
  );
  for (const other of [
    primary,
    second.replace(ESTATE_ACCOUNT, "000000000000"),
    second.replace("user/", "role/"),
    second + "*",
    second + ",other",
    second + "\n",
    second.replace("/team/", "//"),
    second.replace("bob", "x".repeat(65)),
    second.replace("team", "a".repeat(480)),
  ]) {
    expect(installerTrustOf(primary, null, other).ok, other).toBe(false);
  }
  expect(installerTrustOf(SSO, "/", second).ok).toBe(false);
  expect(installerTrustOf(primary + ",other", null).ok).toBe(false);
  expect(Answers.safeParse({ ...ANSWERS, secondInstallerArn: second + ",*" }).success).toBe(false);
});

const owner = `arn:aws:iam::${ESTATE_ACCOUNT}:user/alice`;
const backup = `arn:aws:iam::${ESTATE_ACCOUNT}:user/team/bob`;
const planPair = (aws: ReturnType<typeof setupReads>, callerArn = owner, secondInstallerArn = backup) =>
  readA02Values({
    aws,
    callerArn,
    answers: Answers.parse({ ...ANSWERS, operatorRoles: "create", secondInstallerArn }),
    region: "eu-central-1",
    orgId: "o-abcdefghij",
    privateSubnets: async () => "subnet-0123456789abcdef0",
  });

it.each([backup, owner])(
  "A02 lets the second user take over without changing held trust (answer %s)",
  async (answer) => {
    const aws = setupReads({
      stack: () => ({
        Stacks: [
          {
            StackName: "wardensec-base",
            Parameters: [
              { ParameterKey: "InstallerTrust", ParameterValue: "iam-user-mfa" },
              { ParameterKey: "InstallerPrincipals", ParameterValue: [owner, backup].join(",") },
            ],
          },
        ],
      }),
      users: () => ({ Users: [{ Arn: owner, UserName: "alice", Path: "/" }], IsTruncated: false }),
    });
    const result = await planPair(aws, backup, answer);
    expect(result).toMatchObject({
      ok: true,
      principalArn: backup,
      base: { InstallerPrincipals: [owner, backup].join(",") },
    });
    if (result.ok)
      expect(result.notes.join(" ")).toContain(`each trusting only ${backup} and ${owner} with MFA present`);
  },
);

it.each([
  "missing",
  "wrong path",
  "denied",
  "malformed",
  "second page denied",
  "uncertain base",
  "fresh duplicate",
  "third user",
])("A02 refuses unverifiable installer trust before approval (%s)", async (mode) => {
  const aws = setupReads({
    users: (input) => {
      if (mode === "denied" || input.Marker) throw new AwsCallError("iam", "ListUsers", "AccessDenied", 403);
      if (mode === "malformed") return { Users: [{}], IsTruncated: false };
      if (mode === "second page denied") return { Users: [{ Arn: backup }], IsTruncated: true, Marker: "next" };
      return {
        Users: mode === "wrong path" ? [{ Arn: backup.replace("/team/", "/"), UserName: "bob", Path: "/" }] : [],
        IsTruncated: false,
      };
    },
    stack: () => {
      if (mode === "uncertain base") throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
      if (mode === "third user")
        return {
          Stacks: [
            {
              StackName: "wardensec-base",
              Parameters: [
                { ParameterKey: "InstallerTrust", ParameterValue: "iam-user-mfa" },
                { ParameterKey: "InstallerPrincipals", ParameterValue: [owner, backup].join(",") },
              ],
            },
          ],
        };
      throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
    },
  });
  const caller = mode === "fresh duplicate" ? backup : mode === "third user" ? owner + "x" : owner;
  const result = await planPair(aws, caller);
  expect(result.ok).toBe(false);
  if (!result.ok) expect(result.unread).toMatch(/installer|iam:ListUsers/i);
  if (mode === "second page denied") expect(aws.calls.filter((c) => c.action === "ListUsers")).toHaveLength(2);
});

it("A02 verifies the exact other user across IAM pages", async () => {
  const aws = setupReads({
    users: (input) =>
      input.Marker
        ? { Users: [{ Arn: backup, UserName: "bob", Path: "/team/" }], IsTruncated: false }
        : { Users: [], IsTruncated: true, Marker: "next" },
  });
  expect((await planPair(aws)).ok).toBe(true);
  expect(aws.calls.filter((c) => c.action === "ListUsers").map((c) => c.input.Marker)).toEqual([undefined, "next"]);
});

it.each(["aws-cn", "aws-us-gov", "aws"])("preserves a lone caller's IAM partition and path on %s", (partition) => {
  const caller = `arn:${partition}:iam::${ESTATE_ACCOUNT}:user/a!b/alice`;
  expect(installerTrustOf(caller, null)).toMatchObject({ ok: true, base: { InstallerPrincipals: caller } });
  expect(installerTrustOf(owner, null, caller).ok).toBe(false);
});
