import { describe, expect, it } from "vitest";
import { HttpAlbKeySource } from "../console/alb.js";
import { ConsoleProvider } from "../model/config.js";
import { PSL_FILE, PSL_PATH_ENV } from "../model/psl.js";
import { AWS_SDK_CLIENTS } from "./aws-call.js";
import { RESPONDER_ACTIONS } from "./checks/types.js";
import {
  ADDRESS_OUTPUTS,
  ADDRESS_PARAMETERS,
  ALB_COOKIE_SHARDS,
  ALB_KEY_HOST,
  albCookieShards,
  CONNECT_KEYS,
  CONSOLE_PLACEHOLDERS,
  CONSOLE_PROVIDERS,
  COOKIE_NAMES,
  cognitoIssuer,
  EDGE_NAME_LIMITS,
  EDGE_OUTPUTS,
  EDGE_PARAMETERS,
  EDGE_SELF_CODES,
  edgeNames,
  HELPER_ACTIONS,
  HUB_GLOBAL_PARAMETERS_ADDED,
  HUB_PARAMETERS_ADDED,
  INSTALL_ROWS,
  LAMBDA_BUILD,
  LAMBDA_ENTRIES,
  type ParameterSpec,
  RELEASE_FILES,
  RESPONDER_ENV,
  releaseObjectKey,
  releaseObjectUrl,
  STACK_NAMES,
  stackUuidOf,
} from "./contract.js";

const names = (list: readonly ParameterSpec[]) => list.map((p) => p.name);
const sorted = (list: readonly string[]) => [...list].sort();
const UUID = "3f9a1c2e-1111-4222-8333-444455556666";

// The plan's table and its inputs, transcribed. The contract adds ReleaseBucket (any customer's release bucket),
// ControllerServiceAccount (the controller identity the admission policy pins) and PasskeySignIn (defaults to on for
// new installs while keeping password and authenticator fallback), and carries WhereDnsLives into Launch 2 because EdgeChecks takes it.
// Launch 1 also takes ResponderCodeVersion and ReviewedCapabilities, which it never uses itself: Launch 2 defaults
// neither, so 4Continue has to carry them or the handoff stops on a value only the release page holds. The edge gains
// the output AlertTopicArn, so R6 can check the topic the watchers actually publish to. One install per estate
// took Environment and InstanceId out of both lists and put the hub's InstallId in: the edge names two
// things that outlive it. took every Lambda out of both: the address stack is the zone and nothing else, taking only
// the existing zone setup read; the edge loses the helper's and the responder's code versions, the setup page's network
// and the setup plane's three switches, and gains the zone's name servers, which the helper read before setup read them
// itself. The zone carries the install's tag, so the address stack takes the hub's InstallId too.
const PLAN_ADDRESS_PARAMETERS = ["InstallId", "WhereDnsLives", "ZoneName", "ExistingZoneId"];
const PLAN_EDGE_PARAMETERS = [
  "InstallId",
  "ZoneName",
  "ZoneId",
  "ConsoleHostname",
  "SigningHostname",
  "ClusterName",
  "VpcId",
  "ClusterSecurityGroupId",
  "EdgeSubnetCidrs",
  "EdgeAvailabilityZones",
  "InternetGatewayId",
  "ControllerRoleArn",
  "PagerTopicArn",
  "Release",
  "ReviewedCapabilities",
  "FirstOperatorEmail",
  "AlertEmail",
  "ConsoleIngressCidrs",
  "SignerIngressCidrs",
  "EdgeEnabled",
  "SigningHostnameChange",
  "ControllerDenyWaiver",
  "SessionHours",
];
// The three numbered ones are the operator's instructions; ZoneId is what the edge act writes into.
const PLAN_ADDRESS_OUTPUTS = ["1NextStep", "2NameServers", "3RecordTable", "ZoneId", "InstallId"];
const PLAN_EDGE_OUTPUTS = [
  "ConsoleTargetNaming",
  "1OpenWardensec",
  // the door's temporary password, its seven days and the reissue command.
  "2YourFirstSignIn",
  "3WhatIsExposed",
  "4PermissionsAdded",
  "ValuesForRender",
  "AlbArn",
  "AlbSecurityGroupId",
  "ConsoleTargetGroupArn",
  "SignerTargetGroupArn",
  "UserPoolId",
  "UserPoolClientId",
  "CognitoIssuer",
  "CognitoDomain",
  "EdgeSubnetCidrs",
  "ZoneNameServers",
  "AlertTopicArn",
  "ControllerDenyStatement",
];

describe("stack interfaces (C1)", () => {
  it("have no duplicate parameter or output and equal the plan's table plus the contract's additions", () => {
    for (const list of [
      names(ADDRESS_PARAMETERS),
      names(EDGE_PARAMETERS),
      [...ADDRESS_OUTPUTS],
      [...EDGE_OUTPUTS],
      names(HUB_PARAMETERS_ADDED),
      names(HUB_GLOBAL_PARAMETERS_ADDED),
    ]) {
      expect(new Set(list).size).toBe(list.length);
    }
    expect(sorted(names(ADDRESS_PARAMETERS))).toEqual(sorted(PLAN_ADDRESS_PARAMETERS));
    expect(sorted(names(EDGE_PARAMETERS))).toEqual(
      sorted([
        ...PLAN_EDGE_PARAMETERS,
        "DeployRoleSuffix",
        "AdministratorAlbSecurityGroupId",
        "AdministratorConsoleSecurityGroupId",
        "ReleaseBucket",
        "ConsoleTargetNaming",
        "ControllerServiceAccount",
        "FirstOperatorDisplayName",
        "PasskeySignIn",
        "EdgeUserPoolId",
        "EdgeUserPoolArn",
        "EdgeWebAclArn",
        "EdgeClientId",
        "EdgeDomain",
        "EdgeDeletionProtection",
        "EdgeTraffic",
        "EdgeGeneration",
        "WhereDnsLives",
        "RepositoryUrl",
        "SignerCodeVersion",
        "ZoneNameServers",
        // the signer runs the signed copy of its zip under the hub's code signing config.
        "CodeSigningConfigArn",
        "SignedCodeBucket",
        "SignerSignedKey",
        "SignerCodeSha256",
      ]),
    );
    expect([...ADDRESS_OUTPUTS]).toEqual(PLAN_ADDRESS_OUTPUTS);
    expect([...EDGE_OUTPUTS]).toEqual(PLAN_EDGE_OUTPUTS);
    expect(names(HUB_PARAMETERS_ADDED)).toEqual(["ReviewedCapabilities", "DnsAlarmsPage"]);
    expect(HUB_GLOBAL_PARAMETERS_ADDED).toEqual([{ name: "EdgeZoneIds", type: "CommaDelimitedList", default: "" }]);
  });

  it("carry the defaults and allowed values the templates must declare", () => {
    const edge = new Map<string, ParameterSpec>(EDGE_PARAMETERS.map((p) => [p.name, p]));
    const address = new Map<string, ParameterSpec>(ADDRESS_PARAMETERS.map((p) => [p.name, p]));
    expect(edge.get("InstallId")).toEqual({ name: "InstallId", type: "String", pattern: "^[a-z2-7]{8}$" });
    expect(address.get("InstallId")).toEqual({ name: "InstallId", type: "String", pattern: "^[a-z2-7]{8}$" });
    expect(address.get("ExistingZoneId")).toEqual({ name: "ExistingZoneId", type: "String", default: "" });
    expect(address.get("WhereDnsLives")?.allowed).toEqual(["elsewhere", "route53-here"]);
    expect(address.has("Environment") || address.has("InstanceId") || edge.has("Environment")).toBe(false);
    for (const p of ADDRESS_PARAMETERS) expect(p.type, p.name).toBe("String");
    expect(edge.get("EdgeEnabled")).toMatchObject({ default: "yes", allowed: ["yes", "no"] });
    for (const gone of ["SetupOpen", "BootstrapNonce", "SetupOperators"]) expect(edge.has(gone), gone).toBe(false);
    expect(edge.get("SigningHostnameChange")).toMatchObject({ default: "", allowed: ["", "discard-every-decision"] });
    expect(edge.get("ControllerDenyWaiver")?.default).toBe("");
    expect(edge.get("SessionHours")).toMatchObject({ type: "Number", default: "8" });
    expect(edge.get("SessionHours")?.allowed).toHaveLength(24);
    expect(edge.get("PasskeySignIn")).toMatchObject({ default: "on", allowed: ["off", "on"] });
    for (const p of [...ADDRESS_PARAMETERS, ...EDGE_PARAMETERS] as readonly ParameterSpec[]) {
      expect(p.name, p.name).toMatch(/^[A-Za-z0-9]{1,255}$/);
      expect(p.noEcho, p.name).toBeUndefined();
    }
    for (const o of [...ADDRESS_OUTPUTS, ...EDGE_OUTPUTS]) expect(o).toMatch(/^[A-Za-z0-9]{1,255}$/);
    // The load balancer is the one front door; config.yaml's enum still parses the retired provider's name.
    expect(CONSOLE_PROVIDERS).toEqual(["alb-cognito"]);
    expect(ConsoleProvider.options).toContain("alb-cognito");
  });

  it("name the stacks, the same for every install", () => {
    expect(STACK_NAMES).toEqual({
      base: "wardensec-base",
      gate: "wardensec-gate",
      hub: "wardensec-hub",
      hubGlobal: "wardensec-hub-global",
      cluster: "wardensec-cluster",
      // Warden on ECS, in the cluster stack's place, submitted by A05e and A11e.
      runtime: "wardensec-ecs",
      address: "wardensec-address",
      edge: "wardensec-edge",
      org: "wardensec-org",
      // Defend's hub stack, submitted by A17.
      defend: "wardensec-defend",
      memberDefend: "wardensec-member-defend",
    });
  });
});

describe("edgeNames", () => {
  // One install per estate: the front door's names are fixed, and only the two that outlive the edge stack carry the
  // hub's InstallId.
  it("builds every name from the account, the stack UUID and the install id", () => {
    expect(edgeNames("111111111111", UUID, "abcdefgh")).toEqual({
      ok: true,
      names: {
        alb: "wardensec-abcdefgh-e1",
        targetGroups: {
          console: "wardensec-edge-con",
          signer: "wardensec-edge-sgn",
          install: "wardensec-edge-ins",
        },
        securityGroups: { alb: "wardensec-edge-alb", install: "wardensec-install" },
        roles: {
          address: "wardensec-address",
          edgeHelper: "wardensec-edge-helper",
          install: "wardensec-install",
        },
        functions: {
          address: "wardensec-address",
          edgeHelper: "wardensec-edge-helper",
          install: "wardensec-install",
        },
        userPool: "wardensec-edge-abcdefgh",
        webAcl: "wardensec-edge",
        wafLogGroup: "aws-waf-logs-wardensec-edge",
        bootstrapSecret: "wardensec/abcdefgh/bootstrap-operator",
        cognitoDomainPrefix: "wardensec-edge-abcdefgh",
        edgeLogBucket: "wardensec-edge-logs-111111111111-abcdefgh",
      },
    });
  });

  it("keeps every name within AWS's limits and character rules", () => {
    const result = edgeNames("111111111111", UUID, "zzzzzzzz");
    if (!result.ok) throw new Error(result.reason);
    const n = result.names;
    const elb = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
    expect(n.alb.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.alb);
    expect(n.alb).toMatch(elb);
    expect(n.alb.startsWith("internal-")).toBe(false);
    for (const tg of Object.values(n.targetGroups)) {
      expect(tg.length, tg).toBeLessThanOrEqual(EDGE_NAME_LIMITS.targetGroup);
      expect(tg).toMatch(elb);
    }
    for (const sg of Object.values(n.securityGroups))
      expect(sg.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.securityGroup);
    for (const role of Object.values(n.roles)) {
      expect(role.length, role).toBeLessThanOrEqual(EDGE_NAME_LIMITS.role);
      expect(role).toMatch(/^[\w+=,.@-]+$/);
    }
    for (const fn of Object.values(n.functions)) {
      expect(fn.length, fn).toBeLessThanOrEqual(EDGE_NAME_LIMITS.function);
      expect(fn).toMatch(/^[A-Za-z0-9_-]+$/);
    }
    expect(n.userPool.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.userPool);
    expect(n.webAcl).toMatch(/^[\w-]{1,128}$/);
    expect(n.wafLogGroup).toMatch(/^aws-waf-logs-[\w./#-]+$/);
    expect(n.wafLogGroup.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.logGroup);
    expect(n.bootstrapSecret.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.secret);
    expect(n.cognitoDomainPrefix.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.cognitoDomainPrefix);
    expect(n.cognitoDomainPrefix).toMatch(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/);
    expect(n.edgeLogBucket.length).toBeLessThanOrEqual(EDGE_NAME_LIMITS.bucket);
    expect(n.edgeLogBucket).toMatch(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/);
  });

  it("refuses every malformed input with a sentence", () => {
    const refusals: [string, string, string, RegExp][] = [
      ["11111111111", UUID, "abcdefgh", /12 digits/],
      ["111111111111", "3F9A1C2E-1111-4222-8333-444455556666", "abcdefgh", /UUID/],
      ["111111111111", UUID, "wardensec", /InstallId/],
      ["111111111111", UUID, "ABCDEFGH", /InstallId/],
      ["111111111111", UUID, "", /InstallId/],
    ];
    for (const [account, uuid, installId, reason] of refusals) {
      const result = edgeNames(account, uuid, installId);
      expect(result.ok, String(reason)).toBe(false);
      if (!result.ok) {
        expect(result.reason).toMatch(reason);
        expect(result.reason.length).toBeLessThanOrEqual(400);
      }
    }
  });

  it("reads the stack UUID from a stack id", () => {
    expect(stackUuidOf(`arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/${UUID}`)).toBe(UUID);
    expect(stackUuidOf(UUID)).toBeNull();
  });
});

describe("edge identity names", () => {
  it("names one cookie per host, sharded by the load balancer", () => {
    expect(COOKIE_NAMES).toEqual({ console: "WardensecConsoleAuth", signer: "WardensecSignerAuth" });
    expect(ALB_COOKIE_SHARDS).toBe(4);
    expect(albCookieShards(COOKIE_NAMES.console)).toEqual([
      "WardensecConsoleAuth-0",
      "WardensecConsoleAuth-1",
      "WardensecConsoleAuth-2",
      "WardensecConsoleAuth-3",
    ]);
  });

  it("names the key host the verifier dials and the issuer it pins", async () => {
    const urls: string[] = [];
    const source = new HttpAlbKeySource("eu-central-1", (url) => {
      urls.push(url);
      return Promise.resolve(new Response("", { status: 404 }));
    });
    await source.key(UUID);
    expect(new URL(urls[0] ?? "").host).toBe(ALB_KEY_HOST("eu-central-1"));
    expect(ALB_KEY_HOST("eu-central-1")).toBe("public-keys.auth.elb.eu-central-1.amazonaws.com");
    expect(cognitoIssuer("eu-central-1", "eu-central-1_Example123")).toBe(
      "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Example123",
    );
  });
});

describe("release and Lambda bundles", () => {
  it("lists the release files and keeps every bundle among them", () => {
    // added wardensec-signer.zip: the edge template launches the signer function from it. added wardensec-defend.yaml
    // (act A17 submits it) and wardensec-verifier.zip (the Defend stack launches it, and A17 reads its digest from
    // release.json).
    // added wardensec-ecs.yaml: A05e and A11e submit it.
    expect(RELEASE_FILES).toHaveLength(15);
    expect((RELEASE_FILES as readonly string[]).includes("wardensec-ecs.yaml")).toBe(true);
    expect((RELEASE_FILES as readonly string[]).includes("wardensec-verifier.zip")).toBe(true);
    expect((RELEASE_FILES as readonly string[]).includes("wardensec-signer.zip")).toBe(true);
    // The act catalogue travels with the release too: the words on every act card, hashed, so a card cannot say one
    // thing while the release does another.
    expect((RELEASE_FILES as readonly string[]).includes("acts.json")).toBe(true);
    // the manifests archive is no release file. The kustomize tree it zipped is deleted and nothing builds it; the
    // chart is how a cluster is installed.
    expect(RELEASE_FILES.filter((f) => f.includes("manifests"))).toEqual([]);
    // A release file's one address is its content hash; nothing a release name says can move it.
    expect(releaseObjectKey("a".repeat(64))).toBe(`sha256/${"a".repeat(64)}`);
    for (const bad of ["", "A".repeat(64), "../x", "a".repeat(63), `${"a".repeat(64)}/..`]) {
      expect(() => releaseObjectKey(bad), bad).toThrow(/SHA-256/);
    }
    expect(releaseObjectUrl({ bucket: "b-1", region: "eu-central-1", sha256: "b".repeat(64) })).toBe(
      `https://b-1.s3.eu-central-1.amazonaws.com/sha256/${"b".repeat(64)}`,
    );
    expect(() => releaseObjectUrl({ bucket: "B/x", region: "eu-central-1", sha256: "b".repeat(64) })).toThrow(/bucket/);
    expect(() => releaseObjectUrl({ bucket: "b-1", region: "eu/x", sha256: "b".repeat(64) })).toThrow(/region/);
    for (const entry of Object.values(LAMBDA_ENTRIES)) {
      expect((RELEASE_FILES as readonly string[]).includes(entry.zip), entry.zip).toBe(true);
      expect(entry.files).toContain(PSL_FILE);
      expect(entry.files[0]).toBe("index.js");
      expect(entry.export).toBe("handler");
    }
    expect(LAMBDA_ENTRIES.helper).toMatchObject({ entry: "src/launch/handler.ts", zip: "wardensec-helper.zip" });
    expect(LAMBDA_ENTRIES.responder).toMatchObject({ entry: "src/install/handler.ts", zip: "wardensec-install.zip" });
    expect(LAMBDA_ENTRIES.responder.files).toContain("capabilities.json");
    expect(LAMBDA_BUILD).toEqual({
      runtime: "nodejs22.x",
      architecture: "arm64",
      bundle: "index.js",
      notices: "THIRD_PARTY_NOTICES",
      handler: "index.handler",
      external: ["@aws-sdk/*"],
    });
  });

  it("names the responder's environment, including the list's path the PSL loader reads", () => {
    expect(new Set(RESPONDER_ENV).size).toBe(RESPONDER_ENV.length);
    expect(RESPONDER_ENV).toContain(PSL_PATH_ENV);
    for (const name of RESPONDER_ENV) expect(name).toMatch(/^WARDEN_[A-Z_]+$/);
  });
});

describe("helper and responder actions", () => {
  it("gives the helpers the declared actions, and writes only while setup is open", () => {
    expect(sorted(HELPER_ACTIONS.address)).toEqual(
      sorted([
        "route53:ListHostedZones",
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets",
        "eks:DescribeCluster",
        "eks:ListPodIdentityAssociations",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeNatGateways",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeSecurityGroups",
        "iam:ListRoles",
        "sns:ListTopics",
      ]),
    );
    expect(sorted(HELPER_ACTIONS.edgeRead)).toEqual(
      sorted([
        "eks:DescribeCluster",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeNatGateways",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeInstances",
        "route53:GetHostedZone",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
      ]),
    );
    expect(HELPER_ACTIONS.edgeSetupOnly).toEqual([
      "cognito-idp:AdminCreateUser",
      "cognito-idp:AdminDeleteUser",
      "cognito-idp:AdminGetUser",
      "secretsmanager:PutSecretValue",
      "secretsmanager:DescribeSecret",
    ]);
    for (const action of [...HELPER_ACTIONS.address, ...HELPER_ACTIONS.edgeRead]) {
      expect(action, action).toMatch(/^[a-z0-9-]+:(Describe|Get|List)[A-Za-z]+$/);
    }
  });

  it("keeps the responder to metadata reads", () => {
    const pairs = RESPONDER_ACTIONS.map(([s, a]) => `${s}:${a}`);
    expect(new Set(pairs).size).toBe(pairs.length);
    for (const [service, action] of RESPONDER_ACTIONS) {
      expect(Object.hasOwn(AWS_SDK_CLIENTS, service), service).toBe(true);
      expect(
        /^(Describe|Get|List|Lookup)[A-Za-z]+$/.test(action) ||
          ["SimulatePrincipalPolicy", "AdminGetUser"].includes(action),
        `${service}:${action}`,
      ).toBe(true);
    }
    for (const never of [
      "secretsmanager:GetSecretValue",
      "cognito-idp:ListUsers",
      "cognito-idp:DescribeUserPoolClient",
      "kms:Decrypt",
      "s3:GetObject",
    ]) {
      expect(pairs).not.toContain(never);
    }
  });
});

describe("console values keys", () => {
  it("lets the Connect tool write exactly the common and alb-cognito keys", () => {
    expect([...CONNECT_KEYS]).toEqual([...CONSOLE_PLACEHOLDERS.common, ...CONSOLE_PLACEHOLDERS.albCognito]);
    const all = Object.values(CONSOLE_PLACEHOLDERS).flat();
    expect(new Set(all).size).toBe(all.length);
    for (const key of all) expect(key).toMatch(/^[A-Z][A-Z0-9_]+$/);
  });
});

describe("edge self codes and checklist rows", () => {
  it("bands the edge self codes and names each plainly", () => {
    expect(Object.fromEntries(Object.entries(EDGE_SELF_CODES).map(([code, spec]) => [code, spec.band]))).toEqual({
      CONSOLE_EDGE_BINDING: ["critical", "critical"],
      CONSOLE_EDGE_SUBNET: ["high", "high"],
      EDGE_DELEGATION_DRIFT: ["high", "high"],
      SETUP_PLANE_OPEN: ["info", "medium"],
    });
    expect(EDGE_SELF_CODES.SETUP_PLANE_OPEN.medium_from_day).toBe(7);
    for (const spec of Object.values(EDGE_SELF_CODES)) expect(spec.title).toMatch(/^[A-Z][^_]{10,100}$/);
  });

  // R2 and R14 are retired with the setup plane, and their ids are not reused.
  it("orders R1 and R3-R13 with only the declared dependencies, every row in phase 1", () => {
    expect(INSTALL_ROWS.map((r) => `${r.id} ${r.slug}`)).toEqual([
      "R1 address",
      "R3 capabilities",
      "R4 roles",
      "R5 endpoints",
      "R6 hub",
      "R7 accounts",
      "R8 org",
      "R9 cluster",
      "R10 slack",
      "R11 deploy",
      "R12 people",
      "R13 first-run",
    ]);
    const needs = Object.fromEntries(INSTALL_ROWS.filter((r) => r.needs.length > 0).map((r) => [r.id, [...r.needs]]));
    expect(needs).toEqual({
      R6: ["R4", "R5"],
      R7: ["R6"],
      R8: ["R6"],
      R11: ["R6", "R9"],
      R12: ["R11"],
      R13: ["R10", "R11"],
    });
    const seen = new Set<string>();
    for (const row of INSTALL_ROWS) {
      expect(row.phase).toBe(1);
      for (const need of row.needs) expect(seen.has(need), `${row.id} needs ${need}`).toBe(true);
      seen.add(row.id);
    }
  });
});
