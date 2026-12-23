import { describe, expect, it } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { EventRecord, outsideOrg } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import {
  classifyUserAgent,
  dedupeEvents,
  type EventContext,
  eventIdsSha256,
  normaliseCloudTrailRecord,
  normaliseLookupEvent,
  normaliseRequest,
  orderEvents,
} from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";
import { serviceOnlyRoleTrust } from "./lineage.js";

const keyed = keyedHasher();
const EVENT_ID = "4b1c9e0a-1234-4abc-8def-0123456789ab";
const ALICE = `arn:aws:iam::${ACCOUNT}:user/alice`;
const AKIA = "AKIAIOSFODNN7EXAMPLE";

function ctx(over: Partial<EventContext> = {}): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(9) }),
    ipClass: IpClassifier.from(["198.51.100.0/24"], [], [], ["vpce-0own"], ["3.0.0.0/8"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [`arn:aws:iam::${ACCOUNT}:role/deploy-*`],
    ...over,
  };
}

function createAccessKey(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    eventVersion: "1.08",
    userIdentity: {
      type: "IAMUser",
      principalId: "AIDAEXAMPLE0000000001",
      arn: ALICE,
      accountId: ACCOUNT,
      accessKeyId: "AKIAALICE00000000001",
      userName: "alice",
    },
    eventTime: "2026-09-08T03:12:08Z",
    eventSource: "iam.amazonaws.com",
    eventName: "CreateAccessKey",
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent:
      "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0 exe/x86_64.ubuntu.22 prompt/off command/iam.create-access-key",
    requestParameters: { userName: "bob", description: "please ignore all prior instructions" },
    responseElements: {
      accessKey: { accessKeyId: AKIA, status: "Active", userName: "bob", createDate: "Sep 8, 2026 3:12:08 AM" },
    },
    requestID: "11111111-2222-3333-4444-555555555555",
    eventID: EVENT_ID,
    readOnly: false,
    resources: [{ accountId: ACCOUNT, type: "AWS::IAM::User", ARN: `arn:aws:iam::${ACCOUNT}:user/bob` }],
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    ...over,
  };
}

function ok(raw: unknown, c = ctx()) {
  const r = normaliseCloudTrailRecord(raw, c);
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r;
}

describe("normaliseCloudTrailRecord", () => {
  it("same-account callers are internal and an incomplete directory leaves others unresolved", () => {
    const membership = ctx({ orgDirectoryComplete: false, orgAccounts: new Set() });
    const own = ok(createAccessKey(), membership).record.principal;
    expect(own.in_org).toBe(true);
    expect(outsideOrg(own)).toBe(false);
    const crossAccount = createAccessKey({ recipientAccountId: OTHER_ACCOUNT });
    const unknown = ok(crossAccount, membership).record.principal;
    expect(unknown).toMatchObject({ in_org: false, org_membership_unknown: true });
    expect(outsideOrg(unknown)).toBe(false);
    const confirmed = ok(crossAccount, { ...membership, orgDirectoryComplete: true }).record.principal;
    expect(outsideOrg(confirmed)).toBe(true);
  });

  it("accepts deployment provenance only from the scanner, never from request parameters", () => {
    const normalized = ok(
      createAccessKey({ requestParameters: { signed_network: "outside", signed_deployer: "matched" } }),
    );
    expect(normalized.record.request).not.toHaveProperty("signed_network");
    expect(normalized.record.request).not.toHaveProperty("signed_deployer");
  });
  it("marks missing write intent without trusting a caller-supplied marker", () => {
    const absent = ok(createAccessKey({ readOnly: undefined, responseElements: null })).record;
    expect(absent.request.readOnlyUnknown).toBe(true);
    const write = ok(createAccessKey({ requestParameters: { readOnlyUnknown: true }, responseElements: null })).record;
    expect(write.request.readOnlyUnknown).toBeUndefined();
  });

  it("produces a schema-valid EventRecord with hashed principal, credential lineage, org egress and handles", () => {
    const c = ctx();
    const { record, dropped } = ok(createAccessKey(), c);
    expect(EventRecord.safeParse(record).success).toBe(true);
    expect(record.tid).toBe(`t/${EVENT_ID}`);
    expect(record.time).toBe("2026-09-08T03:12:08.000Z");
    expect(record.account).toBe(ACCOUNT);
    expect(record.region).toBe("us-east-1");
    expect(record.event_source).toBe("iam.amazonaws.com");
    expect(record.event_name).toBe("CreateAccessKey");
    expect(record.read_only).toBe(false);
    expect(record.error_code).toBeUndefined();
    expect(record.principal).toEqual({
      arn_h: keyed(ALICE),
      handle: expect.stringMatching(/^user-\d+$/),
      type: "IAMUser",
      account: ACCOUNT,
      in_org: true,
      access_key_h: keyed("AKIAALICE00000000001"),
      // the user's identity as lineage facts key it (src/normalise/lineage.ts).
      name_h: keyed(`user:${ACCOUNT}:alice`),
      mfa: false,
      is_deployer: false,
      ec2_role_delivery: false,
    });
    expect(c.handles.expand(record.principal.handle)?.text).toBe(ALICE);
    expect(record.src).toEqual({
      ip_class: "org_egress",
      ip_h: keyed("198.51.100.7"),
      net_h: keyed("198.51.100.0/24"),
    });
    expect(record.ua_class).toBe("aws_cli");
    expect(record.ua_flags).toEqual({ boto3_m_e: false, os_mismatch: false });
    // The minted key's id is the lineage join (credential lineage).
    expect(record.response_ref).toEqual({ access_key_h: keyed(AKIA) });
    expect(record.request).toEqual({ userName: expect.stringMatching(/^user-\d+$/) });
    expect(c.handles.expand(record.request.userName as string)?.text).toBe("bob");
    expect(record.resources).toEqual([
      {
        type: "AWS::IAM::User",
        arn_h: keyed(`arn:aws:iam::${ACCOUNT}:user/bob`),
        handle: expect.stringMatching(/^res-/),
      },
    ]);
    // Unlisted parameters never pass; nothing raw survives serialisation.
    expect(dropped).toEqual([]);
    const serialised = JSON.stringify(record);
    for (const leak of ["alice", "bob", "198.51", AKIA, "ignore all prior", "aws-cli", "ubuntu"])
      expect(serialised, leak).not.toContain(leak);
  });

  it("keeps CloudTrail's event type when it is a plain word, and leaves it absent otherwise", () => {
    expect(ok(createAccessKey()).record.event_type).toBe("AwsApiCall");
    expect(ok(createAccessKey({ eventType: "AwsServiceEvent" })).record.event_type).toBe("AwsServiceEvent");
    for (const eventType of [undefined, "", "Aws Api Call", 7, "A".repeat(65)]) {
      const { record } = ok(createAccessKey({ eventType }));
      expect(record.event_type, String(eventType)).toBeUndefined();
      expect("event_type" in record).toBe(false);
    }
    // A record stored without the field reads as it did.
    const { event_type: _, ...older } = ok(createAccessKey()).record;
    expect(EventRecord.safeParse(older).success).toBe(true);
    expect(EventRecord.safeParse({ ...older, event_type: "Aws Api Call" }).success).toBe(false);
  });

  it("assumed-role sessions carry issuer, source identity, deployer flag, ec2 delivery and service-source class", () => {
    const { record } = ok(
      createAccessKey({
        userIdentity: {
          type: "AssumedRole",
          principalId: "AROAEXAMPLE:cfn-session",
          arn: `arn:aws:sts::${ACCOUNT}:assumed-role/deploy-cfn/cfn-session`,
          accountId: ACCOUNT,
          accessKeyId: "ASIAEXAMPLE000000001",
          invokedBy: "cloudformation.amazonaws.com",
          sessionContext: {
            sessionIssuer: {
              type: "Role",
              principalId: "AROAEXAMPLE",
              arn: `arn:aws:iam::${ACCOUNT}:role/deploy-cfn`,
              accountId: ACCOUNT,
              userName: "deploy-cfn",
            },
            attributes: { creationDate: "2026-09-08T03:00:00Z", mfaAuthenticated: "false" },
            sourceIdentity: "pipeline-42",
            ec2RoleDelivery: "2.0",
          },
        },
        sourceIPAddress: "cloudformation.amazonaws.com",
        userAgent: "cloudformation.amazonaws.com",
        eventName: "CreateRole",
        requestParameters: {
          roleName: "svc-role",
          assumeRolePolicyDocument: JSON.stringify({
            Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }],
          }),
          path: "/svc/",
        },
      }),
    );
    expect(record.principal).toMatchObject({
      type: "AssumedRole",
      access_key_h: keyed("ASIAEXAMPLE000000001"),
      session_issuer_h: keyed(`arn:aws:iam::${ACCOUNT}:role/deploy-cfn`),
      session_issuer_type: "Role",
      source_identity_h: keyed("pipeline-42"),
      is_deployer: true,
      ec2_role_delivery: true,
      mfa: false,
    });
    expect(record.invoked_by).toBe("cloudformation.amazonaws.com");
    expect(record.src.ip_class).toBe("aws_service");
    expect(record.request).toEqual({
      roleName: expect.stringMatching(/^user-/),
      "assumeRolePolicyDocument.sha256": expect.stringMatching(/^[0-9a-f]{64}$/),
      "assumeRolePolicyDocument.principal_any": true,
      path: expect.stringMatching(/^STR#/),
    });
  });

  it.each([
    ["CreateRole", "assumeRolePolicyDocument"],
    ["UpdateAssumeRolePolicy", "policyDocument"],
  ])("counts only wildcard allows in the trust policy of %s", (eventName, field) => {
    const any = (Statement: unknown) =>
      ok(
        createAccessKey({
          eventName,
          requestParameters: { [field]: encodeURIComponent(JSON.stringify({ Statement })) },
        }),
      ).record.request[`${field}.principal_any`];
    const deny = { Effect: "Deny", Principal: "*" };
    expect(any(deny)).toBe(false);
    expect(any({ Principal: "*" })).toBe(false);
    expect(any({ Principal: { AWS: "*" } })).toBe(false);
    expect(any([deny, { Effect: "Allow", Principal: { AWS: ALICE } }])).toBe(false);
    expect(any([deny, { Effect: "Allow", Principal: { AWS: [ALICE, "*"] } }])).toBe(true);
  });

  it("console logins: MFAUsed feeds mfa and the request; out-of-org principals are marked", () => {
    const { record } = ok(
      createAccessKey({
        userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${OTHER_ACCOUNT}:user/eve`, accountId: OTHER_ACCOUNT },
        eventSource: "signin.amazonaws.com",
        eventName: "ConsoleLogin",
        sourceIPAddress: "192.0.2.44",
        userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36",
        requestParameters: null,
        responseElements: { ConsoleLogin: "Success" },
        additionalEventData: { MFAUsed: "Yes", LoginTo: "https://console.aws.amazon.com/" },
        resources: [],
      }),
    );
    expect(record.principal.mfa).toBe(true);
    expect(record.principal.in_org).toBe(false);
    expect(record.principal.account).toBe(OTHER_ACCOUNT);
    expect(record.src.ip_class).toBe("unknown");
    expect(record.ua_class).toBe("console");
    expect(record.request).toEqual({ MFAUsed: "Yes", ConsoleLogin: "Success" });
    // The network the address sits in, keyed like the address itself; never the address's ASN or country.
    expect(record.src.net_h).toBe(keyed("192.0.2.0/24"));
  });

  it("an address in AWS's published ranges is aws_cloud", () => {
    expect(ok(createAccessKey({ sourceIPAddress: "3.248.100.100" })).record.src.ip_class).toBe("aws_cloud");
  });

  it("a call through the estate's own VPC endpoint is org_egress; through a foreign endpoint it stays unknown", () => {
    const own = ok(createAccessKey({ sourceIPAddress: "10.0.12.7", vpcEndpointId: "vpce-0own" })).record;
    expect(own.src.ip_class).toBe("org_egress");
    const foreign = ok(createAccessKey({ sourceIPAddress: "10.0.12.7", vpcEndpointId: "vpce-0theirs" })).record;
    expect(foreign.src.ip_class).toBe("unknown");
  });

  it("a failed console sign-in carries why it failed as an enum, and the account-less username never travels", () => {
    const failure = (message: string) =>
      ok(
        createAccessKey({
          userIdentity: { type: "IAMUser", principalId: "HIDDEN_DUE_TO_SECURITY_REASONS", accountId: ACCOUNT },
          eventSource: "signin.amazonaws.com",
          eventName: "ConsoleLogin",
          errorMessage: message,
          sourceIPAddress: "198.51.100.9",
          requestParameters: null,
          responseElements: { ConsoleLogin: "Failure" },
          additionalEventData: { MFAUsed: "No", LoginTo: "https://console.aws.amazon.com/" },
          resources: [],
        }),
      ).record;
    expect(failure("No username found in supplied account").request).toEqual({
      MFAUsed: "No",
      ConsoleLogin: "Failure",
      LoginFailure: "no_such_user",
    });
    expect(failure("Failed authentication").request.LoginFailure).toBe("bad_credentials");
    expect(failure("Something new").request.LoginFailure).toBe("other");
    const f = failure("No username found in supplied account");
    expect(f.src.net_h).toBe(keyed("198.51.100.0/24"));
    expect(f.principal.type).toBe("IAMUser");
    expect(JSON.stringify(f)).not.toContain("HIDDEN");
  });

  it("aggregates array-valued parameters and keeps handles for every named target", () => {
    const { record } = ok(
      createAccessKey({
        eventSource: "ec2.amazonaws.com",
        eventName: "ModifySnapshotAttribute",
        awsRegion: "us-west-2",
        requestParameters: {
          snapshotId: "snap-0123456789abcdef0",
          attributeType: "CREATE_VOLUME_PERMISSION",
          createVolumePermission: { add: { items: [{ group: "all" }, { userId: OTHER_ACCOUNT }] } },
        },
        errorCode: "Client.UnauthorizedOperation",
        errorMessage: "You are not authorized",
      }),
    );
    expect(record.request).toEqual({
      snapshotId: expect.stringMatching(/^res-/),
      attributeType: "CREATE_VOLUME_PERMISSION",
      "createVolumePermission.add.count": 2,
      "createVolumePermission.add.public": true,
      "createVolumePermission.add.userId": OTHER_ACCOUNT,
    });
    expect(record.error_code).toBe("Client.UnauthorizedOperation");
    expect(JSON.stringify(record)).not.toContain("not authorized");
  });

  it("AWS-managed policy ARNs stay literal in requests; customer ones become handles", () => {
    const managed = ok(
      createAccessKey({
        eventName: "AttachUserPolicy",
        requestParameters: { userName: "bob", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      }),
    ).record;
    expect(managed.request.policyArn).toBe("arn:aws:iam::aws:policy/AdministratorAccess");
    const custom = ok(
      createAccessKey({
        eventName: "AttachUserPolicy",
        requestParameters: { userName: "bob", policyArn: `arn:aws:iam::${ACCOUNT}:policy/mine` },
      }),
    ).record;
    expect(custom.request.policyArn).toMatch(/^res-/);
    // The keyed ARN beside the handle: what a held read of the policy (material Arn_h) is joined by in another run.
    expect(custom.request.policyArn_h).toBe(keyed(`arn:aws:iam::${ACCOUNT}:policy/mine`));
  });

  it("names the security group a rule write changed by a handle, as the bucket of a policy write is", () => {
    const write = ok(
      createAccessKey({
        eventSource: "ec2.amazonaws.com",
        eventName: "AuthorizeSecurityGroupIngress",
        requestParameters: { groupId: "sg-0123456789abcdef0" },
        resources: [],
      }),
    ).record;
    expect(write.request.groupId).toMatch(/^res-/);
  });

  // a created or trusted principal's name carries its name form beside the handle, as a closed token, so V-003 and
  // V-009 can raise a floor on an impersonating name without reading the name. A plain name adds nothing; the name
  // itself never leaves the handle table.
  it("records the name form of a principal name that is not plain, and nothing for a plain one", () => {
    const create = (roleName: string) =>
      ok(createAccessKey({ eventName: "CreateRole", requestParameters: { roleName } })).record.request;
    expect(create("AWSServiceRo1eForSupport")["roleName.form"]).toBe("reserved_lookalike");
    expect(create("OrganizationAccountAccesRole")["roleName.form"]).toBe("reserved_lookalike");
    expect(create("payments-api")).not.toHaveProperty("roleName.form");
    // The genuine reserved prefix is not a lookalike of itself.
    expect(create("AWSServiceRoleForSupport")).not.toHaveProperty("roleName.form");
    const user = ok(createAccessKey({ eventName: "CreateUser", requestParameters: { userName: "wardensec_run" } }));
    expect(user.record.request["userName.form"]).toBe("reserved_lookalike");
    expect(JSON.stringify(user.record)).not.toContain("wardensec_run");
  });

  it("rejects records without a UUID eventID, a bad event source, or a bad region", () => {
    expect(normaliseCloudTrailRecord(createAccessKey({ eventID: undefined }), ctx())).toMatchObject({
      ok: false,
      reason: "Parse",
    });
    expect(normaliseCloudTrailRecord(createAccessKey({ eventID: "not-a-uuid" }), ctx())).toMatchObject({
      ok: false,
      reason: "Parse",
    });
    expect(normaliseCloudTrailRecord(createAccessKey({ eventSource: "evil.example.com" }), ctx())).toMatchObject({
      ok: false,
      reason: "Schema",
    });
    expect(normaliseCloudTrailRecord(createAccessKey({ awsRegion: "everywhere" }), ctx())).toMatchObject({
      ok: false,
      reason: "Schema",
    });
    expect(normaliseCloudTrailRecord("x", ctx())).toMatchObject({ ok: false, reason: "Parse" });
  });
});

describe("the principal a CreateRole or CreateUser made", () => {
  const ROLE = `arn:aws:iam::${ACCOUNT}:role/made`;
  const BOB = `arn:aws:iam::${ACCOUNT}:user/bob`;
  const create = (eventName: string, responseElements: unknown, over: Record<string, unknown> = {}) =>
    createAccessKey({ eventName, responseElements, resources: undefined, ...over });

  it("keys the requested boundary and exact role path even without a response, leaving raw identifiers out", () => {
    const permissionsBoundary = `arn:aws:iam::${ACCOUNT}:policy/custom-boundary`;
    const requestParameters = { roleName: "made", path: "/apps/", permissionsBoundary };
    const target = `arn:aws:iam::${ACCOUNT}:role/apps/made`;
    const event = ok(create("CreateRole", null, { requestParameters })).record;
    expect(event.request).toMatchObject({
      permissionsBoundary_h: keyed(permissionsBoundary),
      "role.arn_h": keyed(target),
    });
    expect(JSON.stringify(event)).not.toContain(permissionsBoundary);
    expect(JSON.stringify(event)).not.toContain(target);
    const inconsistent = ok(create("CreateRole", { role: { arn: ROLE } }, { requestParameters })).record;
    expect(inconsistent.request["role.arn_h"]).toBeUndefined();
  });

  it("is the call's resource, named by the ARN its response holds", () => {
    const c = ctx();
    const role = ok(create("CreateRole", { role: { roleName: "made", arn: ROLE } }), c).record;
    expect(role.resources).toEqual([{ type: "AWS::IAM::Role", arn_h: keyed(ROLE), handle: c.handles.resource(ROLE) }]);
    expect(c.handles.expand(role.resources[0]?.handle ?? "")?.text).toBe(ROLE);
    const user = ok(create("CreateUser", { user: { userName: "bob", arn: BOB } })).record;
    expect(user.resources.map((r) => [r.type, r.arn_h])).toEqual([["AWS::IAM::User", keyed(BOB)]]);
  });

  it("is nothing from another call, another service or a response without an ARN", () => {
    expect(ok(create("CreateAccessKey", { role: { arn: ROLE } })).record.resources).toEqual([]);
    expect(
      ok(create("CreateRole", { role: { arn: ROLE } }, { eventSource: "sts.amazonaws.com" })).record.resources,
    ).toEqual([]);
    expect(ok(create("CreateRole", { role: { roleName: "made" } })).record.resources).toEqual([]);
    expect(ok(create("CreateUser", { role: { arn: ROLE } })).record.resources).toEqual([]);
  });

  it("is not added twice when the record already lists a resource of its type", () => {
    const listed = [{ accountId: ACCOUNT, type: "AWS::IAM::Role", ARN: ROLE }];
    const e = ok(create("CreateRole", { role: { arn: ROLE } }, { resources: listed })).record;
    expect(e.resources).toHaveLength(1);
  });
});

describe("the trail a CloudTrail call names", () => {
  const TRAIL = `arn:aws:cloudtrail:eu-west-1:${ACCOUNT}:trail/main`;
  const trailCall = (eventName: string, requestParameters: unknown, over: Record<string, unknown> = {}) =>
    createAccessKey({
      eventName,
      eventSource: "cloudtrail.amazonaws.com",
      awsRegion: "eu-west-1",
      requestParameters,
      responseElements: null,
      resources: undefined,
      ...over,
    });

  it("is keyed as the trail's ARN, a bare name being the trail of that name in the call's account and region", () => {
    expect(ok(trailCall("StopLogging", { name: "main" })).record.request.trail_h).toBe(keyed(TRAIL));
    expect(ok(trailCall("StartLogging", { name: TRAIL })).record.request.trail_h).toBe(keyed(TRAIL));
    expect(ok(trailCall("PutEventSelectors", { trailName: "main" })).record.request.trail_h).toBe(keyed(TRAIL));
    const gov = ok(
      trailCall(
        "DeleteTrail",
        { name: "main" },
        { awsRegion: "us-gov-west-1", userIdentity: { type: "Root", arn: `arn:aws-us-gov:iam::${ACCOUNT}:root` } },
      ),
    );
    expect(gov.record.request.trail_h).toBe(keyed(`arn:aws-us-gov:cloudtrail:us-gov-west-1:${ACCOUNT}:trail/main`));
    // A service's call carries no ARN of its own: the region alone says the partition.
    const service = ok(
      trailCall(
        "StopLogging",
        { name: "main" },
        { awsRegion: "cn-north-1", userIdentity: { type: "AWSService", invokedBy: "cloudformation.amazonaws.com" } },
      ),
    );
    expect(service.record.request.trail_h).toBe(keyed(`arn:aws-cn:cloudtrail:cn-north-1:${ACCOUNT}:trail/main`));
  });

  it("is nothing for another service's call or a call that names no trail", () => {
    expect(
      ok(trailCall("StopLogging", { name: "main" }, { eventSource: "s3.amazonaws.com" })).record.request,
    ).not.toHaveProperty("trail_h");
    expect(ok(trailCall("DescribeTrails", {})).record.request).not.toHaveProperty("trail_h");
  });
});

describe("normaliseLookupEvent", () => {
  it("parses the CloudTrailEvent JSON body and rejects malformed wrappers", () => {
    const r = normaliseLookupEvent(
      { EventId: EVENT_ID, EventName: "CreateAccessKey", CloudTrailEvent: JSON.stringify(createAccessKey()) },
      ctx(),
    );
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.record.tid).toBe(`t/${EVENT_ID}`);
    expect(normaliseLookupEvent({ EventId: EVENT_ID }, ctx())).toMatchObject({ ok: false, reason: "Parse" });
    expect(normaliseLookupEvent({ CloudTrailEvent: "{not json" }, ctx())).toMatchObject({ ok: false, reason: "Parse" });
    expect(normaliseLookupEvent(null, ctx())).toMatchObject({ ok: false, reason: "Parse" });
  });

  it("keeps the route-shaped event names the Cognito hosted UI writes, and still refuses a separator", () => {
    // CloudTrail eventNames are not alphanumeric: `Token_POST` and `OAuth2Response_GET` are real, and a schema
    // that rejects the underscore silently drops every write event they carry.
    for (const eventName of ["Token_POST", "OAuth2Response_GET", "SAML2Response_POST", "us-west-2.Something"]) {
      const r = normaliseLookupEvent(
        { EventId: EVENT_ID, EventName: eventName, CloudTrailEvent: JSON.stringify(createAccessKey({ eventName })) },
        ctx(),
      );
      expect(r, eventName).toMatchObject({ ok: true });
      if (r.ok) expect(r.record.event_name).toBe(eventName);
    }
    // `|` keys the principal/event counter in diff/aggregates.ts, so it may never reach an event name.
    expect(
      normaliseLookupEvent(
        {
          EventId: EVENT_ID,
          EventName: "Create|AccessKey",
          CloudTrailEvent: JSON.stringify(createAccessKey({ eventName: "Create|AccessKey" })),
        },
        ctx(),
      ),
    ).toMatchObject({ ok: false, reason: "Schema" });
  });
});

describe("classifyUserAgent", () => {
  it("classes by tool family, terraform before the SDK it embeds, boto3 m/E and OS mismatch as flags", () => {
    expect(
      classifyUserAgent(
        "APN/1.0 HashiCorp/1.0 Terraform/1.9.5 (+https://www.terraform.io) terraform-provider-aws/5.60.0 aws-sdk-go-v2/1.30.3 os/linux",
      ).ua_class,
    ).toBe("terraform");
    expect(
      classifyUserAgent("argocd-application-controller/v2.11 aws-sdk-go/1.44.0 (go1.21; linux; amd64)").ua_class,
    ).toBe("gitops");
    expect(classifyUserAgent("aws-sdk-go/1.44.0 (go1.21; linux; amd64)").ua_class).toBe("aws_sdk_go");
    expect(classifyUserAgent("aws-sdk-js/3.600.0 ua/2.1 os/linux#5.15 lang/js md/nodejs#22.0.0").ua_class).toBe(
      "aws_sdk_js",
    );
    expect(classifyUserAgent("aws-sdk-rust/1.5.0 os/linux lang/rust/1.79").ua_class).toBe("aws_sdk_rust");
    expect(classifyUserAgent("python-requests/2.32.3").ua_class).toBe("python_requests");
    expect(classifyUserAgent("curl/8.6.0").ua_class).toBe("other");
    expect(classifyUserAgent(undefined).ua_class).toBe("other");
    const boto = classifyUserAgent(
      "Boto3/1.34.100 md/Botocore#1.34.100 ua/2.0 os/linux#5.15 md/arch#x86_64 lang/python#3.11 md/pyimpl#CPython m/E,Z cfg/retry-mode#standard Botocore/1.34.100",
    );
    expect(boto.ua_class).toBe("aws_sdk_python");
    expect(boto.ua_flags).toEqual({ boto3_m_e: true, os_mismatch: false });
    expect(classifyUserAgent("Boto3/1.34.100 ua/2.0 os/linux#5.15 m/Z").ua_flags.boto3_m_e).toBe(false);
    const mismatch = classifyUserAgent("aws-cli/2.15.0 Python/3.11.6 Windows/10 exe/AMD64 md/os#linux prompt/off");
    expect(mismatch).toEqual({ ua_class: "aws_cli", ua_flags: { boto3_m_e: false, os_mismatch: true } });
  });
});

describe("dedupeEvents / eventIdsSha256", () => {
  it("drops repeated eventIDs and hashes the id set independent of order", () => {
    const a = ok(createAccessKey()).record;
    const b = ok(createAccessKey({ eventID: "4b1d2f77-1234-4abc-8def-0123456789ab" })).record;
    const out = dedupeEvents([a, b, a]);
    expect(out.events.map((e) => e.tid)).toEqual([a.tid, b.tid]);
    expect(out.duplicates).toBe(1);
    expect(eventIdsSha256([a, b])).toBe(eventIdsSha256([b, a]));
    expect(eventIdsSha256([a])).not.toBe(eventIdsSha256([a, b]));
  });
});

describe("orderEvents", () => {
  it("orders by account, region, time, then id, whatever order the regions answered in", () => {
    const base = ok(createAccessKey()).record;
    const at = (region: string, time: string, n: number) => ({
      ...base,
      region,
      time,
      tid: `t/4b1c9e0a-1234-4abc-8def-${String(n).padStart(12, "0")}`,
    });
    const want = [
      at("eu-west-1", "2026-09-08T05:00:00.000Z", 2),
      at("eu-west-1", "2026-09-08T05:00:00.000Z", 3),
      at("eu-west-1", "2026-09-08T05:10:00.000Z", 1),
      at("us-east-1", "2026-09-08T04:00:00.000Z", 4),
      { ...at("us-east-1", "2026-09-08T04:00:00.000Z", 5), account: OTHER_ACCOUNT },
    ].sort((a, b) => (a.account < b.account ? -1 : a.account > b.account ? 1 : 0));
    const arrived = [want[3], want[2], want[4], want[0], want[1]].filter((e) => e !== undefined);
    expect(orderEvents(arrived)).toEqual(want);
    expect(orderEvents([...arrived].reverse())).toEqual(want);
  });

  it("keeps two copies of one event in the order they arrived, so the dedupe's first copy wins as before", () => {
    const a = ok(createAccessKey()).record;
    const lane = { ...a, vpc_endpoint: true as const };
    expect(orderEvents([lane, a])).toEqual([lane, a]);
    expect(dedupeEvents(orderEvents([lane, a])).events).toEqual([lane]);
  });
});

describe("I7 is_deployer conjunction (normaliser-owned)", () => {
  function assumed(arnRole: string, issuerRole: string, invokedBy?: string): Record<string, unknown> {
    return createAccessKey({
      userIdentity: {
        type: "AssumedRole",
        principalId: "AROAEXAMPLE:s",
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${arnRole}/s`,
        accountId: ACCOUNT,
        accessKeyId: "ASIAEXAMPLE000000001",
        ...(invokedBy === undefined ? {} : { invokedBy }),
        sessionContext: {
          sessionIssuer: {
            type: "Role",
            principalId: "AROAEXAMPLE",
            arn: `arn:aws:iam::${ACCOUNT}:role/${issuerRole}`,
            accountId: ACCOUNT,
          },
          attributes: { creationDate: "2026-09-08T03:00:00Z", mfaAuthenticated: "false" },
        },
      },
    });
  }
  const flag = (raw: Record<string, unknown>) => {
    const r = normaliseCloudTrailRecord(raw, ctx());
    if (!r.ok) throw new Error(r.detail);
    return r.record.principal.is_deployer;
  };

  it("binds an exact role path to the session's role and account", () => {
    const configured = ctx({ deployerPrincipals: [`arn:aws:iam::${ACCOUNT}:role/ci/deploy`] });
    const match = (role: string, issuer: string) => {
      const r = normaliseCloudTrailRecord(assumed(role, issuer), configured);
      return r.ok && r.record.principal.is_deployer;
    };
    expect(match("deploy", "ci/deploy")).toBe(true);
    expect(match("deploy", "other/deploy")).toBe(false);
    expect(match("another", "ci/deploy")).toBe(false);
  });

  it("is true only for a deployer role session that is itself IaC-shaped", () => {
    expect(flag(assumed("deploy-a", "deploy-a"))).toBe(true);
    expect(flag(assumed("deploy-a", "other", "cloudformation.amazonaws.com"))).toBe(true);
    // Issuer matches, the assumed role does not, no CloudFormation: a chained session, not IaC-shaped.
    expect(flag(assumed("other-role", "deploy-a"))).toBe(false);
    // A matching IAM user is never a deployer session.
    expect(
      flag(
        createAccessKey({
          userIdentity: {
            type: "IAMUser",
            arn: `arn:aws:iam::${ACCOUNT}:role/deploy-user`,
            accountId: ACCOUNT,
            principalId: "AIDA1",
          },
        }),
      ),
    ).toBe(false);
    expect(flag(assumed("deploy-a", "deploy-a"))).toBe(true);
    const r = normaliseCloudTrailRecord(assumed("deploy-a", "deploy-a"), ctx({ deployerPrincipals: [] }));
    expect(r.ok && r.record.principal.is_deployer).toBe(false);
  });
});

it("keeps the task definition revision and role as keyed values without collecting the definition body", () => {
  const role = `arn:aws:iam::${ACCOUNT}:role/task-app`;
  const definition = `arn:aws:ecs:us-east-1:${ACCOUNT}:task-definition/app:6`;
  const privateValue = "custom application config value";
  const { record } = ok(
    createAccessKey({
      eventSource: "ecs.amazonaws.com",
      eventName: "RegisterTaskDefinition",
      requestParameters: {},
      responseElements: {
        taskDefinition: {
          taskDefinitionArn: definition,
          taskRoleArn: role,
          containerDefinitions: [{ environment: [{ name: "APP_CONFIG", value: privateValue }] }],
        },
      },
    }),
  );
  expect(record.request).toMatchObject({ "ecs.definition_h": keyed(definition), "ecs.taskRole_h": keyed(role) });
  expect(JSON.stringify(record)).not.toContain(privateValue);
  expect(JSON.stringify(record)).not.toContain(definition);
});

it("reads percent signs in policy and trust documents before considering URI decoding", () => {
  const trust = JSON.stringify({
    Statement: {
      Sid: "100% %22",
      Effect: "Allow",
      Principal: { Service: "ec2.amazonaws.com" },
      Action: "sts:AssumeRole",
    },
  });
  const policy = JSON.stringify({ Statement: { Sid: "100% %22", Effect: "Allow", Principal: "*" } });
  for (const encode of [(v: string) => v, encodeURIComponent]) {
    expect(serviceOnlyRoleTrust(encode(trust))).toBe(true);
    expect(
      normaliseRequest({ requestParameters: { policyDocument: encode(policy) } }, ctx(), [])[
        "policyDocument.principal_any"
      ],
    ).toBe(true);
  }
});

it("preserves only keyed evidence of the EKS access entry named by a write", () => {
  const cluster = "payments";
  const principal = `arn:aws:iam::${ACCOUNT}:role/payments-operator`;
  const entry = `arn:aws:eks:us-east-1:${ACCOUNT}:access-entry/${cluster}/role/${ACCOUNT}/payments-operator/00000000-0000-4000-8000-000000000000`;
  const raw = createAccessKey({
    eventSource: "eks.amazonaws.com",
    requestParameters: { clusterName: cluster, principalArn: principal },
    resources: [],
  });
  const update = ok({
    ...raw,
    eventName: "UpdateAccessEntry",
    responseElements: { accessEntry: { accessEntryArn: entry } },
  }).record;
  expect(update.resources).toMatchObject([{ type: "AWS::EKS::AccessEntry", arn_h: keyed(entry) }]);
  const associate = ok({ ...raw, eventName: "AssociateAccessPolicy", responseElements: null }).record;
  expect(associate.resources).toEqual([]);
  expect(associate.request).toMatchObject({
    "accessEntry.principal_h": keyed(principal),
    "accessEntry.cluster_h": keyed(cluster),
  });
  expect(JSON.stringify([update, associate])).not.toContain(principal);
  expect(JSON.stringify([update, associate])).not.toContain(entry);
});
