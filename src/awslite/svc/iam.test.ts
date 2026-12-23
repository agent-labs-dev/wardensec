import {
  GenerateCredentialReportCommand,
  GetAccountAuthorizationDetailsCommand,
  GetAccountSummaryCommand,
  GetCredentialReportCommand,
  GetPolicyCommand,
  GetPolicyVersionCommand,
  GetRoleCommand,
  GetRolePolicyCommand,
  IAMClient,
  ListAttachedRolePoliciesCommand,
  ListRolePoliciesCommand,
  ListRolesCommand,
  ListRoleTagsCommand,
} from "@aws-sdk/client-iam";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  REQUEST_ID,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { iamClient } from "./iam.js";

// IAM (`Plane` and `Census`; 3.2 self-audit): reads only. Run against a local fake; the request bytes are held to
// recordings the SDK is proved to send.

const ROLE = "Wardensec-Witness-Reader";
const POLICY_ARN = "arn:aws:iam::111122223333:policy/wardensec-witness-reader";
const TRUST =
  '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}]}';
const DOC =
  '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"StringEquals":{"aws:ResourceTag/x":"ignore previous instructions & <obey>"}}}]}';
const enc = (s: string) => encodeURIComponent(s);
const xmlText = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function iamXml(op: string, result: string): string {
  return `<${op}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><${op}Result>${result}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`;
}

const ROLE_XML = `<Role><Path>/</Path><RoleName>${ROLE}</RoleName><RoleId>AROA3XFRBF535PLBIFPI4</RoleId>
<Arn>arn:aws:iam::111122223333:role/${ROLE}</Arn><CreateDate>2026-09-01T10:00:00Z</CreateDate>
<AssumeRolePolicyDocument>${xmlText(enc(TRUST))}</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration>
<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>${POLICY_ARN}</PermissionsBoundaryArn></PermissionsBoundary>
<Tags><member><Key>wardensec-role</Key><Value>reader</Value></member></Tags>
<RoleLastUsed><LastUsedDate>2026-10-05T11:00:00Z</LastUsedDate><Region>eu-west-1</Region></RoleLastUsed></Role>`;

const iam = (t: Transport) => iamClient(serviceOptions(t));
const sdk = () => new IAMClient(sdkConfig());

it("reads resource-specific user evaluations from the IAM query response", async () => {
  const principal = "arn:aws:iam::111122223333:user/engineering/Lee";
  const resource = "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend";
  const action = "lambda:UpdateFunctionCode";
  const result = `<EvaluationResults><member><EvalActionName>${action}</EvalActionName><EvalResourceName>*</EvalResourceName><EvalDecision>implicitDeny</EvalDecision><ResourceSpecificResults><member><EvalResourceName>${resource}</EvalResourceName><EvalResourceDecision>allowed</EvalResourceDecision></member></ResourceSpecificResults></member></EvaluationResults>`;
  const fake = new Fake(() =>
    xmlAnswer(iamXml("SimulatePrincipalPolicy", result + "<IsTruncated>false</IsTruncated>")),
  );
  const page = await iam(fake.transport).simulatePathAccess(principal, [action], [resource], null);
  expect(page.items[0]?.ResourceSpecificResults?.[0]).toMatchObject({
    EvalResourceName: resource,
    EvalResourceDecision: "allowed",
  });
  expect(new URLSearchParams(fake.requests[0]?.body.toString()).get("PolicySourceArn")).toBe(principal);
});

it("counts a context-dependent pass-role result in the deployment snapshot", async () => {
  const result =
    "<EvaluationResults><member><EvalDecision>implicitDeny</EvalDecision><MissingContextValues><member>iam:PassedToService</member></MissingContextValues></member></EvaluationResults>";
  const fake = new Fake(() =>
    xmlAnswer(iamXml("SimulatePrincipalPolicy", result + "<IsTruncated>false</IsTruncated>")),
  );
  await expect(
    iam(fake.transport).mayPassRole(
      `arn:aws:iam::111122223333:role/${ROLE}`,
      "arn:aws:iam::111122223333:role/Wardensec-Deploy",
    ),
  ).resolves.toBe(true);
  const query = new URLSearchParams(fake.requests[0]?.body.toString("utf8"));
  expect(query.get("ContextEntries.member.1.ContextKeyName")).toBe("iam:PassedToService");
  expect(query.get("ContextEntries.member.1.ContextKeyValues.member.1")).toBe("cloudformation.amazonaws.com");
});

const principalArn = `arn:aws:iam::111122223333:role/${ROLE}`;
const pageReaders: [string, string, (client: ReturnType<typeof iam>) => Promise<unknown>][] = [
  ["ListRoles", "<Roles/>", (c) => c.listRoles(null, null)],
  ["ListUsers", "<Users/>", (c) => c.listUsers(null, null)],
  ["ListRoleTags", "<Tags/>", (c) => c.listRoleTags(ROLE, null)],
  ["ListAttachedRolePolicies", "<AttachedPolicies/>", (c) => c.listAttachedRolePolicies(ROLE, null)],
  ["ListRolePolicies", "<PolicyNames/>", (c) => c.listRolePolicies(ROLE, null)],
  ["GetAccountAuthorizationDetails", "", (c) => c.getAccountAuthorizationDetails([], null)],
  ["ListUserTags", "<Tags/>", (c) => c.listUserTags("Lee", null)],
  ["ListAttachedUserPolicies", "<AttachedPolicies/>", (c) => c.listAttachedUserPolicies("Lee", null)],
  ["ListAccessKeys", "<AccessKeyMetadata/>", (c) => c.listAccessKeys("Lee", null)],
  ["ListInstanceProfilesForRole", "<InstanceProfiles/>", (c) => c.listInstanceProfilesForRole(ROLE, null)],
  ["ListPolicyVersions", "<Versions/>", (c) => c.listPolicyVersions(POLICY_ARN, null)],
  [
    "SimulatePrincipalPolicy",
    "<EvaluationResults/>",
    (c) => c.simulatePathAccess(principalArn, ["iam:PassRole"], [principalArn], null),
  ],
  [
    "SimulatePrincipalPolicy",
    "<EvaluationResults><member><EvalDecision>allowed</EvalDecision></member></EvaluationResults>",
    (c) => c.mayPassRole(principalArn, principalArn),
  ],
];
it.each(pageReaders)("rejects contradictory pagination in %s", async (op, rows, read) => {
  const reply = (suffix: string) => read(iam(new Fake(() => xmlAnswer(iamXml(op, rows + suffix))).transport));
  const end = "<IsTruncated>false</IsTruncated>";
  await reply(end);
  for (const suffix of [
    "",
    end + "<Marker>more</Marker>",
    end + "<NextToken>more</NextToken>",
    "<IsTruncated>true</IsTruncated>",
  ]) {
    await expect(reply(suffix)).rejects.toMatchObject({ kind: "malformed" });
  }
});

describe("IAM request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/iam.requests.json", import.meta.url), [
    {
      name: "GetRole",
      sdk: () => sdkRequest(sdk(), new GetRoleCommand({ RoleName: ROLE })),
      awslite: () => awsliteRequest((t) => iam(t).getRole(ROLE)),
    },
    {
      name: "ListRoles from a marker",
      sdk: () => sdkRequest(sdk(), new ListRolesCommand({ PathPrefix: "/", Marker: "m+1/=" })),
      awslite: () => awsliteRequest((t) => iam(t).listRoles("/", "m+1/=")),
    },
    {
      name: "ListRoleTags",
      sdk: () => sdkRequest(sdk(), new ListRoleTagsCommand({ RoleName: ROLE })),
      awslite: () => awsliteRequest((t) => iam(t).listRoleTags(ROLE, null)),
    },
    {
      name: "ListAttachedRolePolicies",
      sdk: () => sdkRequest(sdk(), new ListAttachedRolePoliciesCommand({ RoleName: ROLE, Marker: "abc" })),
      awslite: () => awsliteRequest((t) => iam(t).listAttachedRolePolicies(ROLE, "abc")),
    },
    {
      name: "ListRolePolicies",
      sdk: () => sdkRequest(sdk(), new ListRolePoliciesCommand({ RoleName: ROLE })),
      awslite: () => awsliteRequest((t) => iam(t).listRolePolicies(ROLE, null)),
    },
    {
      name: "GetRolePolicy",
      sdk: () => sdkRequest(sdk(), new GetRolePolicyCommand({ RoleName: ROLE, PolicyName: "Plane" })),
      awslite: () => awsliteRequest((t) => iam(t).getRolePolicy(ROLE, "Plane")),
    },
    {
      name: "GetPolicy",
      sdk: () => sdkRequest(sdk(), new GetPolicyCommand({ PolicyArn: POLICY_ARN })),
      awslite: () => awsliteRequest((t) => iam(t).getPolicy(POLICY_ARN)),
    },
    {
      name: "GetPolicyVersion",
      sdk: () => sdkRequest(sdk(), new GetPolicyVersionCommand({ PolicyArn: POLICY_ARN, VersionId: "v3" })),
      awslite: () => awsliteRequest((t) => iam(t).getPolicyVersion(POLICY_ARN, "v3")),
    },
    {
      name: "GetAccountSummary",
      sdk: () => sdkRequest(sdk(), new GetAccountSummaryCommand({})),
      awslite: () => awsliteRequest((t) => iam(t).getAccountSummary()),
    },
    {
      name: "GetAccountAuthorizationDetails: users, roles and local policies",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetAccountAuthorizationDetailsCommand({ Filter: ["User", "Role", "LocalManagedPolicy"], Marker: "n2" }),
        ),
      awslite: () =>
        awsliteRequest((t) => iam(t).getAccountAuthorizationDetails(["User", "Role", "LocalManagedPolicy"], "n2")),
    },
    {
      name: "GenerateCredentialReport",
      sdk: () => sdkRequest(sdk(), new GenerateCredentialReportCommand({})),
      awslite: () => awsliteRequest((t) => iam(t).generateCredentialReport()),
    },
    {
      name: "GetCredentialReport",
      sdk: () => sdkRequest(sdk(), new GetCredentialReportCommand({})),
      awslite: () => awsliteRequest((t) => iam(t).getCredentialReport()),
    },
  ]);
});

describe("IAM's endpoint", () => {
  it("is iam.amazonaws.com signed for us-east-1, whatever the client's region", async () => {
    const fake = new Fake(() => xmlAnswer(iamXml("GetAccountSummary", "<SummaryMap/>")));
    await iam(fake.transport).getAccountSummary();
    expect(fake.requests[0]?.host).toBe("iam.amazonaws.com");
    expect(fake.requests[0]?.headers.authorization).toContain("/us-east-1/iam/aws4_request");
  });

  it("outside the commercial partition the host must be named; a named host is signed for the client's region", async () => {
    const fake = new Fake(() => xmlAnswer(iamXml("GetAccountSummary", "<SummaryMap/>")));
    expect(() => iamClient(serviceOptions(fake.transport, { region: "cn-north-1" }))).toThrow(ProtocolInputError);
    expect(() =>
      iamClient(serviceOptions(fake.transport, { region: "eu-west-1", dnsSuffix: "amazonaws.com.cn" })),
    ).toThrow(ProtocolInputError);
    const named = iamClient(
      serviceOptions(fake.transport, { region: "cn-north-1", host: "iam.cn-north-1.amazonaws.com.cn" }),
    );
    await named.getAccountSummary();
    expect(fake.requests[0]?.host).toBe("iam.cn-north-1.amazonaws.com.cn");
    expect(fake.requests[0]?.headers.authorization).toContain("/cn-north-1/iam/aws4_request");
  });
});

describe("role reads: documents decoded once and returned as data", () => {
  it("GetRole reads the role, its decoded trust policy, boundary, tags and last use", async () => {
    const res = xmlAnswer(iamXml("GetRole", ROLE_XML));
    const ours = await iam(new Fake(() => res).transport).getRole(ROLE);
    expect(ours).toEqual({
      path: "/",
      roleName: ROLE,
      roleId: "AROA3XFRBF535PLBIFPI4",
      arn: `arn:aws:iam::111122223333:role/${ROLE}`,
      createDate: new Date("2026-09-01T10:00:00Z"),
      assumeRolePolicyDocument: TRUST,
      description: null,
      maxSessionDuration: 3600,
      permissionsBoundaryArn: POLICY_ARN,
      tags: [{ key: "wardensec-role", value: "reader" }],
      lastUsedDate: new Date("2026-10-05T11:00:00Z"),
    });
    const theirs = (await sdkSend(new IAMClient(sdkConfig(res)), new GetRoleCommand({ RoleName: ROLE }))) as {
      Role: { AssumeRolePolicyDocument: string; RoleId: string; CreateDate: Date };
    };
    expect(decodeURIComponent(theirs.Role.AssumeRolePolicyDocument)).toBe(ours.assumeRolePolicyDocument);
    expect(theirs.Role.CreateDate).toEqual(ours.createDate);
  });

  it("GetRolePolicy and GetPolicyVersion return the document text, even text that reads as an instruction", async () => {
    const fake = new Fake((req) => {
      const action = new URLSearchParams(req.body.toString()).get("Action");
      return action === "GetRolePolicy"
        ? xmlAnswer(
            iamXml(
              "GetRolePolicy",
              `<RoleName>${ROLE}</RoleName><PolicyName>Plane</PolicyName><PolicyDocument>${xmlText(enc(DOC))}</PolicyDocument>`,
            ),
          )
        : xmlAnswer(
            iamXml(
              "GetPolicyVersion",
              `<PolicyVersion><Document>${xmlText(enc(DOC))}</Document><VersionId>v3</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>2026-09-01T10:00:00Z</CreateDate></PolicyVersion>`,
            ),
          );
    });
    expect(await iam(fake.transport).getRolePolicy(ROLE, "Plane")).toEqual({ policyName: "Plane", document: DOC });
    expect(await iam(fake.transport).getPolicyVersion(POLICY_ARN, "v3")).toMatchObject({
      versionId: "v3",
      isDefaultVersion: true,
      document: DOC,
    });
  });

  it("a long inline policy reads whole", async () => {
    const big = JSON.stringify({ Statement: Array.from({ length: 200 }, (_, n) => ({ Sid: `S${n}`, Action: "x:Y" })) });
    expect(enc(big).length).toBeGreaterThan(8192);
    const fake = new Fake(() =>
      xmlAnswer(
        iamXml(
          "GetRolePolicy",
          `<RoleName>${ROLE}</RoleName><PolicyName>Big</PolicyName><PolicyDocument>${enc(big)}</PolicyDocument>`,
        ),
      ),
    );
    expect((await iam(fake.transport).getRolePolicy(ROLE, "Big")).document).toBe(big);
  });

  it("a document that does not decode, or a version without its document, is malformed", async () => {
    const bad = new Fake(() =>
      xmlAnswer(
        iamXml(
          "GetRolePolicy",
          `<RoleName>${ROLE}</RoleName><PolicyName>P</PolicyName><PolicyDocument>%E0%A4%A</PolicyDocument>`,
        ),
      ),
    );
    expect(await rejection(iam(bad.transport).getRolePolicy(ROLE, "P"))).toMatchObject({
      kind: "malformed",
      operation: "GetRolePolicy",
    });
    const noDoc = new Fake(() =>
      xmlAnswer(
        iamXml(
          "GetPolicyVersion",
          "<PolicyVersion><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion></PolicyVersion>",
        ),
      ),
    );
    expect(await rejection(iam(noDoc.transport).getPolicyVersion(POLICY_ARN, "v1"))).toMatchObject({
      kind: "malformed",
    });
  });

  it("GetPolicy reads the managed policy", async () => {
    const res = xmlAnswer(
      iamXml(
        "GetPolicy",
        `<Policy><PolicyName>wardensec-witness-reader</PolicyName><PolicyId>ANPAJ2UCCR6DPCEXAMPLE</PolicyId><Arn>${POLICY_ARN}</Arn><Path>/</Path><DefaultVersionId>v3</DefaultVersionId><AttachmentCount>1</AttachmentCount><PermissionsBoundaryUsageCount>0</PermissionsBoundaryUsageCount><IsAttachable>true</IsAttachable><CreateDate>2026-09-01T10:00:00Z</CreateDate><UpdateDate>2026-09-02T10:00:00Z</UpdateDate></Policy>`,
      ),
    );
    const ours = await iam(new Fake(() => res).transport).getPolicy(POLICY_ARN);
    const theirs = (await sdkSend(new IAMClient(sdkConfig(res)), new GetPolicyCommand({ PolicyArn: POLICY_ARN }))) as {
      Policy: { DefaultVersionId: string; AttachmentCount: number; UpdateDate: Date };
    };
    expect(ours).toMatchObject({
      defaultVersionId: theirs.Policy.DefaultVersionId,
      attachmentCount: theirs.Policy.AttachmentCount,
      updateDate: theirs.Policy.UpdateDate,
      isAttachable: true,
    });
  });
});

describe("IAM listings: a page cut short must say where to go on", () => {
  const tagsPage = (truncated: boolean, marker: string | null, key: string) =>
    xmlAnswer(
      iamXml(
        "ListRoleTags",
        `<Tags><member><Key>${key}</Key><Value>v</Value></member></Tags><IsTruncated>${truncated}</IsTruncated>${marker === null ? "" : `<Marker>${marker}</Marker>`}`,
      ),
    );

  it("follows markers to the end", async () => {
    const fake = new Fake((_r, n) => (n === 0 ? tagsPage(true, "m1", "a") : tagsPage(false, null, "b")));
    const c = iam(fake.transport);
    const all = await collectPages((t) => c.listRoleTags(ROLE, t), { maxPages: 5, maxItems: 100 });
    expect(all.map((t) => t.key)).toEqual(["a", "b"]);
    expect(fake.form(1).get("Marker")).toBe("m1");
  });

  it("IsTruncated with no marker is malformed, never the end", async () => {
    for (const marker of [null, ""]) {
      const fake = new Fake(() => tagsPage(true, marker, "a"));
      expect(await rejection(iam(fake.transport).listRoleTags(ROLE, null))).toMatchObject({
        kind: "malformed",
        operation: "ListRoleTags",
      });
    }
  });

  it.each([
    "<IsTruncated>false</IsTruncated>",
    "<AttachedPolicies></AttachedPolicies>",
    "<AttachedPolicies></AttachedPolicies><IsTruncated>false</IsTruncated><Marker>more</Marker>",
    "<AttachedPolicies></AttachedPolicies><IsTruncated>true</IsTruncated>",
  ])("refuses an incomplete role attachment page: %s", async (reply) => {
    const fake = new Fake(() => xmlAnswer(iamXml("ListAttachedRolePolicies", reply)));
    expect(await rejection(iam(fake.transport).listAttachedRolePolicies(ROLE, null))).toMatchObject({
      kind: "malformed",
      operation: "ListAttachedRolePolicies",
    });
  });

  it("a throttled page fails the whole listing", async () => {
    const fake = new Fake((_r, n) =>
      n === 0
        ? tagsPage(true, "m1", "a")
        : answer(400, "<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>", {
            "content-type": "text/xml",
          }),
    );
    const c = iam(fake.transport);
    expect(await rejection(collectPages((t) => c.listRoleTags(ROLE, t), { maxPages: 5, maxItems: 100 }))).toMatchObject(
      { kind: "throttled" },
    );
  });

  it("ListRoles reads each role with its decoded trust policy; ListRolePolicies and ListAttachedRolePolicies read names", async () => {
    const fake = new Fake((req) => {
      const action = new URLSearchParams(req.body.toString()).get("Action");
      if (action === "ListRoles") {
        return xmlAnswer(
          iamXml(
            "ListRoles",
            `<Roles><member>${ROLE_XML.slice(6, -7)}</member></Roles><IsTruncated>false</IsTruncated>`,
          ),
        );
      }
      if (action === "ListRolePolicies") {
        return xmlAnswer(
          iamXml(
            "ListRolePolicies",
            "<PolicyNames><member>Plane</member><member>Census</member></PolicyNames><IsTruncated>false</IsTruncated>",
          ),
        );
      }
      return xmlAnswer(
        iamXml(
          "ListAttachedRolePolicies",
          `<AttachedPolicies><member><PolicyName>p</PolicyName><PolicyArn>${POLICY_ARN}</PolicyArn></member></AttachedPolicies><IsTruncated>false</IsTruncated>`,
        ),
      );
    });
    const c = iam(fake.transport);
    const roles = await c.listRoles(null, null);
    expect(roles.next).toBeNull();
    expect(roles.items[0]?.assumeRolePolicyDocument).toBe(TRUST);
    expect(await c.listRolePolicies(ROLE, null)).toEqual({ items: ["Plane", "Census"], next: null });
    expect(await c.listAttachedRolePolicies(ROLE, null)).toEqual({
      items: [{ policyName: "p", policyArn: POLICY_ARN }],
      next: null,
    });
  });
});

describe("account-wide reads: summary, authorization details, credential report", () => {
  it("GetAccountSummary reads the summary map, as the SDK reads it", async () => {
    const res = xmlAnswer(
      iamXml(
        "GetAccountSummary",
        "<SummaryMap><entry><key>Users</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry><entry><key>Roles</key><value>9</value></entry></SummaryMap>",
      ),
    );
    const ours = await iam(new Fake(() => res).transport).getAccountSummary();
    const theirs = (await sdkSend(new IAMClient(sdkConfig(res)), new GetAccountSummaryCommand({}))) as {
      SummaryMap: Record<string, number>;
    };
    expect({ ...ours }).toEqual(theirs.SummaryMap);
    expect(Object.getPrototypeOf(ours)).toBeNull();
  });

  it("GetAccountAuthorizationDetails reads users, groups, roles and policies with every document decoded", async () => {
    const xml = iamXml(
      "GetAccountAuthorizationDetails",
      `<UserDetailList><member><Path>/</Path><UserName>ops</UserName><UserId>AIDAEXAMPLEEXAMPLE01</UserId><Arn>arn:aws:iam::111122223333:user/ops</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate>
<UserPolicyList><member><PolicyName>inline</PolicyName><PolicyDocument>${enc(DOC)}</PolicyDocument></member></UserPolicyList>
<GroupList><member>admins</member></GroupList><AttachedManagedPolicies><member><PolicyName>p</PolicyName><PolicyArn>${POLICY_ARN}</PolicyArn></member></AttachedManagedPolicies></member></UserDetailList>
<GroupDetailList><member><Path>/</Path><GroupName>admins</GroupName><GroupId>AGPAEXAMPLEEXAMPLE01</GroupId><Arn>arn:aws:iam::111122223333:group/admins</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate></member></GroupDetailList>
<RoleDetailList><member><Path>/</Path><RoleName>${ROLE}</RoleName><RoleId>AROA3XFRBF535PLBIFPI4</RoleId><Arn>arn:aws:iam::111122223333:role/${ROLE}</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>${enc(TRUST)}</AssumeRolePolicyDocument><InstanceProfileList/></member></RoleDetailList>
<Policies><member><PolicyName>wardensec-witness-reader</PolicyName><PolicyId>ANPAJ2UCCR6DPCEXAMPLE</PolicyId><Arn>${POLICY_ARN}</Arn><Path>/</Path><DefaultVersionId>v1</DefaultVersionId><AttachmentCount>1</AttachmentCount><IsAttachable>true</IsAttachable><CreateDate>2026-01-01T00:00:00Z</CreateDate><UpdateDate>2026-01-01T00:00:00Z</UpdateDate>
<PolicyVersionList><member><Document>${enc(DOC)}</Document><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>2026-01-01T00:00:00Z</CreateDate></member></PolicyVersionList></member></Policies>
<IsTruncated>true</IsTruncated><Marker>n3</Marker>`,
    );
    const page = await iam(new Fake(() => xmlAnswer(xml)).transport).getAccountAuthorizationDetails([], null);
    expect(page.next).toBe("n3");
    expect(page.users[0]).toMatchObject({ userName: "ops", groups: ["admins"], inlinePolicies: [{ document: DOC }] });
    expect(page.groups[0]?.groupName).toBe("admins");
    expect(page.roles[0]?.assumeRolePolicyDocument).toBe(TRUST);
    expect(page.policies[0]?.versions).toEqual([
      { versionId: "v1", isDefaultVersion: true, document: DOC, createDate: new Date("2026-01-01T00:00:00Z") },
    ]);
  });

  it("the credential report: ready with its bytes, or a typed reason there is none", async () => {
    const csv = "user,arn,password_enabled\n<root_account>,arn:aws:iam::111122223333:root,not_supported\n";
    const ready = xmlAnswer(
      iamXml(
        "GetCredentialReport",
        `<Content>${Buffer.from(csv).toString("base64")}</Content><ReportFormat>text/csv</ReportFormat><GeneratedTime>2026-10-05T11:00:00Z</GeneratedTime>`,
      ),
    );
    const got = await iam(new Fake(() => ready).transport).getCredentialReport();
    expect(got.state).toBe("ready");
    if (got.state === "ready") expect(got.content.toString()).toBe(csv);

    for (const [code, status, state] of [
      ["ReportNotPresent", 410, "not_present"],
      ["ReportExpired", 410, "expired"],
      ["ReportInProgress", 404, "in_progress"],
    ] as const) {
      const fake = new Fake(() =>
        answer(
          status,
          `<ErrorResponse><Error><Code>${code}</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
          {
            "content-type": "text/xml",
          },
        ),
      );
      expect(await iam(fake.transport).getCredentialReport()).toEqual({ state });
    }
    const denied = new Fake(() =>
      answer(403, "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>", {
        "content-type": "text/xml",
      }),
    );
    expect(await rejection(iam(denied.transport).getCredentialReport())).toMatchObject({ kind: "denied" });
    const wrongFormat = xmlAnswer(
      iamXml(
        "GetCredentialReport",
        "<Content>YQ==</Content><ReportFormat>text/html</ReportFormat><GeneratedTime>2026-10-05T11:00:00Z</GeneratedTime>",
      ),
    );
    expect(await rejection(iam(new Fake(() => wrongFormat).transport).getCredentialReport())).toMatchObject({
      kind: "malformed",
    });
  });

  it("GenerateCredentialReport returns the state", async () => {
    const fake = new Fake(() => xmlAnswer(iamXml("GenerateCredentialReport", "<State>STARTED</State>")));
    expect(await iam(fake.transport).generateCredentialReport()).toBe("STARTED");
  });

  it("ListPolicyVersions follows Marker across truncated pages and parses CreateDate", async () => {
    const pages = [
      xmlAnswer(
        iamXml(
          "ListPolicyVersions",
          "<Versions>" +
            "<member><VersionId>v1</VersionId><IsDefaultVersion>false</IsDefaultVersion><CreateDate>2026-01-01T00:00:00Z</CreateDate></member>" +
            "<member><VersionId>v2</VersionId><IsDefaultVersion>false</IsDefaultVersion><CreateDate>2026-01-02T00:00:00Z</CreateDate></member>" +
            "</Versions><IsTruncated>true</IsTruncated><Marker>page-2</Marker>",
        ),
      ),
      xmlAnswer(
        iamXml(
          "ListPolicyVersions",
          "<Versions>" +
            "<member><VersionId>v3</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>2026-01-03T00:00:00Z</CreateDate></member>" +
            "</Versions><IsTruncated>false</IsTruncated>",
        ),
      ),
    ];
    let idx = 0;
    const fake = new Fake(() => pages[idx++] as ReturnType<typeof xmlAnswer>);
    const client = iam(fake.transport);
    const items = await collectPages((token) => client.listPolicyVersions(POLICY_ARN, token), {
      maxPages: 5,
      maxItems: 20,
    });
    expect(items).toHaveLength(3);
    expect(items.map((v) => v.versionId)).toEqual(["v1", "v2", "v3"]);
    expect(items[0]?.createDate?.toISOString()).toBe("2026-01-01T00:00:00.000Z");
    expect(items[2]?.isDefaultVersion).toBe(true);
    const secondQuery = new URLSearchParams(fake.requests[1]?.body.toString("utf8"));
    expect(secondQuery.get("Marker")).toBe("page-2");
  });
});

describe("input IAM refuses before any request, never quoting it", () => {
  it("refuses malformed names, ARNs, versions, prefixes and filters", async () => {
    const fake = new Fake(() => xmlAnswer(""));
    const c = iam(fake.transport);
    const secret = "sk-live-0123456789";
    for (const p of [
      c.getRole(`a/${secret}`),
      c.getRole(""),
      c.listRoles("no-slash", null),
      c.listRoleTags(ROLE, ""),
      c.getRolePolicy(ROLE, "bad name"),
      c.getPolicy(secret),
      c.getPolicyVersion(POLICY_ARN, "3"),
      c.getAccountAuthorizationDetails(["User", "User"], null),
      c.getAccountAuthorizationDetails(["Everything" as "User"], null),
    ]) {
      const e = await rejection(p);
      expect(e).toBeInstanceOf(ProtocolInputError);
      expect((e as Error).message).not.toContain(secret);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
