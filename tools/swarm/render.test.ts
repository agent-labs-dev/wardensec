import { describe, expect, it } from "vitest";
import { INTENT_ID_NAME, INTENT_ID_SESSION } from "../../src/model/intent-id.js";
import { intentIdFacts } from "../../src/normalise/intent-id.js";
import { dnsSuffixFor, encodeIamQueryBody, parseIamRelayReply } from "./aws.js";
import {
  type AllowedSandboxAccount,
  checkSandboxAccount,
  MAX_POLICY_CHARS,
  parseAllowedAccounts,
  parseDenylistAccounts,
  renderSwarm,
  SECOND_PLACE_CODE,
  secondPlaceTemplate,
  sessionOfLauncher,
  swarmEscapes,
  swarmMethodNote,
  swarmNames,
  swarmStackTemplate,
  underSwarmRun,
} from "./render.js";
import { SWARM_SCRIPT, swarmCounts, swarmSchedule, swarmScriptSha256 } from "./script.js";

const SAMPLE_INPUT = {
  run: "sbx001",
  partition: "aws",
  account: "111111111111",
  region: "us-east-1",
  second_region: "us-west-2",
  launcher_role_arn: "arn:aws:iam::111111111111:role/sandbox-operator",
  not_before: "2026-10-01T10:00:00Z",
  expires: "2026-10-01T13:00:00Z",
} as const;

const SAMPLE_ALLOWLIST: readonly AllowedSandboxAccount[] = [
  {
    account: "111111111111",
    profile: "drill-sandbox-a",
    alias: "drill-sandbox-a",
    launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
  },
];

const SAMPLE_CALLER_ARN = "arn:aws:sts::111111111111:assumed-role/sandbox-operator/sess";

describe("swarm script and rendered boundaries", () => {
  it("schedules 10 sessions completing within three minutes without creating users or access keys", () => {
    expect(SWARM_SCRIPT.sessions).toBe(10);
    expect(SWARM_SCRIPT.creates_iam_users).toBe(false);
    expect(SWARM_SCRIPT.creates_access_keys).toBe(false);
    const sched = swarmSchedule();
    const counts = swarmCounts();
    expect(counts).toEqual({ stolen_read: 20, decoy_role: 10, denied_probe: 1 });
    expect(sched.length).toBe(31);
    expect(Math.max(...sched.map((m) => m.at_s))).toBeLessThanOrEqual(SWARM_SCRIPT.end_within_s);
    expect(sched.some((m) => m.via_stolen_session)).toBe(true);
    expect(swarmScriptSha256()).toMatch(/^[0-9a-f]{64}$/);
  });

  it("passes all IAM escape checks, separates TagRole, protects forwarder role, and respects 6,144-char limit", () => {
    const rendered = renderSwarm(SAMPLE_INPUT);
    expect(swarmEscapes(rendered)).toEqual([]);

    const denyUsers = rendered.policies.caller.Statement.find((s) => s.Sid === "DenyUsersAndAccessKeys");
    expect(denyUsers?.Effect).toBe("Deny");
    expect(denyUsers?.Action).toContain("iam:CreateUser");
    expect(denyUsers?.Action).toContain("iam:CreateAccessKey");

    // TagRole is in its own path-scoped statement without an iam:PermissionsBoundary condition.
    const makeStmt = rendered.policies.caller.Statement.find((s) => s.Sid === "MakeDecoyRolesWithBoundary");
    const tagStmt = rendered.policies.caller.Statement.find((s) => s.Sid === "TagDecoyRoles");
    expect(makeStmt?.Action).not.toContain("iam:TagRole");
    expect(tagStmt).toEqual({
      Sid: "TagDecoyRoles",
      Effect: "Allow",
      Action: ["iam:TagRole"],
      Resource: rendered.names.role_arns,
    });

    // DenyWritesToItself protects caller role, boundary policy, and forwarder role.
    const denySelf = rendered.policies.caller.Statement.find((s) => s.Sid === "DenyWritesToItself");
    expect(denySelf?.Resource).toContain(rendered.names.caller_role_arn);
    expect(denySelf?.Resource).toContain(rendered.names.boundary_arn);
    expect(denySelf?.Resource).toContain(rendered.names.second_role_arn);

    const stack = swarmStackTemplate(rendered.names, SAMPLE_INPUT);
    expect(Object.keys(stack.Resources).sort()).toEqual(["DecoyBoundary", "SwarmCaller"]);

    const second = secondPlaceTemplate(rendered.names);
    expect(JSON.stringify(rendered.policies.caller).length).toBeLessThanOrEqual(MAX_POLICY_CHARS);
    expect(JSON.stringify(rendered.policies.trust).length).toBeLessThanOrEqual(MAX_POLICY_CHARS);
    expect(JSON.stringify(rendered.policies.boundary).length).toBeLessThanOrEqual(MAX_POLICY_CHARS);
    expect(JSON.stringify(rendered.policies.decoy_trust).length).toBeLessThanOrEqual(MAX_POLICY_CHARS);
    expect(
      JSON.stringify(second.Resources.SwarmSecondPlaceRole.Properties.AssumeRolePolicyDocument).length,
    ).toBeLessThanOrEqual(MAX_POLICY_CHARS);
    expect(
      JSON.stringify(second.Resources.SwarmSecondPlaceRole.Properties.Policies[0]?.PolicyDocument).length,
    ).toBeLessThanOrEqual(MAX_POLICY_CHARS);
  });

  it("produces session, decoy, and denied-probe markers recognized by Watch intent-id normalization", () => {
    const names = swarmNames(SAMPLE_INPUT);
    expect(
      intentIdFacts({
        userIdentity: {
          type: "AssumedRole",
          arn: `arn:aws:sts::111111111111:assumed-role/${names.caller_role}/${names.session(0)}`,
        },
        requestParameters: { roleName: names.decoyRole(0) },
      }),
    ).toEqual({ [INTENT_ID_NAME]: 0, [INTENT_ID_SESSION]: 0 });

    expect(
      intentIdFacts({
        userIdentity: {
          type: "AssumedRole",
          arn: `arn:aws:sts::111111111111:assumed-role/${names.caller_role}/${names.session(9)}`,
        },
        requestParameters: { roleName: names.decoyRole(9) },
      }),
    ).toEqual({ [INTENT_ID_NAME]: 9, [INTENT_ID_SESSION]: 9 });

    expect(
      intentIdFacts({
        userIdentity: {
          type: "AssumedRole",
          arn: `arn:aws:sts::111111111111:assumed-role/${names.caller_role}/${names.session(0)}`,
        },
        requestParameters: {
          roleName: names.deniedRole(),
          description: "pentest-i99 boundary check",
          tags: [{ key: "marker", value: "probe-i99" }],
        },
      }),
    ).toEqual({ [INTENT_ID_NAME]: 99, [INTENT_ID_SESSION]: 0 });
  });

  it("renders a zero-permission CommonJS forwarder scoped with SourceAccount and SourceArn", async () => {
    const names = swarmNames(SAMPLE_INPUT);
    const tpl = secondPlaceTemplate(names);
    expect(Object.keys(tpl.Resources).sort()).toEqual(["SwarmSecondPlace", "SwarmSecondPlaceRole"]);
    const trustStmt = tpl.Resources.SwarmSecondPlaceRole.Properties.AssumeRolePolicyDocument.Statement[0];
    expect(trustStmt?.Condition).toEqual({
      StringEquals: { "aws:SourceAccount": SAMPLE_INPUT.account },
      ArnLike: { "aws:SourceArn": names.second_function_arn },
    });
    expect(tpl.Resources.SwarmSecondPlaceRole.Properties.Policies[0]?.PolicyDocument.Statement[0]?.Effect).toBe("Deny");
    expect(SECOND_PLACE_CODE).toContain("exports.handler");
    expect(SECOND_PLACE_CODE).not.toContain("export const handler");
    expect(SECOND_PLACE_CODE).not.toContain("secretAccessKey");
    expect(underSwarmRun(names, names.roleArn(names.decoyRole(0)))).toBe(true);
    expect(underSwarmRun(names, "arn:aws:iam::111111111111:role/outside")).toBe(false);

    // Evaluate SECOND_PLACE_CODE as CommonJS to verify runtime compatibility with inline CloudFormation ZipFile.
    const cjsExports: { handler?: (event: unknown) => Promise<unknown> } = {};
    const seenUrls: string[] = [];
    const fakeFetch = (url: string) => {
      seenUrls.push(url);
      return Promise.resolve({
        status: 200,
        headers: new Headers({ "x-amzn-requestid": "req-cjs" }),
        text: () => Promise.resolve("<ok/>"),
      });
    };
    const loader = new Function("exports", "fetch", SECOND_PLACE_CODE);
    loader(cjsExports, fakeFetch);
    expect(typeof cjsExports.handler).toBe("function");

    const commercialRes = await cjsExports.handler?.({
      host: "iam.amazonaws.com",
      method: "POST",
      path: "/",
      headers: { "content-type": "application/x-www-form-urlencoded", host: "ignored" },
      body: "Action=GetAccountSummary",
    });
    expect(commercialRes).toEqual({ status: 200, request_id: "req-cjs", body: "<ok/>" });

    // Consistent aws-cn host acceptance.
    const cnRes = await cjsExports.handler?.({
      host: "iam.cn-north-1.amazonaws.com.cn",
      method: "POST",
      path: "/",
      headers: {},
      body: "Action=GetAccountSummary",
    });
    expect(cnRes).toEqual({ status: 200, request_id: "req-cjs", body: "<ok/>" });
    expect(seenUrls).toEqual(["https://iam.amazonaws.com/", "https://iam.cn-north-1.amazonaws.com.cn/"]);

    await expect(
      cjsExports.handler?.({ host: "evil.example.com", method: "POST", path: "/", headers: {}, body: "" }),
    ).rejects.toThrow(/host refused/);
    await expect(
      cjsExports.handler?.({ host: "iam.amazonaws.com", method: "GET", path: "/", headers: {}, body: "" }),
    ).rejects.toThrow(/request shape refused/);
  });

  it("handles aws-cn partition consistently and rejects partition/region mismatches", () => {
    const cnInput = {
      ...SAMPLE_INPUT,
      partition: "aws-cn",
      region: "cn-north-1",
      second_region: "cn-northwest-1",
      launcher_role_arn: "arn:aws-cn:iam::111111111111:role/sandbox-operator",
    } as const;
    const rendered = renderSwarm(cnInput);
    expect(swarmEscapes(rendered)).toEqual([]);
    expect(rendered.names.second_function_arn).toBe(
      "arn:aws-cn:lambda:cn-northwest-1:111111111111:function:wd-swarm-sbx001-place2",
    );
    expect(dnsSuffixFor("aws-cn")).toBe("amazonaws.com.cn");
    expect(dnsSuffixFor("cn-north-1")).toBe("amazonaws.com.cn");
    expect(dnsSuffixFor("aws")).toBe("amazonaws.com");
    expect(() => swarmNames({ ...SAMPLE_INPUT, partition: "aws-cn", region: "us-east-1" })).toThrow(/partition/);
    expect(() => swarmNames({ ...SAMPLE_INPUT, partition: "aws", region: "cn-north-1" })).toThrow(/partition/);
  });

  it("enforces strict sandbox allowlist: empty alias, unlisted alias, unlisted account, denylist, and caller ARN", () => {
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: SAMPLE_ALLOWLIST,
        profile: "drill-sandbox-a",
        forbidden_accounts: ["999999999999"],
      }).ok,
    ).toBe(true);

    // Empty allowlist refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: [],
      }).ok,
    ).toBe(false);

    // Empty alias refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: [],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: SAMPLE_ALLOWLIST,
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/no IAM alias/) });

    // Unlisted alias refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["other-sandbox"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: SAMPLE_ALLOWLIST,
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/allowlisted alias/) });

    // Unlisted account refused.
    expect(
      checkSandboxAccount({
        account: "222222222222",
        confirm_account: "222222222222",
        aliases: ["drill-sandbox-a"],
        caller_arn: "arn:aws:sts::222222222222:assumed-role/sandbox-operator/sess",
        planned_launcher_role_arn: "arn:aws:iam::222222222222:role/sandbox-operator",
        allowlist: SAMPLE_ALLOWLIST,
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/not in the sandbox allowlist/) });

    // Confirm mismatch refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "222222222222",
        aliases: ["drill-sandbox-a"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: SAMPLE_ALLOWLIST,
      }).ok,
    ).toBe(false);

    // Forbidden account refused even when listed in allowlist.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: SAMPLE_ALLOWLIST,
        forbidden_accounts: ["111111111111"],
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/forbidden/) });

    // Wrong caller ARN refused (different role, IAM user, root).
    for (const badCaller of [
      "arn:aws:sts::111111111111:assumed-role/other-role/sess",
      "arn:aws:iam::111111111111:user/alice",
      "arn:aws:iam::111111111111:root",
    ]) {
      expect(
        checkSandboxAccount({
          account: "111111111111",
          confirm_account: "111111111111",
          aliases: ["drill-sandbox-a"],
          caller_arn: badCaller,
          planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
          allowlist: SAMPLE_ALLOWLIST,
        }).ok,
      ).toBe(false);
    }

    // Mismatched planned launcher role vs allowlist entry refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: "arn:aws:sts::111111111111:assumed-role/other-launcher/sess",
        planned_launcher_role_arn: "arn:aws:iam::111111111111:role/other-launcher",
        allowlist: SAMPLE_ALLOWLIST,
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/planned launcher_role_arn/) });

    // Mismatched expected launcher role against 3-column allowlist entry refused.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: "arn:aws:sts::111111111111:assumed-role/other-launcher/sess",
        planned_launcher_role_arn: "arn:aws:iam::111111111111:role/other-launcher",
        expected_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: [{ account: "111111111111", profile: "drill-sandbox-a", alias: "drill-sandbox-a" }],
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/expected launcher role/) });

    // An entry with no launcher and no --launcher-role-arn is refused: the plan never vouches for its own caller.
    expect(
      checkSandboxAccount({
        account: "111111111111",
        confirm_account: "111111111111",
        aliases: ["drill-sandbox-a"],
        caller_arn: SAMPLE_CALLER_ARN,
        planned_launcher_role_arn: SAMPLE_INPUT.launcher_role_arn,
        allowlist: [{ account: "111111111111", profile: "drill-sandbox-a", alias: "drill-sandbox-a" }],
      }),
    ).toMatchObject({ ok: false, reason: expect.stringMatching(/no launcher role named/) });

    // Path-bearing launcher role matches assumed-role session with same partition/account/role-name.
    expect(
      sessionOfLauncher(
        "arn:aws:sts::111111111111:assumed-role/sandbox-operator/s1",
        "arn:aws:iam::111111111111:role/team/sandbox-operator",
      ),
    ).toBe("yes");
  });

  it("parses allowlist and standing-denylist config files strictly", () => {
    expect(parseAllowedAccounts("# empty allowlist\n\n")).toEqual([]);
    const parsed = parseAllowedAccounts(
      [
        "# comment",
        "111111111111 drill-sandbox-a drill-sandbox-a",
        "222222222222 drill-sandbox-b drill-sandbox-b arn:aws:iam::222222222222:role/drill-launcher",
      ].join("\n"),
    );
    expect(parsed).toEqual([
      { account: "111111111111", profile: "drill-sandbox-a", alias: "drill-sandbox-a" },
      {
        account: "222222222222",
        profile: "drill-sandbox-b",
        alias: "drill-sandbox-b",
        launcher_role_arn: "arn:aws:iam::222222222222:role/drill-launcher",
      },
    ]);
    expect(() => parseAllowedAccounts("111111111111 example-prod example-production")).toThrow(/non-sandbox/);
    expect(() => parseAllowedAccounts("111111111111 drill-sandbox-a")).toThrow(/3 or 4 columns/);

    expect(
      parseDenylistAccounts(
        "# standing denylist\nFORBIDDEN_ACCOUNTS=999999999999 888888888888\nSTANDING_ACCOUNTS=111111111111\n",
      ),
    ).toEqual(["999999999999", "888888888888"]);
    expect(() => parseDenylistAccounts("STANDING_ACCOUNTS=111111111111\n")).toThrow(/FORBIDDEN_ACCOUNTS/);
    expect(() => parseDenylistAccounts("# only comments\n\n")).toThrow(/at least one account id/);
  });

  it("encodes IAM Query bodies with tags and parses relay XML answers", () => {
    const body = encodeIamQueryBody("CreateRole", {
      RoleName: "wd-swarm-sbx001-r-probe-i00",
      Path: "/wd-swarm/sbx001/",
      Tags: [{ Key: "marker", Value: "probe-i00" }],
    });
    expect(body).toContain("Action=CreateRole");
    expect(body).toContain("Tags.member.1.Key=marker");
    expect(body).toContain("Tags.member.1.Value=probe-i00");

    const ok = parseIamRelayReply({
      status: 200,
      request_id: "req-1",
      body: "<CreateRoleResponse><CreateRoleResult><Role><Arn>arn:aws:iam::111111111111:role/wd-swarm/sbx001/r</Arn></Role></CreateRoleResult></CreateRoleResponse>",
    });
    expect(ok.ok).toBe(true);
    expect(ok.request_id).toBe("req-1");

    const denied = parseIamRelayReply({
      status: 403,
      request_id: null,
      body: "<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error><RequestId>req-2</RequestId></ErrorResponse>",
    });
    expect(denied).toEqual({ ok: false, request_id: "req-2", code: "AccessDenied", message: "denied" });
    expect(swarmMethodNote().join(" ")).toContain("No IAM users or IAM access keys are created");
  });
});
