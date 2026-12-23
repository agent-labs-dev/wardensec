import { GetRoleCommand, IAMClient, ListAttachedRolePoliciesCommand } from "@aws-sdk/client-iam";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { AwsError, type HttpRequest, type HttpResponse, type Transport } from "../../src/awslite/http.js";
import { awsSwarmPorts, collectNativeServices, createSwarmStackPort, swarmTrailQueries } from "./aws.js";
import { renderSwarm } from "./render.js";

const CREDS = () =>
  Promise.resolve({
    accessKeyId: "WDSTTEST000000000001",
    secretAccessKey: "test-secret-key",
    sessionToken: "test-session-token",
  });

const SAMPLE_INPUT = {
  run: "sbx010",
  partition: "aws",
  account: "111111111111",
  region: "us-east-1",
  second_region: "us-west-2",
  launcher_role_arn: "arn:aws:iam::111111111111:role/sandbox-operator",
  not_before: "2026-10-01T10:00:00Z",
  expires: "2026-10-01T13:00:00Z",
} as const;

function xmlResp(status: number, xml: string): HttpResponse {
  return {
    status,
    headers: {
      "content-type": "text/xml",
      date: "Thu, 01 Oct 2026 10:15:00 GMT",
      "x-amzn-requestid": "req-cfn-1",
    },
    body: Buffer.from(xml, "utf8"),
  };
}

describe("swarm AWS stack adapter and CloudTrail queries", () => {
  it.each(["NoSuchEntity", "NoSuchEntityException"])(
    "treats %s on either role read as already removed",
    async (name) => {
      const iam = mockClient(IAMClient);
      try {
        const { names } = renderSwarm(SAMPLE_INPUT);
        const { observer } = awsSwarmPorts(names, {});
        iam.on(ListAttachedRolePoliciesCommand).rejects({ name });
        expect(await observer.rolePolicies(names.caller_role)).toBe("gone");
        expect(iam.commandCalls(GetRoleCommand)).toHaveLength(0);
        iam.on(ListAttachedRolePoliciesCommand).resolves({ AttachedPolicies: [] });
        iam.on(GetRoleCommand).rejects({ name });
        expect(await observer.rolePolicies(names.caller_role)).toBe("gone");
        iam.on(GetRoleCommand).rejects({ name: "AccessDenied" });
        await expect(observer.rolePolicies(names.caller_role)).rejects.toThrow("AccessDenied");
      } finally {
        iam.restore();
      }
    },
  );

  it("passes real awslite checkChangeSet with ChangeSetName equal to ClientToken for any valid token", async () => {
    const rendered = renderSwarm(SAMPLE_INPUT);
    const seen: HttpRequest[] = [];
    const transport: Transport = (req) => {
      seen.push(req);
      const params = new URLSearchParams(Buffer.from(req.body).toString("utf8"));
      const csName = params.get("ChangeSetName") ?? "missing";
      return Promise.resolve(
        xmlResp(
          200,
          `<CreateChangeSetResponse><CreateChangeSetResult><Id>arn:aws:cloudformation:us-east-1:111111111111:changeSet/${csName}/11111111-2222-3333-4444-555555555555</Id><StackId>${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555</StackId></CreateChangeSetResult><ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata></CreateChangeSetResponse>`,
        ),
      );
    };
    const port = createSwarmStackPort(rendered.names, CREDS, transport);
    const created = await port.createChangeSet(
      rendered.names.region,
      rendered.names.stack,
      rendered.template_body,
      `${rendered.names.stack}-create`,
    );
    expect(created.stack_id).toContain(rendered.names.stack_id_prefix);
    const body = Buffer.from(seen[0]?.body ?? []).toString("utf8");
    const params = new URLSearchParams(body);
    expect(params.get("Action")).toBe("CreateChangeSet");
    expect(params.get("ChangeSetName")).toBe(`${rendered.names.stack}-create`);
    expect(params.get("ClientToken")).toBe(`${rendered.names.stack}-create`);
    expect(seen[0]?.host).toBe("cloudformation.us-east-1.amazonaws.com");

    // Token differing from `${stack}-create` must still set ChangeSetName === ClientToken to pass real checkChangeSet.
    const altToken = `${rendered.names.stack}-tok`;
    await port.createChangeSet(rendered.names.region, rendered.names.stack, rendered.template_body, altToken);
    const altParams = new URLSearchParams(Buffer.from(seen[1]?.body ?? []).toString("utf8"));
    expect(altParams.get("ChangeSetName")).toBe(altToken);
    expect(altParams.get("ClientToken")).toBe(altToken);
  });

  it("uses amazonaws.com.cn endpoints consistently for aws-cn CloudFormation stacks", async () => {
    const rendered = renderSwarm({
      ...SAMPLE_INPUT,
      partition: "aws-cn",
      region: "cn-north-1",
      second_region: "cn-northwest-1",
      launcher_role_arn: "arn:aws-cn:iam::111111111111:role/sandbox-operator",
    });
    const seen: HttpRequest[] = [];
    const transport: Transport = (req) => {
      seen.push(req);
      return Promise.resolve(
        xmlResp(
          200,
          `<CreateChangeSetResponse><CreateChangeSetResult><Id>arn:aws-cn:cloudformation:cn-north-1:111111111111:changeSet/${rendered.names.stack}-create/11111111-2222-3333-4444-555555555555</Id><StackId>${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555</StackId></CreateChangeSetResult><ResponseMetadata><RequestId>req-cn</RequestId></ResponseMetadata></CreateChangeSetResponse>`,
        ),
      );
    };
    const port = createSwarmStackPort(rendered.names, CREDS, transport);
    await port.createChangeSet(
      "cn-north-1",
      rendered.names.stack,
      rendered.template_body,
      `${rendered.names.stack}-create`,
    );
    expect(seen[0]?.host).toBe("cloudformation.cn-north-1.amazonaws.com.cn");
  });

  it("treats only DELETE_COMPLETE or not-found AwsError as gone in status(), rethrowing other errors", async () => {
    const rendered = renderSwarm(SAMPLE_INPUT);
    const stackId = `${rendered.names.stack_id_prefix}11111111-2222-3333-4444-555555555555`;

    const missingTransport: Transport = () =>
      Promise.resolve(
        xmlResp(
          400,
          `<ErrorResponse><Error><Type>Sender</Type><Code>ValidationError</Code><Message>Stack with id ${stackId} does not exist</Message></Error><RequestId>req-nf</RequestId></ErrorResponse>`,
        ),
      );
    expect(await createSwarmStackPort(rendered.names, CREDS, missingTransport).status("us-east-1", stackId)).toBeNull();

    const otherValidation: Transport = () =>
      Promise.resolve(
        xmlResp(
          400,
          "<ErrorResponse><Error><Type>Sender</Type><Code>ValidationError</Code><Message>Invalid NextToken</Message></Error><RequestId>req-bad</RequestId></ErrorResponse>",
        ),
      );
    await expect(
      createSwarmStackPort(rendered.names, CREDS, otherValidation).status("us-east-1", stackId),
    ).rejects.toBeInstanceOf(AwsError);

    const denied: Transport = () =>
      Promise.resolve(
        xmlResp(
          403,
          "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied</Message></Error><RequestId>req-403</RequestId></ErrorResponse>",
        ),
      );
    await expect(
      createSwarmStackPort(rendered.names, CREDS, denied).status("us-east-1", stackId),
    ).rejects.toBeInstanceOf(AwsError);
  });

  it("includes the second region in CloudTrail lookup queries when a second-region forwarder is configured", () => {
    const withSecond = renderSwarm(SAMPLE_INPUT);
    expect(swarmTrailQueries(withSecond.names)).toContainEqual([
      "us-west-2",
      { AttributeKey: "ReadOnly", AttributeValue: "false" },
    ]);

    const singleRegion = renderSwarm({ ...SAMPLE_INPUT, second_region: null });
    expect(swarmTrailQueries(singleRegion.names).some(([r]) => r === "us-west-2")).toBe(false);
  });
});

describe("native security service collectors", () => {
  it("uses documented Security Hub GET /accounts and Detective POST /investigations/listInvestigations and accepts Date timestamps", async () => {
    const restCalls: { url: string; method: string }[] = [];
    const fakeFetch: typeof fetch = (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      restCalls.push({ url, method });
      if (url === "https://securityhub.us-east-1.amazonaws.com/accounts" && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              HubArn: "arn:aws:securityhub:us-east-1:111111111111:hub/default",
              SubscribedAt: "2026-09-01T00:00:00Z",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url === "https://securityhub.us-east-1.amazonaws.com/findings" && method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              Findings: [
                {
                  Id: "sh-1",
                  ProductArn: "arn:aws:securityhub:us-east-1::product/aws/securityhub",
                  GeneratorId: "aws-foundational-security-best-practices/v/1.0.0/IAM.1",
                  Title: "IAM finding",
                  CreatedAt: "2026-10-01T10:15:00Z",
                  UpdatedAt: "2026-10-01T10:16:00Z",
                  Severity: { Label: "HIGH" },
                  Compliance: { Status: "FAILED", SecurityControlId: "IAM.1" },
                  Resources: [{ Id: "arn:aws:iam::111111111111:role/wd-swarm/sbx010/wd-swarm-sbx010" }],
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url === "https://api.detective.us-east-1.amazonaws.com/graphs/list" && method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              GraphList: [
                {
                  Arn: "arn:aws:detective:us-east-1:111111111111:graph:0123456789abcdef0123456789abcdef",
                  CreatedTime: "2026-09-01T00:00:00Z",
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (
        url === "https://api.detective.us-east-1.amazonaws.com/investigations/listInvestigations" &&
        method === "POST"
      ) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              InvestigationDetails: [
                {
                  InvestigationId: "inv-1",
                  Severity: "HIGH",
                  Status: "RUNNING",
                  State: "ACTIVE",
                  CreatedTime: "2026-10-01T10:20:00Z",
                  EntityArn: "arn:aws:iam::111111111111:role/wd-swarm/sbx010/wd-swarm-sbx010",
                  EntityType: "IAM_ROLE",
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ message: `unexpected ${method} ${url}` }), { status: 404 }));
    };

    const guardduty = {
      send: (cmd: { constructor: { name: string } }) => {
        if (cmd.constructor.name === "ListDetectorsCommand") return Promise.resolve({ DetectorIds: ["det-1"] });
        if (cmd.constructor.name === "GetDetectorCommand") {
          return Promise.resolve({ Status: "ENABLED", CreatedAt: "2026-09-01T00:00:00Z" });
        }
        if (cmd.constructor.name === "ListFindingsCommand") return Promise.resolve({ FindingIds: ["gd-1"] });
        return Promise.resolve({
          Findings: [
            {
              Id: "gd-1",
              Type: "Recon:IAMUser/UserPermissions",
              Title: "Recon",
              Severity: 5,
              CreatedAt: "2026-10-01T10:12:00Z",
              UpdatedAt: "2026-10-01T10:12:30Z",
              Resource: { AccessKeyDetails: { UserName: "wd-swarm-sbx010" } },
            },
          ],
        });
      },
    };
    const config = {
      send: (cmd: { constructor: { name: string } }) => {
        if (cmd.constructor.name === "DescribeConfigurationRecordersCommand") {
          return Promise.resolve({ ConfigurationRecorders: [] });
        }
        return Promise.resolve({ ConfigurationRecordersStatus: [] });
      },
    };
    // SDK v3 returns Date instances for AccessAnalyzer createdAt/updatedAt and Inspector firstObservedAt/updatedAt.
    const internalArn = "arn:aws:access-analyzer:us-east-1:111111111111:analyzer/internal";
    const accessanalyzer = {
      send: (cmd: { constructor: { name: string }; input?: { analyzerArn?: string } }) => {
        if (cmd.constructor.name === "ListAnalyzersCommand") {
          return Promise.resolve({
            analyzers: [
              {
                arn: "arn:aws:access-analyzer:us-east-1:111111111111:analyzer/default",
                status: "ACTIVE",
                type: "ACCOUNT",
                createdAt: new Date("2026-09-01T00:00:00Z"),
              },
              {
                arn: internalArn,
                status: "ACTIVE",
                type: "ACCOUNT_INTERNAL_ACCESS",
                createdAt: "2026-09-02T00:00:00Z",
              },
            ],
          });
        }
        if (cmd.input?.analyzerArn === internalArn) {
          return Promise.resolve({
            findings: [
              {
                id: "aa-int",
                status: "ACTIVE",
                findingType: "InternalAccess",
                resourceType: "AWS::IAM::Role",
                resource: "arn:aws:iam::111111111111:role/wd-swarm/sbx010/wd-swarm-sbx010",
                createdAt: new Date("2026-10-01T10:15:00Z"),
              },
            ],
          });
        }
        return Promise.resolve({
          findings: [
            {
              id: "aa-1",
              status: "ACTIVE",
              findingType: "ExternalAccess",
              resourceType: "AWS::IAM::Role",
              resource: "arn:aws:iam::111111111111:role/wd-swarm/sbx010/wd-swarm-sbx010",
              createdAt: new Date("2026-10-01T10:14:00Z"),
              updatedAt: new Date("2026-10-01T10:14:30Z"),
            },
          ],
        });
      },
    };
    const inspector = {
      send: (cmd: { constructor: { name: string } }) => {
        if (cmd.constructor.name === "BatchGetAccountStatusCommand") {
          return Promise.resolve({
            accounts: [
              {
                accountId: "111111111111",
                state: { status: "ENABLED" },
                resourceState: { lambda: { status: "ENABLED" } },
              },
            ],
          });
        }
        return Promise.resolve({
          findings: [
            {
              findingArn: "arn:aws:inspector2:us-east-1:111111111111:finding/insp-1",
              type: "CODE_VULNERABILITY",
              title: "Lambda finding",
              severity: "MEDIUM",
              firstObservedAt: new Date("2026-10-01T10:18:00Z"),
              updatedAt: new Date("2026-10-01T10:19:00Z"),
              resources: [{ id: "arn:aws:lambda:us-west-2:111111111111:function:wd-swarm-sbx010-place2" }],
            },
          ],
        });
      },
    };

    const out = await collectNativeServices(
      "us-east-1",
      Date.parse("2026-10-01T10:10:00Z"),
      {},
      {
        credentials: CREDS,
        fetch: fakeFetch,
        guardduty: guardduty as never,
        config: config as never,
        accessanalyzer: accessanalyzer as never,
        inspector: inspector as never,
      },
    );

    expect(restCalls).toContainEqual({ url: "https://securityhub.us-east-1.amazonaws.com/accounts", method: "GET" });
    expect(restCalls).toContainEqual({
      url: "https://api.detective.us-east-1.amazonaws.com/investigations/listInvestigations",
      method: "POST",
    });

    const bySvc = new Map(out.snapshots.map((s) => [s.service, s]));
    expect(bySvc.get("guardduty")?.findings.map((f) => f.id)).toEqual(["gd-1"]);
    expect(bySvc.get("securityhub")?.findings.map((f) => f.id)).toEqual(["sh-1"]);
    expect(bySvc.get("securityhub")?.config_enabled).toBe(false);
    expect(bySvc.get("detective")?.findings.map((f) => f.id)).toEqual(["inv-1"]);
    expect(bySvc.get("accessanalyzer")?.findings.map((f) => [f.id, f.analyzer_type])).toEqual([
      ["aa-1", "ACCOUNT"],
      ["aa-int", "ACCOUNT_INTERNAL_ACCESS"],
    ]);
    expect(bySvc.get("accessanalyzer")?.analyzer_types).toEqual(["ACCOUNT", "ACCOUNT_INTERNAL_ACCESS"]);
    expect(bySvc.get("accessanalyzer")?.findings[0]?.created_at).toBe("2026-10-01T10:14:00.000Z");
    expect(bySvc.get("inspector")?.findings.map((f) => f.id)).toEqual([
      "arn:aws:inspector2:us-east-1:111111111111:finding/insp-1",
    ]);
    expect(bySvc.get("inspector")?.findings[0]?.created_at).toBe("2026-10-01T10:18:00.000Z");
  });

  it("records 404, unauthorized 401, and Inspector failures as unread, while recognizing Security Hub not-subscribed 401", async () => {
    const notFoundFetch: typeof fetch = (input) => {
      const url = String(input);
      if (url.includes("securityhub")) {
        return Promise.resolve(
          new Response(JSON.stringify({ message: "Not Found" }), {
            status: 404,
            headers: { "x-amzn-errortype": "ResourceNotFoundException" },
          }),
        );
      }
      if (url.endsWith("/graphs/list")) {
        return Promise.resolve(
          new Response(JSON.stringify({ GraphList: [{ Arn: "arn:aws:detective:us-east-1:111111111111:graph:abc" }] }), {
            status: 200,
          }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ message: "Unknown route" }), {
          status: 404,
          headers: { "x-amzn-errortype": "ResourceNotFoundException" },
        }),
      );
    };

    const emptySdk = {
      send: () => Promise.reject(new Error("AccessDeniedException")),
    };
    const res404 = await collectNativeServices(
      "us-east-1",
      undefined,
      {},
      {
        credentials: CREDS,
        fetch: notFoundFetch,
        guardduty: emptySdk as never,
        config: emptySdk as never,
        accessanalyzer: emptySdk as never,
        inspector: {
          send: () =>
            Promise.resolve({
              accounts: [],
              failedAccounts: [{ accountId: "111111111111", errorCode: "ACCESS_DENIED", errorMessage: "denied" }],
            }),
        } as never,
      },
    );
    const map404 = new Map(res404.snapshots.map((s) => [s.service, s]));
    expect(map404.get("securityhub")?.unread).toContain("HTTP 404");
    expect(map404.get("securityhub")?.unread).toContain("ResourceNotFoundException");
    expect(map404.get("detective")?.unread).toContain("HTTP 404");
    expect(map404.get("guardduty")?.unread).toContain("AccessDeniedException");
    expect(map404.get("accessanalyzer")?.unread).toContain("AccessDeniedException");
    expect(map404.get("inspector")?.unread).toContain("ACCESS_DENIED");
    expect(res404.snapshots.map((s) => [s.service, s.enabled])).toEqual([
      ["guardduty", null],
      ["securityhub", null],
      ["detective", true],
      ["accessanalyzer", null],
      ["inspector", null],
    ]);

    // 401 InvalidAccessException WITHOUT "not subscribed" is unread, not not-subscribed.
    const unauthFetch: typeof fetch = (input) => {
      if (String(input).includes("securityhub")) {
        return Promise.resolve(
          new Response(JSON.stringify({ message: "Principal lacks securityhub:DescribeHub" }), {
            status: 401,
            headers: { "x-amzn-errortype": "InvalidAccessException" },
          }),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ GraphList: [] }), { status: 200 }));
    };
    const resUnauth = await collectNativeServices(
      "us-east-1",
      undefined,
      {},
      {
        credentials: CREDS,
        fetch: unauthFetch,
        guardduty: { send: () => Promise.resolve({ DetectorIds: [] }) } as never,
        config: { send: () => Promise.resolve({ ConfigurationRecorders: [] }) } as never,
        accessanalyzer: { send: () => Promise.resolve({ analyzers: [] }) } as never,
        inspector: {
          send: () => Promise.resolve({ accounts: [{ accountId: "111111111111", state: { status: "DISABLED" } }] }),
        } as never,
      },
    );
    const shUnauth = resUnauth.snapshots.find((s) => s.service === "securityhub");
    expect(shUnauth?.unread).toContain("HTTP 401");
    expect(shUnauth?.unread).toContain("InvalidAccessException");

    // Documented Security Hub not-subscribed error: HTTP 401 InvalidAccessException with "not subscribed".
    const unsubscribedFetch: typeof fetch = (input) => {
      if (String(input).includes("securityhub")) {
        return Promise.resolve(
          new Response(JSON.stringify({ message: "Account 111111111111 is not subscribed to AWS Security Hub" }), {
            status: 401,
            headers: { "x-amzn-errortype": "InvalidAccessException" },
          }),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ GraphList: [] }), { status: 200 }));
    };
    const resUnsub = await collectNativeServices(
      "us-east-1",
      undefined,
      {},
      {
        credentials: CREDS,
        fetch: unsubscribedFetch,
        guardduty: { send: () => Promise.resolve({ DetectorIds: [] }) } as never,
        config: { send: () => Promise.resolve({ ConfigurationRecorders: [] }) } as never,
        accessanalyzer: { send: () => Promise.resolve({ analyzers: [] }) } as never,
        inspector: {
          send: () => Promise.resolve({ accounts: [{ accountId: "111111111111", state: { status: "DISABLED" } }] }),
        } as never,
      },
    );
    const shUnsub = resUnsub.snapshots.find((s) => s.service === "securityhub");
    expect(shUnsub?.enabled).toBe(false);
    expect(shUnsub?.unread).toBeNull();
    expect(shUnsub?.note).toBe("not subscribed");
  });

  it.each(["ENABLED", "DISABLED"] as const)(
    "retains observed detector status %s and other enablement after findings reads fail",
    async (detectorStatus) => {
      const denied = () => Promise.reject(new Error("findings request refused"));
      const fetchNative: typeof fetch = (input) => {
        const url = String(input);
        if (url.endsWith("/accounts")) return Promise.resolve(Response.json({ SubscribedAt: "2026-10-01T10:00:00Z" }));
        if (url.endsWith("/graphs/list")) return Promise.resolve(Response.json({ GraphList: [{ Arn: "test-graph" }] }));
        return denied();
      };
      const { snapshots } = await collectNativeServices(
        "us-east-1",
        undefined,
        {},
        {
          credentials: CREDS,
          fetch: fetchNative,
          config: { send: () => Promise.resolve({ ConfigurationRecorders: [] }) } as never,
          guardduty: {
            send(command: object) {
              switch (command.constructor.name) {
                case "ListDetectorsCommand":
                  return Promise.resolve({ DetectorIds: ["test-detector"] });
                case "GetDetectorCommand":
                  return Promise.resolve({ Status: detectorStatus });
                default:
                  return denied();
              }
            },
          } as never,
          accessanalyzer: {
            send(command: object) {
              return command.constructor.name === "ListAnalyzersCommand"
                ? Promise.resolve({ analyzers: [{ arn: "test-analyzer", type: "ACCOUNT", status: "ACTIVE" }] })
                : denied();
            },
          } as never,
          inspector: {
            send(command: object) {
              return command.constructor.name === "BatchGetAccountStatusCommand"
                ? Promise.resolve({ accounts: [{ state: { status: "ENABLED" } }] })
                : denied();
            },
          } as never,
        },
      );
      expect(snapshots.map((s) => [s.service, s.enabled, s.unread])).toEqual([
        ["guardduty", detectorStatus === "ENABLED", "findings request refused"],
        ["securityhub", true, "findings request refused"],
        ["detective", true, "findings request refused"],
        ["accessanalyzer", true, "findings request refused"],
        ["inspector", true, "findings request refused"],
      ]);
    },
  );
});
