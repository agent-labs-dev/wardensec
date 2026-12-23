import { describe, expect, it } from "vitest";
import type { HttpRequest, HttpResponse } from "../../awslite/http.js";
import { parseXml } from "../../awslite/xml.js";
import { awsliteSend, xmlToJson } from "./wire.js";

const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE00", secretAccessKey: "s".repeat(40), sessionToken: "tok" };
const NOW = () => new Date("2026-10-30T12:00:00Z");

function stub(res: Partial<HttpResponse>) {
  const seen: HttpRequest[] = [];
  const transport = (req: HttpRequest): Promise<HttpResponse> => {
    seen.push(req);
    return Promise.resolve({ status: 200, headers: {}, body: Buffer.alloc(0), ...res });
  };
  return { seen, send: awsliteSend({ transport, now: NOW }) };
}

describe("the wire", () => {
  it("sends a JSON-protocol call as AWS takes it, signed with the session's keys", async () => {
    const s = stub({
      headers: { "x-amzn-requestid": "rid-1" },
      body: Buffer.from(JSON.stringify({ SecretList: [{ Name: "wdp-abc123-db" }] })),
    });
    const r = await s.send({
      service: "secretsmanager",
      op: "ListSecrets",
      params: { MaxResults: 5 },
      region: "eu-west-1",
      credentials: CREDS,
    });
    expect(r).toEqual({ ok: true, status: 200, requestId: "rid-1", body: { SecretList: [{ Name: "wdp-abc123-db" }] } });
    const req = s.seen[0] as HttpRequest;
    expect(req.host).toBe("secretsmanager.eu-west-1.amazonaws.com");
    expect(req.headers["x-amz-target"]).toBe("secretsmanager.ListSecrets");
    expect(req.headers["x-amz-security-token"]).toBe("tok");
    expect(req.headers.authorization).toMatch(/Credential=ASIAEXAMPLEEXAMPLE00\/20261030\/eu-west-1\/secretsmanager\//);
    expect(JSON.parse(req.body.toString("utf8"))).toEqual({ MaxResults: 5 });
  });

  it("sends IAM to its one endpoint, signed for us-east-1, and reads the XML answer", async () => {
    const s = stub({
      body: Buffer.from(
        "<GetRoleResponse><GetRoleResult><Role><RoleName>OrgAdmin</RoleName><Tags><member><Key>a</Key><Value>b</Value></member></Tags></Role></GetRoleResult><ResponseMetadata><RequestId>rid-2</RequestId></ResponseMetadata></GetRoleResponse>",
      ),
    });
    const r = await s.send({
      service: "iam",
      op: "GetRole",
      params: { RoleName: "OrgAdmin" },
      region: "eu-west-1",
      credentials: CREDS,
    });
    expect(r).toEqual({
      ok: true,
      status: 200,
      requestId: "rid-2",
      body: { Role: { RoleName: "OrgAdmin", Tags: [{ Key: "a", Value: "b" }] } },
    });
    const req = s.seen[0] as HttpRequest;
    expect(req.host).toBe("iam.amazonaws.com");
    expect(req.headers.authorization).toMatch(/\/us-east-1\/iam\//);
    expect(req.body.toString("utf8")).toBe("Action=GetRole&Version=2010-05-08&RoleName=OrgAdmin");
  });

  it("returns a denial with its code and message", async () => {
    const s = stub({
      status: 403,
      body: Buffer.from(
        "<ErrorResponse><Error><Code>AccessDenied</Code><Message>explicit deny in a service control policy</Message></Error><RequestId>rid-3</RequestId></ErrorResponse>",
      ),
    });
    const r = await s.send({ service: "iam", op: "ListRoles", params: {}, region: "eu-west-1", credentials: CREDS });
    expect(r).toEqual({
      ok: false,
      status: 403,
      requestId: "rid-3",
      code: "AccessDenied",
      message: "explicit deny in a service control policy",
    });
  });

  it("reads a JSON error's code and message", async () => {
    const s = stub({
      status: 400,
      headers: { "x-amzn-requestid": "rid-4" },
      body: Buffer.from(JSON.stringify({ __type: "AccessDeniedException", Message: "not authorized" })),
    });
    const r = await s.send({ service: "kms", op: "ListKeys", params: {}, region: "eu-west-1", credentials: CREDS });
    expect(r).toMatchObject({
      ok: false,
      code: "AccessDeniedException",
      message: "not authorized",
      requestId: "rid-4",
    });
  });

  it("sends a routed REST read and refuses an unrouted REST operation without a request", async () => {
    const s = stub({ body: Buffer.from(JSON.stringify({ cluster: { name: "prod" } })) });
    const r = await s.send({
      service: "eks",
      op: "DescribeCluster",
      params: { name: "prod" },
      region: "eu-west-1",
      credentials: CREDS,
    });
    expect(r).toMatchObject({ ok: true, body: { cluster: { name: "prod" } } });
    expect(s.seen[0]).toMatchObject({ method: "GET", host: "eks.eu-west-1.amazonaws.com", path: "/clusters/prod" });
    const no = await s.send({ service: "s3", op: "PutObject", params: {}, region: "eu-west-1", credentials: CREDS });
    expect(no).toMatchObject({ ok: false, code: "NotRouted" });
    expect(s.seen).toHaveLength(1);
  });

  it("turns any XML answer into plain JSON", () => {
    const root = parseXml(
      "<DescribeInstancesResponse><requestId>r</requestId><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId></item></instancesSet></item></reservationSet></DescribeInstancesResponse>",
    );
    expect(xmlToJson(root)).toEqual({
      requestId: "r",
      reservationSet: [{ instancesSet: [{ instanceId: "i-1" }] }],
    });
  });
});
