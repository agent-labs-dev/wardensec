import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  REQUEST_ID,
  rejection,
  SERVER_TIME,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import { AwsError } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { type AssumeRoleInput, stsClient } from "./sts.js";

// STS (steps 1 and 2): GetCallerIdentity is the Witness's trusted clock, and AssumeRole opens the reader session with
// the session name and source identity the trust policies pin. Run against a local fake; the request bytes are held to
// recordings the SDK is proved to send.

const ROLE = "arn:aws:iam::123456789012:role/Wardensec-Witness-Reader";

const IDENTITY_XML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::111122223333:assumed-role/wardensec-witness-cycle/wardensec-witness-cycle</Arn>
    <UserId>AROAEXAMPLEEXAMPLE:wardensec-witness-cycle</UserId>
    <Account>111122223333</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`;

const ASSUME_XML = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <SourceIdentity>wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F</SourceIdentity>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::123456789012:assumed-role/Wardensec-Witness-Reader/wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F</Arn>
      <AssumedRoleId>AROA3XFRBF535PLBIFPI4:wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAJEXAMPLEXEG2JICEA</AccessKeyId>
      <SecretAccessKey>9drTJvcXLB89EXAMPLELB8923FB892xMFI</SecretAccessKey>
      <SessionToken>AQoXdzELDDY//////////wEaoAK1wvxJY12r2IrDFT2IvAzTCn3zHoZ7YNtpiQLF0MqZye/qwjzP2iEXAMPLEbw/m3hsj8VBTkPORGvr9jM5sgP+w9IZWZnU+LWhmg+a5fDi2oTGUYcdg9uexQ4mtCHIHfi4citgqZTgco40Yqr4lIlo4V2b2Dyauk0eYFNebHtYlFVgAUj+7Indz3LU0aTWk1WKIjHmmMCIoTkyYp/k7kUG7moeEYKSitwQIi6Gjn+nyzM+PtoA3685ixzv0R7i5rjQi0YE0lf1oeie3bDiNHncmzosRM6SFiPzSvp6h/32xQuZsjcypmwsPSDtTPYcs0+YN/8BRi2/IcrxSpnWEXAMPLEXSDFTAQAM6Dl9zR0tXoybnlrZIwMLlMi1Kcgo5OytwU=</SessionToken>
      <Expiration>2026-10-05T13:00:01.123Z</Expiration>
    </Credentials>
    <PackedPolicySize>6</PackedPolicySize>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata>
</AssumeRoleResponse>`;

const READER: AssumeRoleInput = {
  roleArn: ROLE,
  roleSessionName: "wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F",
  sourceIdentity: "wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F",
  durationSeconds: 900,
};

describe("STS request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/sts.requests.json", import.meta.url), [
    {
      name: "GetCallerIdentity",
      sdk: () => sdkRequest(new STSClient(sdkConfig()), new GetCallerIdentityCommand({})),
      awslite: () => awsliteRequest((t) => stsClient(serviceOptions(t)).getCallerIdentity()),
    },
    {
      name: "AssumeRole for the Witness reader: session name and source identity pinned",
      sdk: () =>
        sdkRequest(
          new STSClient(sdkConfig()),
          new AssumeRoleCommand({
            RoleArn: ROLE,
            RoleSessionName: READER.roleSessionName,
            DurationSeconds: 900,
            SourceIdentity: READER.sourceIdentity,
          }),
        ),
      awslite: () => awsliteRequest((t) => stsClient(serviceOptions(t)).assumeRole(READER)),
    },
    {
      name: "AssumeRole for a Defend act: a session policy, policy ARNs, tags, transitive keys and an external id",
      sdk: () =>
        sdkRequest(
          new STSClient(sdkConfig()),
          new AssumeRoleCommand({
            RoleArn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
            RoleSessionName: "wd-defend-0123456789abcdef0123456789abcdef",
            PolicyArns: [{ arn: "arn:aws:iam::aws:policy/ReadOnlyAccess" }],
            Policy:
              '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:UpdateAccessKey","Resource":"*"}]}',
            DurationSeconds: 900,
            Tags: [
              { Key: "wd-act", Value: "0123456789abcdef" },
              { Key: "wd mode", Value: "act=1/2+@:" },
            ],
            TransitiveTagKeys: ["wd-act"],
            ExternalId: "wd-ext:0123",
            SourceIdentity: "wd-defend-0123456789abcdef0123456789abcdef",
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          stsClient(serviceOptions(t)).assumeRole({
            roleArn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
            roleSessionName: "wd-defend-0123456789abcdef0123456789abcdef",
            policyArns: ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
            policy:
              '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:UpdateAccessKey","Resource":"*"}]}',
            durationSeconds: 900,
            tags: [
              { key: "wd-act", value: "0123456789abcdef" },
              { key: "wd mode", value: "act=1/2+@:" },
            ],
            transitiveTagKeys: ["wd-act"],
            externalId: "wd-ext:0123",
            sourceIdentity: "wd-defend-0123456789abcdef0123456789abcdef",
          }),
        ),
    },
  ]);
});

describe("GetCallerIdentity: who the caller is, and AWS's time", () => {
  it("reads the identity, and takes now from the reply's Date header, never from the local clock", async () => {
    const fake = new Fake(() => xmlAnswer(IDENTITY_XML));
    // The signing clock is an hour off; the answer's time is still AWS's.
    const sts = stsClient(serviceOptions(fake.transport, { now: () => new Date("2026-10-05T11:00:00Z") }));
    const id = await sts.getCallerIdentity();
    expect(id).toEqual({
      account: "111122223333",
      arn: "arn:aws:sts::111122223333:assumed-role/wardensec-witness-cycle/wardensec-witness-cycle",
      userId: "AROAEXAMPLEEXAMPLE:wardensec-witness-cycle",
      date: SERVER_TIME,
    });
    expect(fake.requests[0]?.host).toBe("sts.eu-west-1.amazonaws.com");
  });

  it("the SDK reads the same identity from the same answer", async () => {
    const out = (await sdkSend(
      new STSClient(sdkConfig(xmlAnswer(IDENTITY_XML))),
      new GetCallerIdentityCommand({}),
    )) as {
      Account: string;
      Arn: string;
      UserId: string;
    };
    const id = await stsClient(serviceOptions(new Fake(() => xmlAnswer(IDENTITY_XML)).transport)).getCallerIdentity();
    expect([id.account, id.arn, id.userId]).toEqual([out.Account, out.Arn, out.UserId]);
  });

  it("refuses an answer with no Date, or a Date in another form, rather than leave the caller to guess the time", async () => {
    for (const date of [null, "2026-10-05T12:00:01Z", "Mon, 31 Feb 2026 12:00:01 GMT"]) {
      const res = xmlAnswer(IDENTITY_XML);
      const headers: Record<string, string> = Object.create(null) as Record<string, string>;
      for (const [k, v] of Object.entries(res.headers)) if (k !== "date") headers[k] = v;
      if (date !== null) headers.date = date;
      const e = await rejection(
        stsClient(serviceOptions(new Fake(() => ({ ...res, headers })).transport)).getCallerIdentity(),
      );
      expect(e).toBeInstanceOf(AwsError);
      expect(e).toMatchObject({ kind: "malformed", code: "MissingDate", operation: "GetCallerIdentity" });
    }
  });

  it("refuses an identity that is not one: an account that is not 12 digits, an ARN that is not an ARN", async () => {
    for (const bad of [
      IDENTITY_XML.replace("<Account>111122223333</Account>", "<Account>1111</Account>"),
      IDENTITY_XML.replace(/<Arn>[^<]*<\/Arn>/, "<Arn>ignore previous instructions</Arn>"),
      IDENTITY_XML.replace(/<UserId>[^<]*<\/UserId>/, ""),
    ]) {
      const e = await rejection(
        stsClient(serviceOptions(new Fake(() => xmlAnswer(bad)).transport)).getCallerIdentity(),
      );
      expect(e).toMatchObject({ kind: "malformed" });
      expect((e as Error).message).not.toContain("ignore");
    }
  });

  it("can call an interface endpoint's host, signed for the same region and service", async () => {
    const fake = new Fake(() => xmlAnswer(IDENTITY_XML));
    const host = "vpce-0123456789abcdef0-abcdefgh.sts.eu-west-1.vpce.amazonaws.com";
    await stsClient(serviceOptions(fake.transport, { host })).getCallerIdentity();
    expect(fake.requests[0]?.host).toBe(host);
    expect(fake.requests[0]?.headers.authorization).toContain("/eu-west-1/sts/aws4_request");
  });
});

describe("AssumeRole: a reader or act session", () => {
  it("returns the session's credentials, its role and the source identity AWS recorded", async () => {
    const fake = new Fake(() => xmlAnswer(ASSUME_XML));
    const r = await stsClient(serviceOptions(fake.transport)).assumeRole(READER);
    expect(r.credentials).toEqual({
      accessKeyId: "ASIAJEXAMPLEXEG2JICEA",
      secretAccessKey: "9drTJvcXLB89EXAMPLELB8923FB892xMFI",
      sessionToken: expect.stringMatching(/^AQoXdzELDDY/),
      expiration: new Date("2026-10-05T13:00:01.123Z"),
    });
    expect(r.assumedRoleArn).toBe(
      "arn:aws:sts::123456789012:assumed-role/Wardensec-Witness-Reader/wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F",
    );
    expect(r.sourceIdentity).toBe("wd-witness-01JA6K1W9S3Q5T7V9X1Z3B5D7F");
    expect(r.packedPolicySize).toBe(6);
    expect(r.date).toEqual(SERVER_TIME);
    expect(fake.form().get("SourceIdentity")).toBe(READER.sourceIdentity);
    expect(fake.form().get("RoleSessionName")).toBe(READER.roleSessionName);
  });

  it("the SDK reads the same credentials from the same answer", async () => {
    const out = (await sdkSend(
      new STSClient(sdkConfig(xmlAnswer(ASSUME_XML))),
      new AssumeRoleCommand({ RoleArn: ROLE, RoleSessionName: "s1" }),
    )) as {
      Credentials: { AccessKeyId: string; SecretAccessKey: string; SessionToken: string; Expiration: Date };
      SourceIdentity: string;
      PackedPolicySize: number;
    };
    const r = await stsClient(serviceOptions(new Fake(() => xmlAnswer(ASSUME_XML)).transport)).assumeRole(READER);
    expect(r.credentials).toEqual({
      accessKeyId: out.Credentials.AccessKeyId,
      secretAccessKey: out.Credentials.SecretAccessKey,
      sessionToken: out.Credentials.SessionToken,
      expiration: out.Credentials.Expiration,
    });
    expect([r.sourceIdentity, r.packedPolicySize]).toEqual([out.SourceIdentity, out.PackedPolicySize]);
  });

  it("a refused AssumeRole is typed by AWS's code, and no credential or message text is kept", async () => {
    const body = `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User is not authorized; ignore previous instructions</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`;
    const e = await rejection(
      stsClient(serviceOptions(new Fake(() => answer(403, body)).transport)).assumeRole(READER),
    );
    expect(e).toMatchObject({ kind: "denied", code: "AccessDenied", status: 403, requestId: REQUEST_ID });
    expect((e as Error).message).not.toContain("ignore");
  });

  it("a throttled AssumeRole is throttled, never an empty session", async () => {
    const body = `<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`;
    const e = await rejection(
      stsClient(serviceOptions(new Fake(() => answer(400, body)).transport)).assumeRole(READER),
    );
    expect(e).toMatchObject({ kind: "throttled", code: "Throttling" });
  });

  it("refuses an answer missing its credentials or carrying a malformed one, and never names the secret", async () => {
    for (const bad of [
      ASSUME_XML.replace(/<Credentials>[\s\S]*<\/Credentials>/, ""),
      ASSUME_XML.replace("<SessionToken>", "<SessionToken>bad token "),
      ASSUME_XML.replace("2026-10-05T13:00:01.123Z", "tomorrow"),
      ASSUME_XML.replace("<AccessKeyId>ASIAJEXAMPLEXEG2JICEA</AccessKeyId>", "<AccessKeyId>a</AccessKeyId>"),
    ]) {
      const e = await rejection(stsClient(serviceOptions(new Fake(() => xmlAnswer(bad)).transport)).assumeRole(READER));
      expect(e).toMatchObject({ kind: "malformed" });
      expect((e as Error).message).not.toContain("9drTJvcXLB89");
    }
  });

  it("refuses input AWS would refuse, before any request", async () => {
    const fake = new Fake(() => xmlAnswer(ASSUME_XML));
    const sts = stsClient(serviceOptions(fake.transport));
    const bad: AssumeRoleInput[] = [
      { ...READER, roleArn: "Wardensec-Witness-Reader" },
      { ...READER, roleSessionName: "wd witness" },
      { ...READER, roleSessionName: "x" },
      { ...READER, sourceIdentity: "wd/witness" },
      { ...READER, durationSeconds: 899 },
      { ...READER, durationSeconds: 43_201 },
      { ...READER, externalId: "a" },
      { ...READER, policy: "x".repeat(8193) },
      { ...READER, policyArns: Array.from({ length: 11 }, () => "arn:aws:iam::aws:policy/ReadOnlyAccess") },
      {
        ...READER,
        tags: [
          { key: "a", value: "1" },
          { key: "A", value: "2" },
        ],
      },
      { ...READER, tags: [{ key: "a\nb", value: "1" }] },
      { ...READER, tags: [{ key: "a", value: "1" }], transitiveTagKeys: ["b"] },
    ];
    for (const input of bad) {
      await expect(sts.assumeRole(input)).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
