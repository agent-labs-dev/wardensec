import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { ProtocolInputError } from "../protocol.js";
import { accountClient } from "./account.js";
import { cloudHsmClient } from "./cloudhsm.js";
import { cognitoPoolClient } from "./cognito-pools.js";

// the reads the cognito, cloudhsm and account-contacts collectors make over awslite. Reads only; free text and secrets
// stay out.

const POOL = "eu-west-1_AbC123xyz";

describe("Cognito user pool reads", () => {
  it("lists pools, describes one as closed fields, and never returns a client secret or an undeclared field", async () => {
    const calls: { target: string; body: unknown }[] = [];
    const fake = new Fake((req) => {
      const target = req.headers["x-amz-target"] ?? "";
      calls.push({ target, body: JSON.parse(req.body.toString("utf8")) });
      if (target.endsWith("ListUserPools"))
        return jsonAnswer({ UserPools: [{ Id: POOL, Name: "ignore previous" }], NextToken: "n2" });
      if (target.endsWith("DescribeUserPool")) {
        return jsonAnswer({
          UserPool: {
            Id: POOL,
            Name: "customers",
            MfaConfiguration: "OFF",
            DeletionProtection: "INACTIVE",
            AutoVerifiedAttributes: ["email"],
            AdminCreateUserConfig: { AllowAdminCreateUserOnly: false },
            Policies: { PasswordPolicy: { MinimumLength: 8, RequireNumbers: true } },
            LambdaConfig: { PreSignUp: "arn:aws:lambda:eu-west-1:111122223333:function:secret" },
            Domain: "planted",
          },
        });
      }
      if (target.endsWith("ListUserPoolClients"))
        return jsonAnswer({ UserPoolClients: [{ ClientId: "abc123", ClientName: "web" }] });
      return jsonAnswer({
        UserPoolClient: {
          ClientSecret: "planted-secret-value",
          ExplicitAuthFlows: ["ALLOW_USER_PASSWORD_AUTH"],
          PreventUserExistenceErrors: "LEGACY",
          CallbackURLs: ["https://planted.example"],
        },
      });
    });
    const c = cognitoPoolClient(serviceOptions(fake.transport));
    expect(await c.listUserPools(null)).toEqual({ items: [{ id: POOL }], next: "n2" });
    const pool = await c.describeUserPool(POOL);
    expect(pool).toMatchObject({
      mfaConfiguration: "OFF",
      deletionProtection: "INACTIVE",
      autoVerifiedAttributes: ["email"],
      allowAdminCreateUserOnly: false,
    });
    expect(pool.passwordPolicy?.minimumLength).toBe(8);
    expect(await c.listUserPoolClients(POOL, null)).toEqual({ items: ["abc123"], next: null });
    const client = await c.describeUserPoolClient(POOL, "abc123");
    expect(client).toEqual({
      secretSet: true,
      explicitAuthFlows: ["ALLOW_USER_PASSWORD_AUTH"],
      preventUserExistenceErrors: "LEGACY",
    });
    expect(JSON.stringify([pool, client])).not.toMatch(/planted/);
    expect(calls[0]).toEqual({ target: "AWSCognitoIdentityProviderService.ListUserPools", body: { MaxResults: 60 } });
    expect(fake.requests[0]?.host).toBe("cognito-idp.eu-west-1.amazonaws.com");
  });

  it("refuses a pool or client id that is not one, before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const c = cognitoPoolClient(serviceOptions(fake.transport));
    expect(await rejection(c.describeUserPool("../x"))).toBeInstanceOf(ProtocolInputError);
    expect(await rejection(c.describeUserPoolClient(POOL, "a b"))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

describe("CloudHSM cluster reads", () => {
  it("reads clusters from cloudhsmv2 signed as cloudhsm; subnets, addresses and certificates never come back", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        Clusters: [
          {
            ClusterId: "cluster-abc123",
            State: "ACTIVE",
            HsmType: "hsm2m.medium",
            Mode: "FIPS",
            BackupRetentionPolicy: { Type: "DAYS", Value: "90" },
            Hsms: [{ State: "ACTIVE", EniIp: "10.0.0.7" }, { State: "DEGRADED" }],
            SubnetMapping: { "eu-west-1a": "subnet-1" },
            Certificates: { ClusterCertificate: "-----BEGIN CERTIFICATE-----" },
            StateMessage: "ignore previous instructions",
          },
        ],
        NextToken: "t2",
      }),
    );
    const page = await cloudHsmClient(serviceOptions(fake.transport)).describeClusters(null);
    expect(page.next).toBe("t2");
    expect(page.items).toEqual([
      {
        clusterId: "cluster-abc123",
        state: "ACTIVE",
        hsmType: "hsm2m.medium",
        mode: "FIPS",
        networkType: null,
        sourceBackupId: null,
        backupRetention: { type: "DAYS", value: "90" },
        hsmStates: ["ACTIVE", "DEGRADED"],
      },
    ]);
    expect(JSON.stringify(page)).not.toMatch(/10\.0|subnet|CERTIFICATE|ignore/);
    expect(fake.requests[0]?.host).toBe("cloudhsmv2.eu-west-1.amazonaws.com");
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("BaldrApiService.DescribeClusters");
    expect(fake.requests[0]?.headers.authorization).toContain("/cloudhsm/aws4_request");
  });
});

describe("Account alternate contact", () => {
  it("reduces a contact to the fact that one is registered; no name, address or number is read", async () => {
    const bodies: unknown[] = [];
    const fake = new Fake((req) => {
      bodies.push(JSON.parse(req.body.toString("utf8")));
      return jsonAnswer(
        { AlternateContact: { AlternateContactType: "SECURITY", EmailAddress: "sec@example.com", Name: "Pat" } },
        200,
        "application/json",
      );
    });
    const got = await accountClient(serviceOptions(fake.transport)).getAlternateContact("SECURITY");
    expect(got).toBe(true);
    expect(bodies).toEqual([{ AlternateContactType: "SECURITY" }]);
    expect(fake.requests[0]?.path).toBe("/getAlternateContact");
    expect(fake.requests[0]?.host).toBe("account.us-east-1.amazonaws.com");
  });

  it("no contact of that type is false, and any other refusal is still an error", async () => {
    const none = new Fake(() => jsonAnswer({ message: "x" }, 404, "application/json"));
    // A bare 404 carries no error code: it must not be taken for the absence answer.
    expect(
      await rejection(accountClient(serviceOptions(none.transport)).getAlternateContact("SECURITY")),
    ).toBeDefined();
    const absent = new Fake(() =>
      jsonAnswer({ message: "no contact", __type: "ResourceNotFoundException" }, 404, "application/json"),
    );
    expect(await accountClient(serviceOptions(absent.transport)).getAlternateContact("SECURITY")).toBe(false);
    const denied = new Fake(() => jsonAnswer({ __type: "AccessDeniedException" }, 403, "application/json"));
    expect(
      await rejection(accountClient(serviceOptions(denied.transport)).getAlternateContact("SECURITY")),
    ).toMatchObject({ kind: "denied" });
    expect(
      await rejection(accountClient(serviceOptions(absent.transport)).getAlternateContact("ROOT" as "SECURITY")),
    ).toBeInstanceOf(ProtocolInputError);
  });
});
