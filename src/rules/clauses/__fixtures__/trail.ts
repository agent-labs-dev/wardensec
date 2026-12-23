// Raw CloudTrail records (eventVersion 1.08 shape, every identifier synthetic) covering each field a `TrailView`
// projects and each branch of the order clauses: the corpus src/rules/clauses/trail-view.test.ts runs both views over.

export const ACCT = "111122223333";
export const OTHER_ACCT = "444455556666";
export const EGRESS = "198.51.100.0/24";
export const EGRESS_IP = "198.51.100.7";
export const TOR_IP = "192.0.2.66";
export const BAD_IP = "192.0.2.99";
export const AWS_IP = "198.18.0.5";
export const PUBLIC_IP = "203.0.113.9";
export const ESTATE_VPCE = "vpce-0aaaaaaaaaaaaaaaa";

let n = 0;
export function uuid(i = ++n): string {
  return `00000000-0000-4000-8000-${i.toString(16).padStart(12, "0")}`;
}

const T0 = Date.parse("2026-10-20T02:00:00Z");
export function at(seconds: number): string {
  return new Date(T0 + seconds * 1000).toISOString().replace(".000Z", "Z");
}

export type Raw = Record<string, unknown>;

export function user(name: string, key = "AKIAEXAMPLE000000001", acct = ACCT): Raw {
  return {
    type: "IAMUser",
    principalId: `AIDAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
    arn: `arn:aws:iam::${acct}:user/${name}`,
    accountId: acct,
    accessKeyId: key,
    userName: name,
  };
}

export function role(name: string, extra: Raw = {}, acct = ACCT): Raw {
  return {
    type: "AssumedRole",
    principalId: `AROAEXAMPLE0000000001:${name}-session`,
    arn: `arn:aws:sts::${acct}:assumed-role/${name}/${name}-session`,
    accountId: acct,
    accessKeyId: "ASIAEXAMPLE000000009",
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: "AROAEXAMPLE0000000001",
        arn: `arn:aws:iam::${acct}:role/${name}`,
        accountId: acct,
        userName: name,
      },
      attributes: { creationDate: at(-60), mfaAuthenticated: "false" },
      ...extra,
    },
  };
}

export const INSTANCE = { ec2RoleDelivery: "2.0" };

export function event(over: Raw): Raw {
  return {
    eventVersion: "1.08",
    userIdentity: user("alice"),
    eventTime: at(0),
    eventSource: "iam.amazonaws.com",
    eventName: "ListUsers",
    awsRegion: "us-east-1",
    sourceIPAddress: PUBLIC_IP,
    userAgent: "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0",
    requestParameters: null,
    responseElements: null,
    requestID: uuid(),
    eventID: uuid(),
    readOnly: true,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCT,
    eventCategory: "Management",
    ...over,
  };
}

export function createAccessKey(caller: Raw, owner: string | null, over: Raw = {}): Raw {
  return event({
    userIdentity: caller,
    eventName: "CreateAccessKey",
    readOnly: false,
    requestParameters: owner === null ? null : { userName: owner },
    responseElements: {
      accessKey: {
        accessKeyId: "AKIAEXAMPLE000000077",
        status: "Active",
        userName: owner ?? String(caller.userName ?? "unknown"),
        createDate: "Oct 20, 2026 2:00:00 AM",
      },
    },
    ...over,
  });
}

export function instanceCall(sourceIPAddress: string, over: Raw = {}): Raw {
  return event({
    userIdentity: role("web-node", INSTANCE),
    eventSource: "s3.amazonaws.com",
    eventName: "ListBuckets",
    sourceIPAddress,
    ...over,
  });
}

/** The corpus: every record a clause reads, and records it must refuse. */
export function corpus(): Raw[] {
  return [
    createAccessKey(user("alice"), null),
    createAccessKey(user("alice"), "bob"),
    createAccessKey(user("alice"), "alice"),
    createAccessKey(role("deployer"), "bob"),
    createAccessKey(user("alice"), "bob", { errorCode: "NoSuchEntity", errorMessage: "x" }),
    createAccessKey(user("alice"), "bob", { errorCode: "Access Denied!*" }),
    createAccessKey({ type: "Root", principalId: ACCT, arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT }, "bob"),
    instanceCall(PUBLIC_IP),
    instanceCall(PUBLIC_IP, { readOnly: "true" }),
    instanceCall("10.1.2.3"),
    instanceCall("172.20.0.5"),
    instanceCall("100.64.1.1"),
    instanceCall("2001:db8::7"),
    instanceCall("::ffff:203.0.113.9"),
    instanceCall("10.1.2.3", { vpcEndpointId: ESTATE_VPCE }),
    instanceCall(PUBLIC_IP, { vpcEndpointId: "vpce-0bbbbbbbbbbbbbbbb" }),
    instanceCall(EGRESS_IP),
    instanceCall(AWS_IP),
    instanceCall(TOR_IP),
    instanceCall(BAD_IP),
    instanceCall("ec2.amazonaws.com", {
      userIdentity: { ...role("web-node", INSTANCE), invokedBy: "ec2.amazonaws.com" },
    }),
    instanceCall(PUBLIC_IP, { userIdentity: { ...role("web-node", INSTANCE), invokedBy: "bad value; drop" } }),
    instanceCall("AWS Internal"),
    instanceCall("999.1.1.1"),
    instanceCall(" 203.0.113.9 "),
    event({ userIdentity: role("web-node"), sourceIPAddress: PUBLIC_IP }),
    event({ sourceIPAddress: TOR_IP }),
    event({ sourceIPAddress: TOR_IP, errorCode: "AccessDenied" }),
    event({
      sourceIPAddress: TOR_IP,
      eventSource: "signin.amazonaws.com",
      eventName: "ConsoleLogin",
      readOnly: false,
      responseElements: { ConsoleLogin: "Success" },
    }),
    event({
      sourceIPAddress: TOR_IP,
      eventSource: "signin.amazonaws.com",
      eventName: "ConsoleLogin",
      readOnly: false,
      responseElements: { ConsoleLogin: "Failure" },
      errorMessage: "Failed authentication",
    }),
    event({ sourceIPAddress: BAD_IP, userIdentity: user("mallory", "AKIAEXAMPLE000000005", OTHER_ACCT) }),
    event({
      userIdentity: { type: "FederatedUser", principalId: `${ACCT}:carol`, accountId: ACCT },
      sourceIPAddress: TOR_IP,
    }),
    event({
      userIdentity: { type: "AWSService", invokedBy: "cloudformation.amazonaws.com" },
      sourceIPAddress: "cloudformation.amazonaws.com",
    }),
    event({ userIdentity: { type: "SAMLUser", principalId: "saml:dave" } }),
    event({ eventName: "CreateUser", readOnly: false, requestParameters: { userName: "eve" }, eventTime: at(0) }),
    event({
      eventName: "AttachUserPolicy",
      readOnly: false,
      requestParameters: { userName: "eve", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      eventTime: at(900),
    }),
    event({
      eventName: "CreateLoginProfile",
      readOnly: false,
      requestParameters: { userName: "eve" },
      eventTime: at(901),
    }),
    event({ eventName: "PutUserPolicy", readOnly: false, requestParameters: { userName: "frank" }, eventTime: at(30) }),
    event({ eventID: "4B1C9E0A-1234-4ABC-8DEF-0123456789AB", eventTime: "2026-10-20T02:00:00.5Z" }),
  ];
}
