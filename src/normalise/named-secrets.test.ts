import { describe, expect, it } from "vitest";
import { type EventRecord, EventRecord as EventRecordSchema } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";
import { joinBatchReads, namedResources, sourceShown } from "./named-secrets.js";

const ACCOUNT = "123456789012";
const FULL = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/db-AbCdEf`;
const PARTIAL = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/db`;
const keyed = keyedHasher();

function call(eventName: string, requestParameters: unknown, over: Record<string, unknown> = {}): EventRecord {
  const out = normaliseCloudTrailRecord(
    {
      eventVersion: "1.08",
      eventID: "18181818-0000-4000-8000-000000000001",
      eventTime: "2026-09-08T05:00:00Z",
      awsRegion: "us-east-1",
      eventSource: "secretsmanager.amazonaws.com",
      eventName,
      sourceIPAddress: "198.51.100.20",
      userAgent: "aws-sdk-go/1.44",
      readOnly: true,
      recipientAccountId: ACCOUNT,
      userIdentity: {
        type: "IAMUser",
        principalId: "AIDAEXAMPLE",
        arn: `arn:aws:iam::${ACCOUNT}:user/job`,
        accountId: ACCOUNT,
        accessKeyId: "AKIAEXAMPLE000000001",
      },
      requestParameters,
      responseElements: null,
      ...over,
    },
    {
      keyed,
      handles: new HandleTable({ rng: seededRng(7) }),
      ipClass: new IpClassifier([], [], [], [], [ACCOUNT]),
      orgAccounts: new Set([ACCOUNT]),
      deployerPrincipals: [],
    },
  );
  if (!out.ok) throw new Error(JSON.stringify(out));
  return EventRecordSchema.parse(out.record);
}
const named = (e: EventRecord) => namedResources(e).map((r) => r.arn_h);

describe("the secret a call names", () => {
  it.each([
    ["a name", "prod/db"],
    ["a partial ARN", PARTIAL],
    ["a full ARN", FULL],
  ])("is the keyed id of the request when CloudTrail lists no resource: %s", (_form, secretId) => {
    const e = call("GetSecretValue", { secretId });
    expect(e.resources).toEqual([]);
    expect(namedResources(e)).toEqual([{ type: "AWS::SecretsManager::Secret", arn_h: keyed(secretId) }]);
    expect(JSON.stringify(e)).not.toContain("prod/db");
  });

  it("stays one value for each spelling: another spelling is another name", () => {
    const ids = ["prod/db", PARTIAL, FULL].flatMap((secretId) => named(call("GetSecretValue", { secretId })));
    expect(new Set(ids).size).toBe(3);
  });

  it("is the listed resource when there is one, whatever the request says", () => {
    const e = call(
      "GetSecretValue",
      { secretId: "prod/db" },
      { resources: [{ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN: FULL }] },
    );
    expect(named(e)).toEqual([keyed(FULL)]);
  });

  it("is each secret of a batch, once", () => {
    const secretIdList = ["prod/a", "prod/b", "prod/a", "prod/c"];
    expect(named(call("BatchGetSecretValue", { secretIdList }))).toEqual(["prod/a", "prod/b", "prod/c"].map(keyed));
    expect(
      named(call("BatchGetSecretValue", { secretIdList: Array.from({ length: 20 }, (_, i) => `s/${i}`) })),
    ).toHaveLength(20);
  });

  it("is nothing where the request names none, on another call, or on another service", () => {
    expect(named(call("GetSecretValue", null))).toEqual([]);
    expect(named(call("GetSecretValue", { secretId: "" }))).toEqual([]);
    expect(named(call("BatchGetSecretValue", { filters: [{ key: "name", values: ["prod"] }] }))).toEqual([]);
    expect(named(call("DescribeSecret", { secretId: "prod/db" }))).toEqual([]);
    expect(named(call("GetParameter", { secretId: "prod/db" }, { eventSource: "ssm.amazonaws.com" }))).toEqual([]);
  });
});

// One BatchGetSecretValue as the trail records it: the call, which shows no error even when every secret failed, and an
// entry for each secret under the call's request id, with AWS as its source and no key.
describe("a batch read in the trail", () => {
  const REQUEST = "03c0d2dc-d073-456b-aa65-00d187bb5c63";
  const OTHER = "007de55c-3914-450c-b2e3-de4a94026940";
  let serial = 0;
  const eventID = () => `18181818-0000-4000-8000-${String(++serial).padStart(12, "0")}`;
  const batchCall = (secretIdList: readonly string[], requestID = REQUEST) =>
    call("BatchGetSecretValue", { secretIdList }, { requestID, eventID: eventID() });
  const entry = (secretId: string, over: Record<string, unknown> = {}) =>
    call(
      "GetSecretValue",
      { secretId },
      {
        requestID: `${REQUEST}:${secretId}`,
        eventID: eventID(),
        sourceIPAddress: "secretsmanager.amazonaws.com",
        userAgent: "secretsmanager.amazonaws.com",
        userIdentity: {
          type: "IAMUser",
          principalId: "AIDAEXAMPLE",
          arn: `arn:aws:iam::${ACCOUNT}:user/job`,
          accountId: ACCOUNT,
          invokedBy: "secretsmanager.amazonaws.com",
        },
        ...over,
      },
    );
  const joined = (...events: EventRecord[]) => joinBatchReads(events).events;

  it("is one read of each secret, by the caller of the batch and with the entry's own outcome", () => {
    const asked = batchCall(["prod/a", "prod/b"]);
    const refused = entry("prod/b", { errorCode: "ResourceNotFoundException" });
    const [whole, a, b] = joined(asked, entry("prod/a"), refused) as [EventRecord, EventRecord, EventRecord];
    expect([whole, a, b].map(named)).toEqual([[], [keyed("prod/a")], [keyed("prod/b")]]);
    expect([whole, a, b].map((e) => e.error_code)).toEqual([undefined, undefined, "ResourceNotFoundException"]);
    for (const e of [a, b]) {
      expect(e.src).toEqual(asked.src);
      expect(e.ua_class).toBe(asked.ua_class);
      expect(e.principal.access_key_h).toBe(asked.principal.access_key_h);
      expect(sourceShown(e)).toBe(true);
      expect(EventRecordSchema.parse(e)).toEqual(e);
    }
  });

  it("keeps in the call the names whose entry was not read, however the entries spell theirs", () => {
    const ids = ["prod/a", "prod/b", "prod/c"];
    expect(named(joined(batchCall(ids), entry("prod/b"))[0] as EventRecord)).toEqual([
      keyed("prod/a"),
      keyed("prod/c"),
    ]);
    expect(named(joined(batchCall(ids))[0] as EventRecord)).toHaveLength(3);
  });

  const inBothOrders = (ids: readonly string[], ...entries: EventRecord[]) =>
    [ids, [...ids].reverse()].map((order) => named(joined(batchCall(order), ...entries)[0] as EventRecord).sort());
  const OTHER_ACCOUNT = "arn:aws:secretsmanager:us-east-1:444455556666:secret:prod/db-AbCdEf";
  const OTHER_REGION = `arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:prod/db-AbCdEf`;

  it.each([
    ["a name, read by its full ARN", ["prod/db", "prod/cache"], [FULL], ["prod/cache"]],
    ["a partial ARN, read by its full ARN", [PARTIAL, "prod/cache"], [FULL], ["prod/cache"]],
    ["a full ARN, read by its name", [FULL, "prod/cache"], ["prod/db"], ["prod/cache"]],
    [
      "a name beside its own full ARN, read by the ARN",
      ["prod/db", FULL, "prod/cache"],
      [FULL],
      ["prod/db", "prod/cache"],
    ],
    ["another account's secret of the same name", ["prod/db", OTHER_ACCOUNT], [FULL], [OTHER_ACCOUNT]],
    ["another Region's secret of the same name", ["prod/db", OTHER_REGION], [FULL], [OTHER_REGION]],
    ["two of three", ["prod/a", "prod/db", "prod/cache"], [FULL, "prod/a"], ["prod/cache"]],
  ])("keeps the same names whichever order the call listed them in: %s", (_case, ids, read, left) => {
    const expected = left.map(keyed).sort();
    expect(inBothOrders(ids, ...read.map((id) => entry(id)))).toEqual([expected, expected]);
  });

  const orders = <T>(xs: readonly T[]): T[][] =>
    xs.length < 2 ? [[...xs]] : xs.flatMap((x, i) => orders(xs.filter((_, j) => j !== i)).map((rest) => [x, ...rest]));
  // What the call keeps in every order of its names and of its entries: one answer, or the order decided something.
  const kept = (ids: readonly string[], entries: readonly EventRecord[], over: Record<string, unknown> = {}) => {
    const answers = orders(ids).flatMap((order) => {
      const asked = call("BatchGetSecretValue", { secretIdList: order }, { requestID: REQUEST, ...over });
      return orders(entries).map((es) => named(joined(asked, ...es)[0] as EventRecord).sort());
    });
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1);
    return answers[0];
  };
  const hashes = (...ids: string[]) => ids.map(keyed).sort();
  const refusal = (secret: string) =>
    entry(secret, { requestParameters: null, errorCode: "AccessDeniedException", errorMessage: "refused" });
  const arn = (secret: string, region = "us-east-1", account = ACCOUNT) =>
    `arn:aws:secretsmanager:${region}:${account}:secret:${secret}`;
  const listing = (...arns: string[]) => ({
    resources: arns.map((ARN) => ({ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN })),
  });

  it.each([
    ["this account", "prod/db", FULL],
    ["another account", OTHER_ACCOUNT.replace(/-AbCdEf$/, ""), OTHER_ACCOUNT],
    ["another Region", OTHER_REGION.replace(/-AbCdEf$/, ""), OTHER_REGION],
  ])("takes one of two spellings for one entry, and never keeps the refused secret: %s", (_where, short, whole) => {
    const ids = [short, whole, "prod/cache"];
    expect(kept(ids, [entry(whole), refusal("prod/cache")])).toEqual(hashes(short));
    expect(kept(ids, [entry(short), refusal("prod/cache")])).toEqual(hashes(whole));
    expect(kept(ids, [entry("prod/cache"), refusal(whole)])).toEqual(hashes(short));
    // The refused one is the foreign or the shared name, and the other is read.
    expect(kept(["prod/db", "prod/cache", OTHER_ACCOUNT], [entry("prod/db"), refusal(OTHER_ACCOUNT)])).toEqual(
      hashes("prod/cache"),
    );
  });

  it("gives two entries two names, and one more spelling stays", () => {
    const ids = ["prod/db", PARTIAL, FULL, "prod/cache"];
    expect(kept(ids, [entry(FULL), entry("prod/db"), refusal("prod/cache")])).toEqual(hashes(PARTIAL));
    expect(kept(ids, [entry(FULL), entry(PARTIAL), entry("prod/db")])).toEqual(hashes("prod/cache"));
  });

  it("keeps listed secrets apart, by the ARN the entry lists or by the name it was asked for", () => {
    const [a, db] = [arn("prod/a-GhIjKl"), FULL];
    const ids = ["prod/a", "prod/db"];
    const listed = entry("prod/db", listing(db));
    for (const one of [listed, entry("prod/db"), entry(PARTIAL), entry(db)])
      expect(kept(ids, [one], listing(a, db))).toEqual(hashes(a));
    expect(kept(ids, [entry("prod/a", listing(a))], listing(a, db))).toEqual(hashes(db));
    expect(kept(ids, [listed], listing(db, a))).toEqual(hashes(a));
    expect(named(joined(batchCall(ids), listed)[1] as EventRecord)).toEqual([keyed(db)]);
    // The refused secret is not listed, and takes no listed one with it.
    const three = [...ids, "prod/cache"];
    expect(kept(three, [listed, refusal("prod/cache")], listing(a, db))).toEqual(hashes(a));
  });

  it.each([
    ["a partial ARN with a six-letter end, read by its full ARN", arn("prod/db-backup"), arn("prod/db-backup-AbCdEf")],
    ["a partial ARN with a six-letter end, read by its name", arn("prod/db-backup"), "prod/db-backup"],
    ["a name with a six-letter end, read by its full ARN", "prod/db-backup", arn("prod/db-backup-AbCdEf")],
    ["a name with a six-letter end, read by its partial ARN", "prod/db-backup", arn("prod/db-backup")],
    ["a full ARN, read by its name", arn("prod/db-AbCdEf"), "prod/db"],
    ["a full ARN, read by its partial ARN", arn("prod/db-AbCdEf"), arn("prod/db")],
    ["a name, read by its full ARN", "prod/db", arn("prod/db-AbCdEf")],
    [
      "another account's partial ARN with a six-letter end",
      arn("prod/db-backup", "us-east-1", "444455556666"),
      arn("prod/db-backup-AbCdEf", "us-east-1", "444455556666"),
    ],
  ])("reads the end of an ARN as the entry does: %s", (_case, asked, read) => {
    expect(kept([asked, "prod/cache"], [entry(read)])).toEqual(hashes("prod/cache"));
    expect(kept([asked, "prod/cache"], [refusal(read)])).toEqual(hashes("prod/cache"));
  });

  it("tells a secret from the one its name begins with", () => {
    const [backup, worker] = [arn("prod/db-backup"), arn("prod/db-worker")];
    expect(kept([backup, worker, "prod/cache"], [entry(arn("prod/db-worker-AbCdEf"))])).toEqual(
      hashes(backup, "prod/cache"),
    );
    expect(kept(["prod/db", backup, "prod/cache"], [entry(FULL)])).toEqual(hashes(backup, "prod/cache"));
    expect(kept(["prod/db", backup, "prod/cache"], [entry(arn("prod/db-backup-AbCdEf"))])).toEqual(
      hashes("prod/db", "prod/cache"),
    );
    // Either reading of the refused ARN fits a name of the call. The other entry leaves it one of them.
    const names = ["prod/db", "prod/db-backup", "prod/cache"];
    expect(kept(names, [entry(FULL), refusal(backup)])).toEqual(hashes("prod/cache"));
    const listed = entry(backup, listing(arn("prod/db-backup-AbCdEf")));
    expect(kept(names, [listed])).toEqual(hashes("prod/db", "prod/cache"));
  });

  it("matches a refused entry that shows no parameters by the secret its request id names", () => {
    const refused = entry("prod/db", { requestParameters: null, errorCode: "AccessDeniedException" });
    expect(namedResources(refused)).toEqual([]);
    expect(inBothOrders(["prod/db", "prod/cache"], refused)).toEqual([[keyed("prod/cache")], [keyed("prod/cache")]]);
  });

  it("goes by count, and not by order, for an entry whose secret the call did not name", () => {
    const [one, two] = inBothOrders(["prod/a", "prod/b", "prod/c"], entry(FULL));
    expect(one).toHaveLength(2);
    expect(two).toEqual(one);
  });

  it("leaves no matching value on what it joined", () => {
    for (const e of joined(batchCall(["prod/db", "prod/cache"]), entry(FULL)))
      expect(Object.keys(e.request).filter((k) => k.startsWith("secret_same_h"))).toEqual([]);
  });

  it("joins an entry to its own batch only, and one without its call shows no source", () => {
    const orphan = joined(batchCall(["prod/a"], OTHER), entry("prod/a"))[1] as EventRecord;
    expect(orphan.src.ip_class).toBe("aws_service");
    expect(sourceShown(orphan)).toBe(false);
    const plain = call("GetSecretValue", { secretId: "prod/a" }, { requestID: REQUEST });
    expect(joined(plain)).toEqual([plain]);
    expect(sourceShown(plain)).toBe(true);
  });
});

describe("a batch read of a role in the trail", () => {
  const REQUEST = "03C0D2DC-d073-456b-aa65-00d187bb5c63";
  const identity = {
    type: "AssumedRole",
    principalId: "AROAEXAMPLE000000001:run",
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/app/run`,
    accountId: ACCOUNT,
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: "AROAEXAMPLE000000001",
        arn: `arn:aws:iam::${ACCOUNT}:role/app`,
        accountId: ACCOUNT,
      },
    },
  };
  let serial = 0;
  const eventID = () => `18181818-0000-4000-8000-${String(++serial).padStart(12, "0")}`;
  const asked = (over: Record<string, unknown> = {}) =>
    call(
      "BatchGetSecretValue",
      { secretIdList: ["prod/a", "prod/b"] },
      {
        requestID: REQUEST,
        eventID: eventID(),
        userIdentity: { ...identity, accessKeyId: "ASIAEXAMPLE000000001" },
        ...over,
      },
    );
  const AWS = "secretsmanager.amazonaws.com";
  const entry = (secretId: string | null, over: Record<string, unknown> = {}) =>
    call("GetSecretValue", secretId === null ? null : { secretId }, {
      requestID: `${REQUEST}:${secretId ?? "prod/a"}`,
      eventID: eventID(),
      sourceIPAddress: AWS,
      userAgent: AWS,
      userIdentity: { ...identity, invokedBy: AWS },
      ...over,
    });
  const refused = { errorCode: "AccessDeniedException", errorMessage: "refused" };

  it("carries the session and the client of the call, and never AWS as the client", () => {
    const whole = asked();
    const [, a] = joinBatchReads([whole, entry("prod/a")]).events as [EventRecord, EventRecord];
    expect(whole.request.role_session_handle).toBeDefined();
    expect(a.request.role_session_handle).toBe(whole.request.role_session_handle);
    expect(a.request.role_ua_h).toBe(keyed("aws-sdk-go/1.44"));

    const silent = asked({ userAgent: undefined });
    const raw = entry("prod/a");
    expect(raw.request.role_ua_h).toBe(keyed(AWS));
    const [, b] = joinBatchReads([silent, raw]).events as [EventRecord, EventRecord];
    expect(silent.request).not.toHaveProperty("role_ua_h");
    expect(b.request).not.toHaveProperty("role_ua_h");
    expect(EventRecordSchema.parse(b)).toEqual(b);
  });

  it("joins a refused entry that shows no parameters, so the call does not count its secret as read", () => {
    const whole = asked();
    const { events, batchOf } = joinBatchReads([whole, entry(null, refused), entry("prod/b")]);
    const [outer, a] = events as [EventRecord, EventRecord];
    expect(batchOf.size).toBe(2);
    expect(namedResources(outer)).toEqual([]);
    expect(a.error_code).toBe("AccessDeniedException");
    expect(a.src).toEqual(whole.src);
    expect(sourceShown(a)).toBe(true);
  });

  it("keeps two accounts, and two Regions, that hold one request id apart", () => {
    for (const over of [{ recipientAccountId: "444455556666" }, { awsRegion: "eu-west-1" }]) {
      const events = [asked(), asked(over), entry("prod/a"), entry("prod/b"), entry("prod/a", over)];
      const { events: out, batchOf } = joinBatchReads(events);
      expect(events.slice(2).map((e) => batchOf.get(e.tid)?.tid)).toEqual([
        events[0]?.tid,
        events[0]?.tid,
        events[1]?.tid,
      ]);
      expect(out.slice(0, 2).map(named)).toEqual([[], [keyed("prod/b")]]);
    }
  });

  it("joins whichever case the request id is written in, and only the service's own entries", () => {
    const entryOf = entry("prod/a", { requestID: `${REQUEST.toLowerCase()}:prod/a` });
    expect(joinBatchReads([asked(), entryOf]).batchOf.size).toBe(1);
    expect(joinBatchReads([asked(), { ...entryOf, event_source: "ssm.amazonaws.com" }]).batchOf.size).toBe(0);
  });
});

describe("a read through a VPC endpoint", () => {
  const through = (owner: string | undefined, eventSource?: string, eventName = "GetSecretValue") =>
    call(
      eventName,
      { secretId: "prod/a" },
      {
        vpcEndpointId: "vpce-0bbbbbbbbbbbbbbbb",
        ...(owner === undefined ? {} : { vpcEndpointAccountId: owner }),
        ...(eventSource === undefined ? {} : { eventSource }),
      },
    );

  it("shows its source only where the endpoint is the estate's own", () => {
    expect(sourceShown(through(ACCOUNT))).toBe(true);
    expect(sourceShown(through("444455556666"))).toBe(false);
    expect(sourceShown(through(undefined))).toBe(false);
    expect(sourceShown(through("444455556666", "ssm.amazonaws.com", "GetParameters"))).toBe(false);
  });
});

it("a parameter read is named by the ARN CloudTrail lists for it, found or not", () => {
  const ARN = `arn:aws:ssm:us-east-1:${ACCOUNT}:parameter/prod/db`;
  const listed = { eventSource: "ssm.amazonaws.com", resources: [{ accountId: ACCOUNT, ARN }] };
  expect(named(call("GetParameter", { name: "/prod/db", withDecryption: true }, listed))).toEqual([keyed(ARN)]);
  expect(named(call("GetParameters", { names: ["/prod/db"] }, listed))).toEqual([keyed(ARN)]);
  const missing = { ...listed, errorCode: "ParameterNotFound" };
  expect(named(call("GetParameter", { name: "/prod/db" }, missing))).toEqual([keyed(ARN)]);
});
