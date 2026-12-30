import { describe, expect, it } from "vitest";
import { NAMES_LEARNED } from "../diff/aggregates.js";
import { EVENT_FAMILIES, type EventFamily, type EventRecord, type Finding, type KeyedHash } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { ACCOUNT, baseInput, REGION, receipt } from "../rules/__fixtures__/estate.js";
import { eventAhash } from "../rules/build.js";
import { V018 } from "../rules/core/V-018.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { projectSessions } from "../rules/evidence-view.js";
import { type LearnOutput, learn } from "./learn.js";

// Secrets read by name, day by day as a daily scan lives it: the normaliser, the rule, then the learn step. The records
// have the shape CloudTrail writes for GetSecretValue: the secret in the request, and no `resources` list.

const DAY_MS = 86_400_000;
const FIRST = Date.parse("2026-09-07T06:00:00Z");
const OWN = "198.51.100.20";
const OUTSIDE = "203.0.113.50";
const TOR = "192.0.2.66";
const MINE = { id: "vpce-0aaaaaaaaaaaaaaaa", owner: ACCOUNT };
const THEIRS = { id: "vpce-0bbbbbbbbbbbbbbbb", owner: "444455556666" };
const keyed = keyedHasher();
const name = (n: number): string => `prod/service-${n}`;
const partial = (n: number): string => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:prod/service-${n}`;
const full = (n: number): string => `${partial(n)}-AbCdEf`;
const range = (from: number, n: number): number[] => Array.from({ length: n }, (_, i) => from + i);

type Raw = Record<string, unknown>;
let serial = 0;
interface ReadOpts {
  ip?: string;
  // Minutes before the day's scan.
  ago?: number;
  user?: boolean;
  session?: string;
  // List the secret under `resources`, as CloudTrail does for a few reads.
  listed?: boolean;
  event?: string;
  sso?: string;
  agent?: string;
  endpoint?: { id: string; owner?: string };
}

// One session of `who` on day `n` (1 is the install's first), reading each secret once.
function reads(who: string, n: number, ids: readonly string[], o: ReadOpts = {}): Raw[] {
  const id = `${o.user ? "AIDA" : "AROA"}${who
    .replace(/[^A-Za-z0-9]/g, "")
    .toUpperCase()
    .slice(0, 16)
    .padEnd(16, "0")}`;
  const path = o.sso === undefined ? "" : "aws-reserved/sso.amazonaws.com/";
  const arn = `arn:aws:iam::${ACCOUNT}:${o.user ? "user" : "role"}/${path}${who}`;
  const session = o.sso ?? o.session ?? `run-${n}`;
  const start = FIRST + (n - 1) * DAY_MS - (o.ago ?? 60) * 60_000;
  const accessKeyId = `${o.user ? "AKIA" : "ASIA"}${String(o.user ? 1 : ++serial).padStart(16, "0")}`;
  return ids.map((secretId, i) => ({
    eventVersion: "1.08",
    eventID: `18181818-0000-4000-8000-${String(++serial).padStart(12, "0")}`,
    eventTime: new Date(start + i * 1_000).toISOString(),
    awsRegion: REGION,
    eventSource: "secretsmanager.amazonaws.com",
    eventName: o.event ?? "GetSecretValue",
    sourceIPAddress: o.ip ?? OWN,
    userAgent: o.agent ?? "aws-sdk-go/1.44",
    ...(o.endpoint === undefined ? {} : { vpcEndpointId: o.endpoint.id, vpcEndpointAccountId: o.endpoint.owner }),
    readOnly: true,
    recipientAccountId: ACCOUNT,
    userIdentity: o.user
      ? { type: "IAMUser", principalId: id, arn, accountId: ACCOUNT, accessKeyId, userName: who }
      : {
          type: "AssumedRole",
          principalId: `${id}:${session}`,
          arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${who}/${session}`,
          accountId: ACCOUNT,
          accessKeyId,
          sessionContext: { sessionIssuer: { type: "Role", principalId: id, arn, accountId: ACCOUNT } },
        },
    requestParameters: { secretId },
    responseElements: null,
    ...(o.listed ? { resources: [{ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN: secretId }] } : {}),
  }));
}

// The same session reading them in one BatchGetSecretValue, as CloudTrail writes it: the call with its caller, never an
// error, and for each secret a GetSecretValue entry with its outcome, AWS as the source and no key. `spell` is how the
// entries name a secret the call asked for by name, and `refused` are the ones it could not read.
function batch(
  who: string,
  n: number,
  ids: readonly string[],
  o: ReadOpts & { spell?: (id: string) => string; refused?: readonly string[]; unread?: readonly string[] } = {},
): Raw[] {
  const [call] = reads(who, n, ["-"], { ...o, event: "BatchGetSecretValue" }) as [Raw];
  const requestID = `18181818-0000-4000-9000-${String(++serial).padStart(12, "0")}`;
  const { accessKeyId: _key, ...identity } = call.userIdentity as Raw;
  const { vpcEndpointId: _id, vpcEndpointAccountId: _owner, ...entry } = call;
  return [
    { ...call, requestID, requestParameters: { secretIdList: [...ids] } },
    ...ids
      .filter((id) => o.unread?.includes(id) !== true)
      .map((id) => ({
        ...entry,
        eventID: `18181818-0000-4000-8000-${String(++serial).padStart(12, "0")}`,
        eventName: "GetSecretValue",
        requestID: `${requestID}:${o.spell?.(id) ?? id}`,
        requestParameters: { secretId: o.spell?.(id) ?? id },
        sourceIPAddress: "secretsmanager.amazonaws.com",
        userAgent: "secretsmanager.amazonaws.com",
        userIdentity: { ...identity, invokedBy: "secretsmanager.amazonaws.com" },
        ...(o.refused?.includes(id) ? { errorCode: "AccessDeniedException", errorMessage: "refused" } : {}),
      })),
  ];
}

const drained = (family: EventFamily) => ({
  family,
  status: "OK" as const,
  names: EVENT_FAMILIES[family].map((n) => ({ name: n, pages: 1, rows: 0, exhausted: true })),
});

type History = LearnOutput["roll"];
interface Days {
  boards: Finding[][];
  rolls: History[];
  events: EventRecord[][];
}

function watch(
  days: number,
  made: (n: number) => Raw[],
  o: {
    from?: History;
    first?: number;
    between?: (h: History) => History;
    rotateOn?: number;
    also?: (n: number, events: readonly EventRecord[]) => Finding[];
  } = {},
): Days {
  const hashers = [keyed, (s: string) => keyed(`next key ${s}`)] as const;
  const rekey = new Map<KeyedHash, KeyedHash>();
  // A rotation maps what the run hashes from the old key to the new one.
  const hasher = (n: number) => (s: string) => {
    if (o.rotateOn === undefined || n < o.rotateOn) return hashers[0](s);
    if (n === o.rotateOn) rekey.set(hashers[0](s), hashers[1](s));
    return hashers[1](s);
  };
  const ectx = {
    handles: new HandleTable({ rng: seededRng(18) }),
    ipClass: new IpClassifier(["198.51.100.0/24"], [], [TOR], [], [ACCOUNT]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
  let kept: History | null = o.from ?? null;
  const out: Days = { boards: [], rolls: [], events: [] };
  for (let n = o.first ?? 1; n <= days; n++) {
    const now = new Date(FIRST + (n - 1) * DAY_MS).toISOString();
    const events = made(n)
      .map((raw) => {
        const r = normaliseCloudTrailRecord(raw, { ...ectx, keyed: hasher(n) });
        if (!r.ok) throw new Error(JSON.stringify(r));
        return r.record;
      })
      .sort((a, b) => a.time.localeCompare(b.time));
    const history = kept?.scoped_history;
    const ctx = RuleCtxInput.parse(
      baseInput({
        clock: { now },
        events,
        aggregates: kept?.aggregates ?? null,
        ...(history === undefined ? {} : { scoped_history: history }),
      }),
    );
    const run = runEngine([V018], buildRuleCtx(ctx), "detect");
    expect(run.errors).toEqual([]);
    expect(run.rejected).toEqual([]);
    const roll: History = learn({
      previous: kept?.aggregates ?? null,
      ...(history === undefined ? {} : { previousHistory: history }),
      date: now.slice(0, 10),
      events,
      receipts: [receipt("cloudtrail-events")],
      fingerprintKeyId: o.rotateOn !== undefined && n >= o.rotateOn ? "fedcba9876543210" : "0123456789abcdef",
      ...(n === o.rotateOn ? { rekey } : {}),
      scopes: [
        {
          account: ACCOUNT,
          region: REGION,
          from: new Date(Date.parse(now) - 24 * 3_600_000).toISOString(),
          to: now,
          families: (["ember_probe", "secret_recon", "sign"] as const).map(drained),
        },
      ],
      run_id: ctx.run.run_id,
      now_ms: Date.parse(now),
      findings: [...run.findings, ...(o.also?.(n, events) ?? [])],
      prior_index: null,
      accepts: [],
      hash_tid: hasher(n),
    }).roll;
    kept = o.between?.(roll) ?? roll;
    out.boards.push(run.findings);
    out.rolls.push(kept);
    out.events.push(events);
  }
  return out;
}

const sweeps = (board: readonly Finding[] | undefined) =>
  (board ?? [])
    .filter((f) => f.facts.code === "SECRET_SWEEP_NEW")
    .map((f) => `${f.state} ${f.severity.assigned} ${f.facts.distinct}`);
const quiet = (made: (n: number) => Raw[] = () => []) => watch(8, made).rolls.at(-1) as History;

describe("a sweep of secrets named only in the request", () => {
  it.each([
    ["names", name],
    ["partial ARNs", partial],
    ["full ARNs", full],
  ])("twelve never-read secrets in an hour are filed and all cited, by %s", (_form, spell) => {
    // Forty reads of the first one: a repeat never pushes a secret out of the citations.
    const ids = [...Array.from({ length: 40 }, () => spell(0)), ...range(1, 11).map(spell)];
    const { boards, events } = watch(9, () => reads("thief", 9, ids), { from: quiet(), first: 9 });
    expect(sweeps(boards[0])).toEqual(["NEW high 12"]);
    const f = boards[0]?.find((x) => x.facts.code === "SECRET_SWEEP_NEW");
    const cited = new Set(f?.evidence.map((c) => c.ref));
    const secrets = new Set(events[0]?.filter((e) => cited.has(e.tid)).map((e) => e.request.secret_h));
    expect(secrets).toEqual(new Set([0, ...range(1, 11)].map((n) => keyed(spell(n)))));
    expect(JSON.stringify(boards)).not.toContain("prod/");
  });

  describe("in a batch", () => {
    const six = range(0, 6).map(name);
    const asArn = (id: string) => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${id}-AbCdEf`;
    const on9 = (made: () => Raw[]) => watch(9, made, { from: quiet(), first: 9 }).boards[0];

    it.each([
      ["as the call did", (id: string) => id],
      ["by ARN where the call used names", asArn],
    ])("each secret counts once, its entry spelling it %s", (_how, spell) => {
      expect(sweeps(on9(() => batch("thief", 9, six, { spell })))).toEqual(["NEW high 6"]);
      // Three secrets are three, and six are no burst of ten.
      expect(on9(() => batch("thief", 9, six.slice(0, 3), { spell }))).toEqual([]);
      expect(on9(() => batch("thief", 9, six, { spell }))?.map((f) => f.facts.code)).toEqual(["SECRET_SWEEP_NEW"]);
    });

    it("a secret it was refused was not read, though the call itself shows no error", () => {
      expect(on9(() => batch("thief", 9, six, { refused: six.slice(0, 2) }))).toEqual([]);
      const { rolls } = watch(1, (n) => batch("app", n, six.slice(0, 4), { refused: six.slice(0, 1) }));
      const day = rolls[0]?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily["2026-09-07"];
      const role = keyed(`arn:aws:iam::${ACCOUNT}:role/app`);
      expect(six.slice(0, 4).map((id) => day?.role_secret_pairs[`${role}|${keyed(id)}`])).toEqual([undefined, 1, 1, 1]);
    });

    it("a secret whose own entry was not read counts by the name in the call", () => {
      const unread = six.slice(0, 2);
      expect(sweeps(on9(() => batch("thief", 9, six, { unread, spell: asArn })))).toEqual(["NEW high 6"]);
      expect(sweeps(on9(() => batch("thief", 9, six, { unread: six })))).toEqual(["NEW high 6"]);
    });

    it("is judged by the address the call came from, and the call is cited", () => {
      const { boards, events } = watch(9, () => batch("thief", 9, six, { ip: TOR }), { from: quiet(), first: 9 });
      expect(sweeps(boards[0])).toEqual(["NEW critical 6"]);
      const call = events[0]?.find((e) => e.event_name === "BatchGetSecretValue");
      const cites = boards[0]?.[0]?.evidence ?? [];
      expect(cites).toHaveLength(7);
      const stored = new Map(events[0]?.map((e) => [e.tid as string, eventAhash(e)]));
      expect(cites.map((c) => c.ahash_at_eval)).toEqual(cites.map((c) => stored.get(c.ref)));
      expect(cites.map((c) => c.ref)).toContain(call?.tid);
    });

    it("is a habit after three days from the estate, and never one whose call was not read", () => {
      const job = (n: number) => (n < 3 ? [] : batch("nightly", n, range(0, 8).map(name)));
      const { boards } = watch(9, job);
      expect(boards.map(sweeps)).toEqual([[], [], ...Array(3).fill(["LEARNING high 8"]), [], [], [], []]);
      const orphans = watch(12, (n) => batch("nightly", n, range(0, 8).map(name)).slice(1));
      expect(sweeps(orphans.boards[11])).toEqual(["NEW high 8"]);
    });
  });

  it("the pairs a day teaches are the next day's known reads, and another spelling is not one of them", () => {
    const four = range(0, 4).map(name);
    const { rolls } = watch(1, (n) => reads("app", n, four));
    const role = keyed(`arn:aws:iam::${ACCOUNT}:role/app`);
    const day = rolls[0]?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily["2026-09-07"];
    for (const id of four) expect(day?.role_secret_pairs[`${role}|${keyed(id)}`]).toBe(1);

    // Eight secrets, four at a time through the week: never a sweep, and known once it is over.
    const both = [0, 4].flatMap((from) => range(from, 4));
    const week = quiet((n) => [
      ...reads("app", n, both.slice(0, 4).map(name)),
      ...reads("app", n, both.slice(4).map(name), { ago: 300 }),
    ]);
    const on9 = (ids: string[]) => sweeps(watch(9, () => reads("app", 9, ids), { from: week, first: 9 }).boards[0]);
    expect(on9(both.map(name))).toEqual([]);
    expect(on9(both.map(partial))).toEqual(["NEW high 8"]);
  });
});

describe("a history from a release that learned listed resources only", () => {
  // What such a release kept: the days, without the names they did not learn or the mark that they learned any.
  const older = (h: History): History => {
    const out = structuredClone(h);
    for (const scope of Object.values(out.scoped_history ?? {}))
      for (const day of Object.values(scope.daily)) {
        delete day.role_secret_pairs[NAMES_LEARNED];
        for (const counter of [day.role_secret_pairs, day.principal_secret_pairs])
          for (const k of Object.keys(counter))
            if (range(0, 8).some((n) => k.endsWith(keyed(name(n))))) delete counter[k];
      }
    return out;
  };
  const job = (n: number) => reads("app", n, range(0, 8).map(name));

  it("a job read by name for weeks is learning after the upgrade, never a theft, and is learned in three days", () => {
    const before = watch(8, job, { between: older }).rolls.at(-1) as History;
    const { boards } = watch(17, job, { from: before, first: 9 });
    expect(boards.slice(0, 3).map(sweeps)).toEqual([["LEARNING high 8"], ["LEARNING high 8"], ["LEARNING high 8"]]);
    expect(boards.slice(3).flatMap(sweeps)).toEqual([]);
  });

  it("names never make a sweep of listed secrets, which the older days can judge, a learning one", () => {
    const before = older(quiet());
    const mixed = [
      ...reads("thief", 9, range(0, 6).map(full), { listed: true }),
      ...reads("thief", 9, range(20, 9).map(name)),
    ];
    expect(sweeps(watch(9, () => mixed, { from: before, first: 9 }).boards[0])).toEqual(["NEW high 6"]);
  });
});

// Another rule's High on every read of the day.
const accusing = (events: readonly EventRecord[]): Finding => {
  const [f] = watch(9, () => reads("other", 9, range(0, 6).map(name)), { from: quiet(), first: 9 }).boards[0] ?? [];
  const [cite] = f?.evidence ?? [];
  if (f === undefined || cite === undefined) throw new Error("no finding to copy");
  return {
    ...f,
    rule_id: "V-017a",
    facts: { code: "OTHER" },
    evidence: events.map((e) => ({ ...cite, ref: e.tid, ahash_at_eval: eventAhash(e) })),
  };
};

// The secrets a day taught, whoever read them.
const taught = (roll: History | undefined, n: number, ids: readonly string[]): string[] => {
  const day =
    roll?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily[
      new Date(FIRST + (n - 1) * DAY_MS).toISOString().slice(0, 10)
    ];
  const pairs = Object.keys({ ...day?.role_secret_pairs, ...day?.principal_secret_pairs });
  return ids.filter((id) => pairs.some((k) => /^[0-9a-f]{32}\|[0-9a-f]{32}$/.test(k) && k.endsWith(keyed(id))));
};

describe("a sweep past the warm-up", () => {
  const six = range(0, 6).map(name);

  it.each([
    ["somebody else's VPC endpoint, showing the estate's own address", { ip: OWN, endpoint: THEIRS }],
    ["an address of no network the role uses", { ip: OUTSIDE }],
  ])("made in several sessions of one role teaches none of them, from %s", (_where, at) => {
    const thief = (n: number) => [
      ...reads("app", n, six, { ...at, ago: 300, session: "one" }),
      ...reads("app", n, six, { ...at, ago: 60, session: "two" }),
    ];
    const { boards, rolls } = watch(10, thief, { from: quiet(), first: 9 });
    expect(boards.map(sweeps)).toEqual([["NEW high 6"], ["NEW high 6"]]);
    expect(taught(rolls[0], 9, six)).toEqual([]);
    expect(taught(rolls[1], 10, six)).toEqual([]);
  });

  describe("in twenty-five batches of one secret", () => {
    const PERSON = "AWSReservedSSO_Admin_0123456789abcdef";
    const ids = range(0, 25).map(name);
    // Two minutes apart, so no five minutes hold a burst.
    const calls = (n: number) =>
      ids.flatMap((id, i) => batch(PERSON, n, [id], { ip: OUTSIDE, sso: "alice", ago: 55 - 2 * i }));

    it("teaches a person's role none of them, and is filed again the next day", () => {
      const { boards, rolls } = watch(10, calls, { from: quiet(), first: 9 });
      expect(boards.map(sweeps)).toEqual([["NEW high 25"], ["NEW high 25"]]);
      expect(taught(rolls[0], 9, ids)).toEqual([]);
    });

    it("cites the secrets before the calls, one call among them, and each shown session at its own place", () => {
      const { boards, events } = watch(9, calls, { from: quiet(), first: 9 });
      const f = boards[0]?.find((x) => x.facts.code === "SECRET_SWEEP_NEW");
      if (f === undefined) throw new Error("no sweep");
      const byTid = new Map(events[0]?.map((e) => [e.tid as string, e]));
      const cited = f.evidence.map((c) => byTid.get(c.ref)?.event_name);
      expect(cited).toHaveLength(25);
      expect(cited.filter((x) => x === "BatchGetSecretValue")).toHaveLength(1);
      expect(f.facts).toMatchObject({ sessions: 25, sessions_shown: 8 });
      const sessions = projectSessions(f);
      expect(sessions).toHaveLength(8);
      for (const { resource, event } of sessions) {
        const entry = byTid.get(event);
        const call = events[0]?.find(
          (e) => e.event_name === "BatchGetSecretValue" && e.request.batch_h === entry?.request.batch_h,
        );
        expect(call?.request.role_session_handle).toBe(resource);
      }
    });
  });

  it("a finding that cites no read is no routine, whatever it is about", () => {
    const made = (n: number) => reads("app", n, six, { ip: OUTSIDE });
    const [found] = watch(9, made, { from: quiet(), first: 9 }).boards[0] ?? [];
    const [cite] = found?.evidence ?? [];
    if (found === undefined || cite === undefined) throw new Error("no finding to copy");
    const listing = (n: number) => reads("other", n, ["-"], { event: "DescribeSecret", ip: OUTSIDE });
    const { rolls } = watch(9, listing, {
      from: quiet(),
      first: 9,
      also: (_n, events) => [
        { ...found, evidence: events.map((e) => ({ ...cite, ref: e.tid, ahash_at_eval: eventAhash(e) })) },
      ],
    });
    expect(rolls[0]?.aggregates.daily["2026-09-15"]?.principal_net ?? {}).toEqual({});
  });

  describe("with a secret the job is refused each day", () => {
    const job = (n: number) => reads("app", n, six, { ip: OUTSIDE });
    // By the job's own session, so its credential is the one refused.
    const refused = (n: number, secrets: number, own: readonly Raw[]) =>
      reads("app", n, range(50, secrets).map(name), { ip: OUTSIDE, ago: 58 }).map((r, i) => ({
        ...r,
        userIdentity: own[0]?.userIdentity,
        eventID: `28181818-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`,
        errorCode: "AccessDeniedException",
        errorMessage: "refused",
      }));
    const run = (made: (n: number) => Raw[]) => watch(19, made, { from: quiet(), first: 9 });

    it.each([
      ["alone", () => []],
      ["and one refusal", (n: number, own: readonly Raw[]) => refused(n, 1, own)],
      [
        "and one refusal in a batch",
        (n: number) => batch("app", n, [name(50)], { ip: OUTSIDE, refused: [name(50)], ago: 58 }),
      ],
    ])("learns the secrets it reads on the seventh day: %s", (_what, also) => {
      const { boards, rolls } = run((n) => {
        const own = job(n);
        return [...own, ...also(n, own)];
      });
      expect(boards.map(sweeps)).toEqual([...Array(7).fill(["NEW high 6"]), [], [], [], []]);
      expect(taught(rolls[5], 14, six)).toEqual([]);
      expect(taught(rolls[6], 15, six)).toEqual(six);
      for (const [i, roll] of rolls.entries()) {
        expect(taught(roll, 9 + i, [name(50)])).toEqual([]);
        const pairs = Object.values(roll.scoped_history ?? {}).flatMap((s) =>
          Object.values(s.daily).flatMap((d) => Object.keys(d.role_secret_pairs)),
        );
        expect(pairs.filter((k) => k.endsWith(keyed(name(50))))).toEqual([]);
      }
    });

    it("still files refusals in volume, on every day of the habit and after it", () => {
      const { boards, rolls } = run((n) => {
        const own = job(n);
        return [...own, ...refused(n, n === 12 || n === 18 ? 12 : 1, own)];
      });
      const filed = boards.map((b) =>
        b.filter((f) => f.facts.code === "SECRET_READS_REFUSED").map((f) => f.facts.denied),
      );
      expect(filed).toEqual([[], [], [], [12], [], [], [], [], [], [12], []]);
      for (const n of [12, 18]) expect(taught(rolls[n - 9], n, range(50, 12).map(name))).toEqual([]);
      // A day on which the same credential is accused is no day of the habit.
      expect(taught(rolls[6], 15, six)).toEqual([]);
      expect(taught(rolls[7], 16, six)).toEqual(six);
    });

    it("teaches nothing else of a session that was only refused", () => {
      const probe = (n: number) => [
        ...reads("app", n, [name(70)], { ip: "203.0.7.50", session: "probe" }).map((r) => ({
          ...r,
          errorCode: "AccessDeniedException",
          errorMessage: "refused",
        })),
      ];
      const other = (raw: Raw[]) =>
        raw.map((r) => ({
          ...r,
          eventID: `38${String(r.eventID).slice(2)}`,
          eventName: "ListSecrets",
          errorCode: undefined,
        }));
      const { rolls } = watch(
        15,
        (n) => {
          const probed = n === 15 ? probe(n) : [];
          return [...job(n), ...probed, ...other(probed)];
        },
        { from: quiet(), first: 9 },
      );
      expect(taught(rolls[6], 15, six)).toEqual(six);
      const nets = Object.keys(
        rolls[6]?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily["2026-09-21"]?.principal_net ?? {},
      );
      expect(nets).toHaveLength(1);
    });
  });

  it("days a job read on the estate's network do not vouch for another client elsewhere", () => {
    const job = (n: number) => reads("vpcjob", n, six);
    const day = "2026-09-20";
    // Six days past the warm-up, then the same role and secrets on the day that would settle the habit.
    const run = (last: (n: number) => Raw[]) =>
      watch(14, (n) => (n < 14 ? job(n) : last(n)), { from: quiet(), first: 9 - 1 });
    const stolen = run((n) => reads("vpcjob", n, six, { ip: OUTSIDE, agent: "aws-cli/2.17" }));
    expect(sweeps(stolen.boards.at(-1))).toEqual(["NEW high 6"]);
    expect(taught(stolen.rolls.at(-1), 14, six)).toEqual([]);
    const kept = stolen.rolls.at(-1)?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily[day];
    expect(kept?.principal_net).toEqual({});
    expect(kept?.principal_ua).toEqual({});
    // The job itself, on the same day, is a habit.
    expect(taught(run(job).rolls.at(-1), 14, six)).toEqual(six);
  });
});

describe("a job that starts in the first week", () => {
  const nightly = (n: number, o: ReadOpts = {}) => (n < 3 ? [] : reads("nightly", n, range(0, 8).map(name), o));

  it.each([
    ["a role", {}],
    ["a user's key", { user: true }],
  ])(
    "is shown while it is new, learned after three days, and a later theft by the same principal is seen: %s",
    (_who, o) => {
      const { boards } = watch(9, (n) => [
        ...nightly(n, o),
        ...(n === 8 ? reads("nightly", n, range(100, 20).map(name), o) : []),
      ]);
      const day = (n: number) => sweeps(boards[n - 1]);
      for (const n of [3, 4, 5]) expect(day(n), `day ${n}`).toEqual(["LEARNING high 8"]);
      for (const n of [6, 7, 9]) expect(day(n), `day ${n}`).toEqual([]);
      expect(day(8)).toEqual(["NEW high 20"]);
    },
  );

  it("two days are not a habit, and one night read by two scans is one day", () => {
    const twice = watch(9, (n) => ([3, 4, 8].includes(n) ? reads("nightly", n, range(0, 8).map(name)) : []));
    expect(sweeps(twice.boards[7])).toEqual(["NEW high 8"]);
    const night = reads("nightly", 3, range(0, 8).map(name), { ago: 5 });
    const again = watch(5, (n) =>
      n === 3 || n === 4 ? night : n === 5 ? reads("nightly", 5, range(0, 8).map(name)) : [],
    );
    const scope = again.rolls[4]?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily["2026-09-11"];
    expect(Object.keys(scope?.role_secret_pairs ?? {}).filter((k) => k.includes("|waits:"))).toHaveLength(8);
  });

  it("is never learned from a listed address, or as root", () => {
    const tor = watch(12, (n) => nightly(n, { ip: TOR })).boards.map(sweeps);
    expect([tor[5], tor[7], tor[11]]).toEqual([["LEARNING critical 8"], ["NEW critical 8"], ["NEW critical 8"]]);
    const root = watch(9, (n) =>
      nightly(n, { user: true }).map((r) => ({
        ...r,
        userIdentity: {
          type: "Root",
          principalId: ACCOUNT,
          arn: `arn:aws:iam::${ACCOUNT}:root`,
          accountId: ACCOUNT,
          accessKeyId: "ASIAEXAMPLE000000001",
        },
      })),
    );
    expect(sweeps(root.boards[8])).toEqual(["NEW critical 8"]);
  });

  it("is learned from an outside network the principal already works from", () => {
    const { boards } = watch(9, (n) => [
      ...(n === 1 ? reads("nightly", n, [name(900)], { ip: OUTSIDE }) : []),
      ...nightly(n, { ip: OUTSIDE }),
    ]);
    expect(sweeps(boards[4])).toEqual(["LEARNING high 8"]);
    for (const n of [6, 8, 9]) expect(sweeps(boards[n - 1]), `day ${n}`).toEqual([]);
  });

  it.each([
    ["a function outside a VPC, at another address each day", (n: number) => ({ ip: `203.0.${n}.50` })],
    ["a service that shows no address", () => ({ ip: "ecs-tasks.amazonaws.com" })],
  ])("with no network of its own is learned on its seventh day, past the warm-up: %s", (_who, at) => {
    const { boards } = watch(12, (n) => [
      ...nightly(n, at(n)),
      ...(n === 12 ? reads("nightly", n, range(100, 6).map(name), { ...at(n), ago: 300 }) : []),
    ]);
    const day = (n: number) => sweeps(boards[n - 1]);
    for (const n of [3, 4, 5, 6, 7]) expect(day(n), `day ${n}`).toEqual(["LEARNING high 8"]);
    for (const n of [8, 9]) expect(day(n), `day ${n}`).toEqual(["NEW high 8"]);
    for (const n of [10, 11]) expect(day(n), `day ${n}`).toEqual([]);
    // What was learned is those secrets, not the reader.
    expect(day(12)).toEqual(["NEW high 6"]);
  });

  it("with no network of its own is learned past the citations a finding holds, whatever else its role does", () => {
    // Twenty-seven secrets in three sittings of the hour, and a call that names a secret without reading it.
    const { boards } = watch(9, (n) => [
      ...[60, 50, 40].flatMap((ago, i) =>
        reads("sync", n, range(i * 9, 9).map(name), { ip: OUTSIDE, ago, user: true }),
      ),
      ...reads("sync", n, [full(500 + n)], { ip: OUTSIDE, event: "DescribeSecret", listed: true, user: true }),
    ]);
    expect(boards[6]?.map((f) => `${f.facts.code} ${f.evidence.length}`)).toEqual(["SECRET_SWEEP_NEW 25"]);
    expect(boards.slice(7).flatMap(sweeps)).toEqual([]);
  });

  it("with no network of its own is not learned from another client, other secrets or another role of its name", () => {
    const changed: [string, (n: number) => Raw[]][] = [
      ["client", (n) => nightly(n, { ip: OUTSIDE, agent: n % 2 === 0 ? "Boto3/1.34" : "aws-sdk-go/1.44" })],
      ["secrets", (n) => reads("nightly", n, range(n * 10, 8).map(name), { ip: OUTSIDE })],
      [
        "role",
        (n) =>
          nightly(n, { ip: OUTSIDE }).map((r) =>
            n < 8 ? r : JSON.parse(JSON.stringify(r).replaceAll("AROANIGHTLY", "AROAREMADE0")),
          ),
      ],
    ];
    for (const [what, made] of changed) expect(sweeps(watch(11, made).boards[10]), what).toEqual(["NEW high 8"]);
  });

  it("a day another finding accuses the same credential is no day of a habit", () => {
    const accused = watch(10, (n) => nightly(n, { ip: OUTSIDE }), {
      also: (n, events) => (n === 5 ? [accusing(events)] : []),
    });
    expect(sweeps(accused.boards[9])).toEqual(["NEW high 8"]);
  });

  it("is never learned through somebody else's VPC endpoint, whatever address it shows there", () => {
    // The thief's own VPC uses the estate's range, and the role also works from there under its real network.
    for (const endpoint of [THEIRS, { id: THEIRS.id }]) {
      const { boards } = watch(12, (n) => [
        ...reads("nightly", n, [name(900)]),
        ...nightly(n, { ip: OWN, endpoint, session: "stolen" }),
      ]);
      for (const n of [6, 8, 12]) expect(sweeps(boards[n - 1]), `day ${n}`).toHaveLength(1);
      const kept = watch(3, (n) => nightly(n, { endpoint })).rolls[2]?.scoped_history?.[`${ACCOUNT}|${REGION}`];
      expect(Object.keys(kept?.daily["2026-09-09"]?.role_secret_pairs ?? {})).toEqual([NAMES_LEARNED]);
    }
    // Through an endpoint a watched account owns it is the estate's own network.
    const own = watch(9, (n) => nightly(n, { ip: "10.0.4.9", endpoint: MINE }));
    expect(own.boards.slice(5).flatMap(sweeps)).toEqual([]);
  });

  it.each([4, 5, 6])("keeps its progress when the hashing key rotates on day %i", (rotateOn) => {
    const { boards } = watch(9, (n) => nightly(n), { rotateOn });
    expect(boards.slice(0, 5).map(sweeps)).toEqual([[], [], ...Array(3).fill(["LEARNING high 8"])]);
    expect(boards.slice(6).flatMap(sweeps)).toEqual([]);
  });

  it("does not teach what a thief reads with its role, in the same hour or another", () => {
    for (const ago of [60, 600]) {
      const { boards } = watch(9, (n) => [
        ...nightly(n),
        ...([4, 8].includes(n) ? reads("nightly", n, range(50, 6).map(name), { ago, session: "other" }) : []),
      ]);
      expect(sweeps(boards[6]), `${ago} day 7`).toEqual([]);
      expect(sweeps(boards[7]), `${ago} day 8`).toEqual(["NEW high 6"]);
    }
  });

  it("three people on one permission set are not one habit", () => {
    const { boards } = watch(6, (n) =>
      n < 3 ? [] : reads("AWSReservedSSO_Admin_0123456789abcdef", n, range(0, 8).map(name), { sso: `person-${n}` }),
    );
    expect(sweeps(boards[5])).toEqual(["LEARNING high 8"]);
  });

  it("a refused or accused day leaves no mark in the counters a release reads as pairs", () => {
    const { rolls } = watch(3, nightly);
    const day = rolls[2]?.scoped_history?.[`${ACCOUNT}|${REGION}`]?.daily["2026-09-09"];
    const pairs = Object.keys(day?.role_secret_pairs ?? {}).filter((k) => k !== NAMES_LEARNED);
    expect(pairs).toHaveLength(8);
    expect(pairs.every((k) => /^[0-9a-f]{32}\|waits:[0-9a-f]{32}$/.test(k))).toBe(true);
    expect(day?.principal_secret_pairs).toEqual({});
    expect(rolls[2]?.aggregates.daily["2026-09-09"]?.role_secret_pairs).toEqual({});
  });
});
