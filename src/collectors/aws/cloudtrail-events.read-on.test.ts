import { createHash } from "node:crypto";
import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LOOKUP_SECONDS_DEFAULT } from "../../model/config.js";
import { GLOBAL_REGION, type KeyedHash } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { V043 } from "../../rules/core/V-043.js";
import { V045 } from "../../rules/core/V-045.js";
import { eventsReadFields } from "../../run/collect.js";
import { ruleInputs } from "../../run/rule-input.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { ACCOUNT, accessDenied, makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  DEFAULT_PAGES_PER_EVENT_NAME,
  LOOKUP_PAGE_SIZE,
  RECON_PAGES_PER_NAME,
  RECON_READ_SECONDS,
} from "./cloudtrail-events.js";
import type { TrailEvent } from "./trail-event.js";
import { ApiCallBudget } from "./types.js";

// A name past its page cap has had its first share; once every name has had its own and the write sample has ended,
// the read goes on from where the cap stopped it, a share at a time and in turn, while the scope's time and calls
// last. A healthy install's busy day then reads whole: the home region of a live install read 22,894 events, two
// read-only names past their caps (an IAM listing and AssumeRole, filled by an administrator's own reads), with 20,240
// calls and 444 seconds left. A flood past the budget still stops where the budget does, and names itself there.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const START = Date.parse(NOW);
const keyed = (v: string): KeyedHash => createHash("md5").update(`k:${v}`).digest("hex");

type Row = ReturnType<typeof lookupRow>;
// Rows made as they are paged, so a flood of any size costs only the pages read.
interface Rows {
  length: number;
  slice(from: number, to: number): Row[];
}

const network: Partial<TrailEvent> = {
  eventSource: "ec2.amazonaws.com",
  readOnly: false,
  userIdentity: {
    type: "AssumedRole",
    accountId: ACCOUNT,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/cluster-vpc-cni/node-1`,
    sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/cluster-vpc-cni` } },
  },
};
const ADMIN = `arn:aws:sts::${ACCOUNT}:assumed-role/admin/console`;
const admin: Partial<TrailEvent> = {
  readOnly: true,
  userIdentity: {
    type: "AssumedRole",
    accountId: ACCOUNT,
    arn: ADMIN,
    sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/admin` } },
  },
};

let base = 0;
// `count` rows of `name` over the day before the window's end, newest first, by `who`.
function stream(name: string, count: number, who: Partial<TrailEvent>): Rows {
  const first = base;
  base += count;
  const end = START - 20 * 60_000;
  const step = (24 * 3_600_000) / Math.max(count, 1);
  const readOnly = who.readOnly === true;
  return {
    length: count,
    slice: (from, to) =>
      Array.from({ length: Math.max(0, Math.min(to, count) - from) }, (_, k) => {
        const i = from + k;
        const id = `${String(first + i + 1).padStart(8, "0")}-0000-4000-8000-000000000000`;
        const r = lookupRow(id, name, new Date(end - Math.floor(i * step)).toISOString(), who);
        return { ...r, ReadOnly: readOnly ? "true" : "false" };
      }),
  };
}

function answer(table: Map<string, Rows>) {
  return (input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const all = table.get(`${a?.AttributeKey}=${a?.AttributeValue}`);
    if (all === undefined) return { Events: [] };
    const page = Number(input.NextToken ?? "0");
    const next = (page + 1) * LOOKUP_PAGE_SIZE < all.length;
    return {
      Events: all.slice(page * LOOKUP_PAGE_SIZE, (page + 1) * LOOKUP_PAGE_SIZE),
      ...(next ? { NextToken: String(page + 1) } : {}),
    };
  };
}

interface Day {
  writes: number;
  named: Record<string, number>;
}

function table(day: Day): Map<string, Rows> {
  const t = new Map<string, Rows>();
  t.set("ReadOnly=false", stream("CreateNetworkInterface", day.writes, network));
  for (const [name, count] of Object.entries(day.named)) t.set(`EventName=${name}`, stream(name, count, admin));
  return t;
}

interface Budget {
  // The scope's deadline (the collection step's), and the step's own end a minute before it.
  deadline: number;
  calls: number;
  idle?: boolean;
  reserve?: number;
}

// A call refused: by its lookup key and the page it asks for.
type Refuse = (key: string, page: number) => Error | undefined;

async function read(day: Day, budget: Budget, refuse?: Refuse) {
  const answers = answer(table(day));
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const refused = refuse?.(`${a?.AttributeKey}=${a?.AttributeValue}`, Number(input.NextToken ?? "0"));
    if (refused !== undefined) throw refused;
    return answers(input);
  });
  const clock = new FakeClock(START);
  const { ctx, sink } = makeCtx({
    region: GLOBAL_REGION,
    clock,
    budget: { deadline_ms: budget.deadline, api_calls: new ApiCallBudget(budget.calls) },
  });
  const r = await collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
    lookup_seconds_per_scope: LOOKUP_SECONDS_DEFAULT,
    now: NOW,
    sample_overrun: {
      until_ms: budget.deadline - 60_000,
      idle: () => budget.idle ?? true,
      reserve: () => budget.reserve ?? 0,
    },
  });
  return { r, clock, calls: ctx.budget.api_calls };
}

const coverageOf = (r: Awaited<ReturnType<typeof collectCloudTrailEvents>>) => ({
  families: r.families.map((f) => f.coverage),
});
const nameOf = (r: Awaited<ReturnType<typeof collectCloudTrailEvents>>, name: string) =>
  r.families.flatMap((f) => f.coverage.names).find((n) => n.name === name);

// The recorded day: a cluster's writes, 1,200 AssumeRole calls and 1,500 role-policy listings by an administrator. A
// read that stops at the caps ends PARTIAL there with the live read's figures: 22,894 events, two names capped, 20,240
// calls and 444 seconds left.
const RECORDED: Day = { writes: 22_194, named: { AssumeRole: 1_200, ListRolePolicies: 1_500 } };
const RECORDED_END = START + 337_000;
const RECORDED_BUDGET: Budget = { deadline: RECORDED_END + 444_000, calls: 20_240 + 676 };

describe("cloudtrail-events: a name past its page cap reads on while the budget lasts", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("the recorded day, two read-only names past their caps with calls and time left, reads COMPLETE", async () => {
    const { r } = await read(RECORDED, RECORDED_BUDGET);
    const fields = eventsReadFields(r);
    expect(fields).toMatchObject({ status: "OK", events: 24_894, names_capped: 0, names_unread: 0 });
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    expect(r.receipt.reached_from).toBeUndefined();
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1_200 });
    expect(nameOf(r, "ListRolePolicies")).toMatchObject({ exhausted: true, rows: 1_500 });
    // Read whole, the names are no flood.
    expect(r.pressure.flooded).toEqual([]);
    // The rules that read those names see them whole.
    const inputs = ruleInputs([V043, V045], [], [coverageOf(r)]);
    expect(inputs.get("V-043")).toMatchObject({ names_capped: 0 });
    expect(inputs.get("V-045")).toMatchObject({ names_capped: 0 });
    expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
  }, 60_000);

  it("each name has its first share before any reads on: a flood ahead of another in order never starves it", async () => {
    // The identity listing is read first and floods past anything the budget reads; AssumeRole, read later, has
    // 1,500 rows. Reading on in turn reads AssumeRole whole while the listing stays at its cap and names itself.
    const { r, clock } = await read(
      { writes: 1_000, named: { ListRolePolicies: 400_000, AssumeRole: 1_500 } },
      { deadline: START + 9 * 60_000, calls: 25_000 },
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1_500 });
    const flooded = nameOf(r, "ListRolePolicies");
    expect(flooded).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(flooded?.pages).toBeGreaterThan(RECON_PAGES_PER_NAME);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    // Newest first: the receipt names where the flooded name's read reached, older than its first share's end.
    const reached = Date.parse(String(r.receipt.reached_from));
    const firstShare = START - 20 * 60_000 - (RECON_PAGES_PER_NAME * LOOKUP_PAGE_SIZE * 24 * 3_600_000) / 400_000;
    expect(reached).toBeGreaterThan(Date.parse(r.window.from));
    expect(reached).toBeLessThan(firstShare);
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "iam_recon",
        top_name: "ListRolePolicies",
        top_principal_h: keyed(ADMIN),
        top_principal_rows: RECON_PAGES_PER_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
    // The rules see the capped name as capped.
    expect(ruleInputs([V043], [], [coverageOf(r)]).get("V-043")).toMatchObject({ names_capped: 1 });
    // The wall: reading on ends by the step's own end, a minute before its deadline, with at most one call's wait.
    expect(clock.now()).toBeLessThanOrEqual(START + 8 * 60_000 + 1_000);
  }, 120_000);

  it("when another read waits for a slot, reading on ends with the scope's own seconds", async () => {
    const flood: Day = { writes: 1_000, named: { AssumeRole: 400_000 } };
    const { r, clock } = await read(flood, { deadline: START + 9 * 60_000, calls: 25_000, idle: false });
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(nameOf(r, "AssumeRole")?.pages).toBeGreaterThan(DEFAULT_PAGES_PER_EVENT_NAME);
    // The scope's seconds start after the identity listings' own.
    expect(clock.now()).toBeLessThanOrEqual(START + (RECON_READ_SECONDS + LOOKUP_SECONDS_DEFAULT) * 1_000 + 1_000);
    const { r: idle } = await read(flood, { deadline: START + 9 * 60_000, calls: 25_000 });
    expect(nameOf(idle, "AssumeRole")?.pages).toBeGreaterThan(nameOf(r, "AssumeRole")?.pages ?? 0);
  }, 120_000);

  it("reading on never takes the calls the account's other events reads need", async () => {
    const reserve = 16 * 706;
    const { r, calls } = await read(
      { writes: 1_000, named: { AssumeRole: 400_000 } },
      { deadline: START + 9 * 60_000, calls: reserve + 900, reserve },
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    expect(calls.remaining).toBeGreaterThanOrEqual(reserve);
  }, 120_000);

  const refused = Object.assign(new Error("bad request"), {
    name: "ValidationException",
    $fault: "client",
    $metadata: { httpStatusCode: 400 },
  });
  const STEP = { deadline: START + 9 * 60_000, calls: 25_000 };
  // The identity listing floods and is read first; AssumeRole, read later, has 1,500 rows.
  const TWO: Day = { writes: 1_000, named: { ListRolePolicies: 400_000, AssumeRole: 1_500 } };
  const pastShare = (name: string) => (key: string, page: number) =>
    key === `EventName=${name}` && page >= RECON_PAGES_PER_NAME;

  it("a name whose read on fails stops alone: the others read on", async () => {
    const { r } = await read(TWO, STEP, (key, page) =>
      pastShare("ListRolePolicies")(key, page) ? refused : undefined,
    );
    expect(nameOf(r, "ListRolePolicies")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1_500 });
  }, 60_000);

  it("a denial while reading on ends it for every name, each at its cap", async () => {
    const { r } = await read(TWO, STEP, (key, page) =>
      pastShare("ListRolePolicies")(key, page) ? accessDenied() : undefined,
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({
      exhausted: false,
      stop: "PageBudget",
      pages: DEFAULT_PAGES_PER_EVENT_NAME,
    });
    expect(r.receipt.status).toBe("PARTIAL");
  }, 60_000);

  it("a scope a denial ended reads nothing on", async () => {
    const { r } = await read({ writes: 1_000, named: { AssumeRole: 1_500 } }, STEP, (key) =>
      key === "ReadOnly=false" ? accessDenied() : undefined,
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({
      exhausted: false,
      stop: "PageBudget",
      pages: DEFAULT_PAGES_PER_EVENT_NAME,
    });
  }, 60_000);
});
