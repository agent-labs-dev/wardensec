import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { ACCT, OTHER_ACCT, type Raw, role, user } from "../../rules/clauses/__fixtures__/trail.js";
import { principalPin } from "../../rules/clauses/standing-inventory.js";
import { K1 } from "../../testing/defend-authority.js";
import { INSTALL_ID } from "../../testing/verifier-world.js";
import { verifierWake } from "../main.js";
import { pauseAs } from "../testing/__fixtures__/pause.js";
import { VerifierWorld } from "../testing/__fixtures__/world.js";
import { installationParams, scan } from "./__fixtures__/inventory.js";
import { envelope } from "./__fixtures__/night.js";
import { attachUserPolicy, loginProfile, trailCall } from "./__fixtures__/templates.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const DAY = 86_400_000;
const KEY = "AKIAEXAMPLE000000009";
const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
const grant = "T3-escalation",
  door = "T4-console-door",
  trail = "T6-trail-tamper";
const ledger = (w: VerifierWorld) =>
  w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .map((o) => JSON.parse(o.body.toString("utf8")));

async function exercise(id: string, mode = "act") {
  const hubTrailCase = id === trail && mode !== "rule" && mode !== "member-trail";
  const acct = hubTrailCase ? ACCT : OTHER_ACCT;
  const w = new VerifierWorld(
    hubTrailCase
      ? { targetAccount: ACCT, witness: false, params: installationParams }
      : { held: "account", witness: false, params: installationParams },
  );
  const principal = w.fake.addUser("operator9", { keys: { [KEY]: "Active" } });
  const issuer = mode === "role" ? w.fake.addRole("runner", { id: "AROAEXAMPLE0000000001" }) : null;
  const listed = issuer ?? principal;
  const pin = { arn: listed.arn, unique_id: listed.id };
  const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === id);
  if (!t?.ok) throw Error("no template");
  const before = w.L.hub.length;
  const order = w.L.put(
    "defend.order",
    K1,
    {
      subtype: "managed",
      template: { id, sha256: t.sha256, version: 1, release: "0.3.0-alpha.3" },
      scope: { accounts: [acct], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "listed", roles: issuer ? [pin] : [], users: issuer ? [] : [pin] },
      caps: { per_hour: 6, per_activation: 3, live: 6 },
      class: "critical",
      box_s: 3600,
      undo: "box_end",
      not_before: iso(w.L.t),
      rehearse_until: iso(w.L.t + DAY),
      expires: iso(w.L.t + 20 * DAY),
    },
    { key: w.key, created: w.L.t },
  );
  w.L.wait(3 * DAY);
  if (mode !== "rehearse")
    w.L.put(
      "defend.order_review",
      K1,
      {
        ref: { seq: order.seq, body_sha256: order.body_sha256 },
        report: { would_fire: 0, sha256: "c".repeat(64) },
      },
      { key: w.key },
    );
  for (const record of w.L.hub.slice(before)) {
    w.authority.clock = () => record.lm;
    w.authority.put(record.key, Buffer.from(record.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
  w.L.wait(DAY);
  const at = Math.floor(w.L.t / 1000) * 1000;
  // Past the fresh wait, so a policy still within its delivery lag is judged (and held) in this one wake.
  w.at = at + (mode === "bad-history" || mode === "customer" || mode === "missing-policy" ? 660_000 : 60_000);
  const caller = issuer
    ? role(issuer.name, {}, acct)
    : {
        ...user(principal.name, mode === "console" ? "ASIAEXAMPLE000000009" : KEY, acct),
        principalId: principal.id,
      };
  const policy =
    mode === "missing-policy" || mode === "customer" ? `arn:aws:iam::${acct}:policy/customer` : "AdministratorAccess";
  const detail: Raw = {
    ...(id === grant
      ? attachUserPolicy(caller, "existing", policy)
      : id === door
        ? loginProfile(caller, "UpdateLoginProfile", "existing")
        : mode === "rule"
          ? trailCall(caller, "events", "DisableRule", { name: "wardensec-trail" })
          : trailCall(caller, "cloudtrail", "StopLogging", { name: "audit-trail" })),
    eventTime: iso(at),
    recipientAccountId: acct,
  };
  if (mode === "customer") {
    const create = {
      ...detail,
      eventName: "CreatePolicy",
      eventID: "10000000-0000-4000-8000-000000000001",
      eventTime: iso(at - 60_000),
      requestParameters: {
        policyDocument: JSON.stringify({ Statement: { Effect: "Allow", Action: "*", Resource: "*" } }),
      },
      responseElements: { policy: { arn: policy } },
    };
    w.send(w.env.WD_INTAKE_QUEUE as string, envelope(create));
  }
  if (mode === "fresh") {
    const fresh = w.fake.addUser("existing");
    const creation = {
      ...detail,
      eventName: "CreateUser",
      eventID: "10000000-0000-4000-8000-000000000002",
      eventTime: iso(at - 120_000),
      requestParameters: { userName: fresh.name },
      responseElements: { user: { userName: fresh.name, arn: fresh.arn, userId: fresh.id } },
    };
    w.send(w.env.WD_INTAKE_QUEUE as string, envelope(creation));
    const day = iso(at).slice(0, 10).replaceAll("-", "/");
    const stamp = iso(at).replaceAll("-", "").replaceAll(":", "");
    const path = `wardensec/${INSTALL_ID}/events/${day}/${stamp.slice(9, 11)}/${stamp}-0a0b0c0d-1.ndjson.gz`;
    const lines = [creation, detail].map((r) => `${JSON.stringify({ event: JSON.parse(envelope(r)) })}\n`).join("");
    Object.assign(w.state.put(path, "", { checksum: null }), { body: gzipSync(lines) });
  }
  w.send(w.env.WD_INTAKE_QUEUE as string, envelope(detail));
  await w.intake();
  const coverageChange =
    mode === "incomplete"
      ? {
          coverage: {
            accounts: [ACCT, OTHER_ACCT],
            regions_by_account: { [ACCT]: ["us-east-1"], [OTHER_ACCT]: ["us-east-1"] },
            organization: { role: "member" },
            unwatched: { accounts: [], regions: [{ account: OTHER_ACCT, region: "eu-west-1" }], clusters: [] },
            receipts: [
              { account: ACCT, collector: "iam", region: "global", status: "OK" },
              { account: ACCT, collector: "lambda", region: "us-east-1", status: "OK" },
              { account: OTHER_ACCT, collector: "iam", region: "global", status: "OK" },
              { account: OTHER_ACCT, collector: "lambda", region: "us-east-1", status: "OK" },
            ],
          },
        }
      : {};
  scan(
    w,
    at - (mode === "stale" ? 2 * DAY : 0),
    {
      consumers: mode === "unread" ? [] : [{ pin: principalPin(listed.arn, listed.id), used: mode === "used" }],
      rules: [`arn:aws:events:us-east-1:${acct}:rule/wardensec-trail`],
      jewels: mode === "jewel" ? [acct] : [],
      management: mode === "management" ? acct : "999999999999",
      trails:
        mode === "missing-install"
          ? []
          : [
              {
                arn: `arn:aws:cloudtrail:us-east-1:${acct}:trail/audit-trail`,
                group: `arn:aws:logs:us-east-1:${acct}:log-group:audit:*`,
              },
            ],
    },
    coverageChange,
  );
  const row = {
    eventId: String(detail.eventID),
    eventName: String(detail.eventName),
    eventTime: new Date(at),
    eventSource: "iam.amazonaws.com",
    accessKeyId: String(caller.accessKeyId),
    username: principal.name,
    readOnly: "false",
    resources: [],
    cloudTrailEvent: JSON.stringify(detail),
  };
  const aws = w.aws();
  const wiring = {
    ...w.wiring(),
    aws: () => ({
      ...aws,
      historyTrailAs: () => ({
        lookupEvents: async () => ({ items: mode === "bad-history" ? [] : [row], next: null, date: new Date(w.at) }),
      }),
    }),
  };
  w.send(w.env.WD_ORDER_QUEUE as string, envelope(detail));
  await verifierWake(wiring);
  return { w, principal, listed, wiring };
}

// The grant and door orders judge their caller by its history, and a customer policy by the writes the index
// proves: within one wake neither has settled past its delivery lag, so those matches hold for a person here.
// The trail order judges no history, so the hub's own trail still acts end to end.
describe("signed caller orders through the verifier and its hands", () => {
  it.each([
    [trail, "act"],
    [trail, "rule"],
  ])("%s %s stops the exact listed key and restores it at box end", async (id, mode) => {
    const { w, principal, wiring } = await exercise(id, mode);
    const entries = ledger(w);
    expect(entries.map((e) => e.hold ?? e.kind)).toContain("standing_fired");
    expect(principal.keys.get(KEY)).toBe("Inactive");
    w.at += 3_700_000;
    await verifierWake(wiring);
    expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    expect(principal.keys.get(KEY)).toBe("Active");
  });
  it.each([[trail, "console"]])("%s fences a listed %s and removes only its own fence", async (id, mode) => {
    const { w, listed, wiring } = await exercise(id, mode);
    const entries = ledger(w);
    expect(entries.find((e) => e.kind === "standing_fired")?.firing.plan.items[0].action).toBe("aws.iam.user.fence");
    expect(
      listed.attached.some((a) => a.endsWith(`/Wardensec-Defend-Fence-${INSTALL_ID}`)),
      entries.map((e) => e.kind).join(","),
    ).toBe(true);
    w.at += 3_700_000;
    await verifierWake(wiring);
    expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    expect(listed.attached).toEqual([]);
  });
  it.each(["console", "rule"])(
    "puts back a live %s hold someone undoes under a signed pause, until its end",
    async (mode) => {
      const { w, principal, listed, wiring } = await exercise(trail, mode);
      const from = w.at;
      const at = async (min: number) => {
        w.at = from + min * 60_000;
        await verifierWake(wiring);
      };
      const held = () =>
        mode === "rule"
          ? principal.keys.get(KEY) === "Inactive"
          : listed.attached.some((a) => a.endsWith(`/Wardensec-Defend-Fence-${INSTALL_ID}`));
      expect(held()).toBe(true);
      await at(1);
      await pauseAs(w, "a signed", w.at + 10_000);
      if (mode === "rule") principal.keys.set(KEY, "Active");
      else listed.attached.splice(0);
      expect(held()).toBe(false);
      // The sweep that first sees the hold gone starts the wait for the trail to name who undid it.
      for (const min of [2, 18]) await at(min);
      expect(held()).toBe(true);
      expect(ledger(w).map((e) => e.kind)).toContain("reasserted");
      expect(ledger(w).filter((e) => e.kind === "standing_fired")).toHaveLength(1);
      for (const min of [62, 63]) await at(min);
      expect(held()).toBe(false);
      expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    },
  );

  it.each([grant, door])("%s holds a verified fresh user while its caller's history is unsettled", async (id) => {
    const { w, principal } = await exercise(id, "fresh");
    const target = w.fake.users.get("existing");
    expect(ledger(w).find((e) => e.kind === "held_firing")?.hold).toBe("creator_unknown");
    expect(principal.keys.get(KEY)).toBe("Active");
    expect(target?.attached.some((x) => x.endsWith("/Wardensec-Defend-DenyAll"))).toBe(false);
  });
  it.each([
    [trail, undefined],
    [grant, "creator_unknown"],
    [door, "creator_unknown"],
  ] as [string, string | undefined][])("%s records rehearsal without writing", async (id, hold) => {
    const { w, principal } = await exercise(id, "rehearse");
    expect(ledger(w).find((e) => e.kind === "rehearsal_match")?.hold).toBe(hold);
    expect(ledger(w).map((e) => e.kind)).toContain("rehearsal_match");
    expect(principal.keys.get(KEY)).toBe("Active");
  });
  it.each([
    [grant, "act", "creator_unknown"],
    [door, "act", "creator_unknown"],
    [grant, "role", "creator_unknown"],
    [grant, "customer", "clause_unknown"],
    [grant, "missing-policy", "clause_unknown"],
    [grant, "bad-history", "creator_unknown"],
    [door, "bad-history", "creator_unknown"],
    [trail, "missing-install", "clause_unknown"],
    [trail, "member-trail", "clause_unknown"],
    [door, "used", "creator_unknown"],
    [door, "unread", "creator_unknown"],
    [door, "stale", "inventory_unavailable"],
    [door, "incomplete", "coverage_incomplete"],
    [door, "management", "management_account"],
    [door, "jewel", "crown_jewel_account"],
  ])("%s %s holds", async (id, mode, hold) => {
    const { w, principal } = await exercise(id, mode);
    expect(ledger(w).find((e) => e.kind === "held_firing")?.hold).toBe(hold);
    expect(principal.keys.get(KEY)).toBe("Active");
  });
});
