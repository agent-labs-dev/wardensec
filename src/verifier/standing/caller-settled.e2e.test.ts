import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { ACCT, OTHER_ACCT, type Raw, role, user } from "../../rules/clauses/__fixtures__/trail.js";
import { principalPin } from "../../rules/clauses/standing-inventory.js";
import { K1 } from "../../testing/defend-authority.js";
import { INSTALL_ID } from "../../testing/verifier-world.js";
import { verifierWake } from "../main.js";
import { VerifierWorld } from "../testing/__fixtures__/world.js";
import { installationParams, scan } from "./__fixtures__/inventory.js";
import { envelope } from "./__fixtures__/night.js";
import { attachUserPolicy, loginProfile } from "./__fixtures__/templates.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Evaluate the real caller-history reader on a settled clock (31 minutes past the sweep clock) so the
// downstream act, role fence, fresh-user quarantine, timed undo, workload-consumer and inventory-hold paths
// remain regression-tested end to end under the 30-minute settling rule.
const SETTLE_OFFSET_MS = 31 * 60_000;
vi.mock("../ports.js", async (orig) => {
  const mod = await orig<typeof import("../ports.js")>();
  return {
    ...mod,
    callerHistoryReader: (
      env: Parameters<typeof mod.callerHistoryReader>[0],
      aws: Parameters<typeof mod.callerHistoryReader>[1],
      now: Parameters<typeof mod.callerHistoryReader>[2],
      wait?: Parameters<typeof mod.callerHistoryReader>[3],
    ) => mod.callerHistoryReader(env, aws, () => now() + SETTLE_OFFSET_MS, wait),
  };
});

const DAY = 86_400_000;
const KEY = "AKIAEXAMPLE000000009";
const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
const grant = "T3-escalation",
  door = "T4-console-door";
const ledger = (w: VerifierWorld) =>
  w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .map((o) => JSON.parse(o.body.toString("utf8")));

async function exerciseSettled(id: string, mode = "act") {
  const w = new VerifierWorld({ held: "account", witness: false, params: installationParams });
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
      scope: { accounts: [OTHER_ACCT], regions: ["us-east-1"] },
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
  w.at = at + (mode === "bad-history" ? 660_000 : 60_000);
  const caller = issuer
    ? role(issuer.name, {}, OTHER_ACCT)
    : {
        ...user(principal.name, KEY, OTHER_ACCT),
        principalId: principal.id,
      };
  const detail: Raw = {
    ...(id === grant
      ? attachUserPolicy(caller, "existing", "AdministratorAccess")
      : loginProfile(caller, "UpdateLoginProfile", "existing")),
    eventTime: iso(at),
    recipientAccountId: OTHER_ACCT,
  };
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
            unwatched: { accounts: [], regions: [], clusters: [] },
            receipts: [
              { account: ACCT, collector: "iam", region: "global", status: "OK" },
              { account: ACCT, collector: "lambda", region: "us-east-1", status: "OK" },
              { account: OTHER_ACCT, collector: "iam", region: "global", status: "OK" },
              { account: OTHER_ACCT, collector: "lambda", region: "us-east-1", status: "OK" },
              { account: OTHER_ACCT, collector: "ec2", region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
            ],
          },
        }
      : {};
  scan(
    w,
    at,
    {
      consumers: mode === "unread" ? [] : [{ pin: principalPin(listed.arn, listed.id), used: mode === "used" }],
      rules: [`arn:aws:events:us-east-1:${OTHER_ACCT}:rule/wardensec-trail`],
      jewels: [],
      management: "999999999999",
      trails: [],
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
        lookupEvents: async () => ({
          items: mode === "bad-history" ? [] : [row],
          next: null,
          date: new Date(w.at + SETTLE_OFFSET_MS),
        }),
      }),
    }),
  };
  w.send(w.env.WD_ORDER_QUEUE as string, envelope(detail));
  await verifierWake(wiring);
  return { w, principal, listed, wiring };
}

describe("settled caller history through the verifier and its hands", () => {
  it.each([grant, door])("%s deactivates the exact listed key and restores it at box end", async (id) => {
    const { w, principal, wiring } = await exerciseSettled(id, "act");
    expect(ledger(w).map((e) => e.hold ?? e.kind)).toContain("standing_fired");
    expect(principal.keys.get(KEY)).toBe("Inactive");
    w.at += 3_700_000;
    await verifierWake(wiring);
    expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    expect(principal.keys.get(KEY)).toBe("Active");
  });

  it("fences a listed role on escalation and removes only its own fence at box end", async () => {
    const { w, listed, wiring } = await exerciseSettled(grant, "role");
    expect(ledger(w).find((e) => e.kind === "standing_fired")?.firing.plan.items[0].action).toBe("aws.iam.role.fence");
    expect(listed.attached.some((a) => a.endsWith(`/Wardensec-Defend-Fence-${INSTALL_ID}`))).toBe(true);
    w.at += 3_700_000;
    await verifierWake(wiring);
    expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    expect(listed.attached).toEqual([]);
  });

  it.each([grant, door])("%s quarantines a verified fresh user and unquarantines it at box end", async (id) => {
    const { w, principal, wiring } = await exerciseSettled(id, "fresh");
    const target = w.fake.users.get("existing");
    expect(ledger(w).find((e) => e.kind === "standing_fired")?.firing.plan.items[0].action).toBe(
      "aws.iam.user.quarantine",
    );
    expect(principal.keys.get(KEY)).toBe("Active");
    expect(target?.attached.some((x) => x.endsWith("/Wardensec-Defend-DenyAll"))).toBe(true);
    w.at += 3_700_000;
    await verifierWake(wiring);
    expect(ledger(w).map((e) => e.kind)).toContain("reverted");
    expect(target?.attached.some((x) => x.endsWith("/Wardensec-Defend-DenyAll"))).toBe(false);
  });

  it.each([
    [door, "used", "target_used"],
    [door, "unread", "inventory_unavailable"],
    [door, "incomplete", "coverage_incomplete"],
    [grant, "bad-history", "creator_unknown"],
    [door, "bad-history", "creator_unknown"],
  ])("%s %s holds with %s", async (id, mode, hold) => {
    const { w, principal } = await exerciseSettled(id, mode);
    expect(ledger(w).find((e) => e.kind === "held_firing")?.hold).toBe(hold);
    expect(principal.keys.get(KEY)).toBe("Active");
  });
});
