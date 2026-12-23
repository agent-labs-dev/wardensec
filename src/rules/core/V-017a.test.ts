import { describe, expect, it } from "vitest";
import { type RollOutput, rollAggregates } from "../../diff/aggregates.js";
import { KEY_ID } from "../../model/__fixtures__/samples.js";
import { regionalInput as baseInput, event, KEY_H2, NOW, PRINCIPAL_H, receipt } from "../__fixtures__/estate.js";
import {
  ALICE_H,
  ALICE_KEY,
  CI_ROLE_H,
  fleetEstate,
  foreignAndOffHostEstate,
  NEW_IP,
  NEW_NET,
  newNetworkEstate,
  OFFICE_NET,
  warmAggregates,
} from "../__fixtures__/V-017a.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { DENIED_MEMBERSHIP_UNREAD, TITLES, V017A } from "./V-017a.js";

function run(input: ReturnType<typeof baseInput>) {
  return V017A.evaluate(buildRuleCtx(RuleCtxInput.parse(input)));
}

describe("regional network history from the daily roll", () => {
  function newNetwork(type: "AssumedRole" | "FederatedUser", name: string, source: string) {
    let roll: RollOutput | undefined;
    for (let i = 8; i > 0; i--) {
      const date = new Date(Date.parse(NOW) - i * 86_400_000).toISOString().slice(0, 10);
      const read = { time: `${date}T02:00:00Z`, name: "ListBuckets", source: "s3.amazonaws.com", read_only: true };
      roll = rollAggregates({
        previous: roll?.aggregates ?? null,
        previousHistory: roll?.scoped_history,
        date,
        fingerprintKeyId: KEY_ID,
        receipts: [receipt("cloudtrail-events")],
        events: [
          event({ ...read, principal_h: ALICE_H, access_key_h: ALICE_KEY, net_h: OFFICE_NET }),
          event({
            ...read,
            type,
            principal_h: type === "AssumedRole" ? CI_ROLE_H : PRINCIPAL_H,
            session_issuer_h: type === "AssumedRole" ? PRINCIPAL_H : ALICE_H,
            access_key_h: KEY_H2,
            ip_h: NEW_IP,
            net_h: NEW_NET,
            ip_class: "unknown",
          }),
        ],
      });
    }
    if (!roll?.scoped_history) throw new Error("missing regional history");
    const call = event({
      name,
      source,
      principal_h: ALICE_H,
      access_key_h: ALICE_KEY,
      ip_h: NEW_IP,
      net_h: NEW_NET,
      ip_class: "unknown",
      mfa: false,
      read_only: false,
    });
    return run(baseInput({ aggregates: roll.aggregates, scoped_history: roll.scoped_history, events: [call] })).filter(
      (f) => f.facts.code === "PRINCIPAL_NEW_NETWORK",
    );
  }

  it.each([
    ["AssumedRole", "CreateAccessKey", "iam.amazonaws.com", "critical"],
    ["AssumedRole", "PutObject", "s3.amazonaws.com", "high"],
    ["FederatedUser", "CreateAccessKey", "iam.amazonaws.com", "critical"],
  ] as const)("counts one %s on a network and preserves the user's %s severity", (type, name, source, severity) => {
    expect(newNetwork(type, name, source)).toMatchObject([
      {
        facts: { principal_h: ALICE_H, net_shared_by: 1, baseline_days: 8, learning: false },
        severity: { floor: severity, assigned: severity },
      },
    ]);
  });
});

describe("V-017a on the MFA step", () => {
  it("keeps denied network attempts without raising severity for completed changes", () => {
    const estate = newNetworkEstate();
    const events = (estate.events ?? []).map((e) => ({ ...e, error_code: "AccessDenied" }));
    const row = run(baseInput({ ...estate, events })).find((f) => f.facts.code === "PRINCIPAL_NEW_NETWORK");
    expect(row).toMatchObject({
      facts: { writes: 0, identity_writes: 0, events: 3 },
      severity: { assigned: "medium" },
    });
  });

  it.each([
    ["SHARED_NETWORK_FLEET", fleetEstate()],
    ["INSTANCE_CREDS_OFF_HOST", foreignAndOffHostEstate()],
  ] as const)("keeps %s attempts separate from completed writes", (code, estate) => {
    const events = (estate.events ?? []).map((e) => ({ ...e, error_code: "AccessDenied" }));
    const row = run(baseInput({ ...estate, events })).find((f) => f.facts.code === code);
    expect(row?.facts.writes).toBe(0);
    if (code === "SHARED_NETWORK_FLEET") expect(row?.facts.identity_writes).toBe(0);
    else expect(row?.severity.floor).toBe("high");
  });

  it("the MFA step (sts:GetSessionToken) counts as neither a write nor proof of a factor", () => {
    // Alice's read, her IAM write and her MFA step from one new network: one row, one write, judged without MFA.
    const [row] = run(baseInput({ ...newNetworkEstate() })).filter((f) => f.facts.code === "PRINCIPAL_NEW_NETWORK");
    expect(row?.facts).toMatchObject({ writes: 1, identity_writes: 1, mfa: false, events: 3 });

    // The MFA step alone from the new network: no write, and not a factor either.
    const alone = run(
      baseInput({
        aggregates: warmAggregates(10),
        events: [
          event({
            principal_h: ALICE_H,
            ip_h: NEW_IP,
            net_h: NEW_NET,
            ip_class: "unknown",
            name: "GetSessionToken",
            source: "sts.amazonaws.com",
            read_only: false,
            time: "2026-09-08T04:00:00Z",
          }),
        ],
      }),
    ).filter((f) => f.facts.code === "PRINCIPAL_NEW_NETWORK");
    expect(alone).toHaveLength(1);
    expect(alone[0]?.facts).toMatchObject({ writes: 0, identity_writes: 0, mfa: false });
    expect(alone[0]?.severity.assigned).toBe("medium");
  });
});

describe("V-017a on refusals from an account whose membership is unread", () => {
  it("reports them under their own title, never as outside the organization and never dropped", () => {
    const denied = (unknown: boolean, n: number) =>
      [0, 1, 2].map((i) => {
        const e = event({
          principal_account: "444455556666",
          in_org: false,
          name: ["CreateUser", "AttachRolePolicy", "PutRolePolicy"][i] as string,
          error_code: "AccessDenied",
          time: `2026-09-08T04:0${n + i}:00Z`,
        });
        return unknown ? { ...e, principal: { ...e.principal, org_membership_unknown: true as const } } : e;
      });
    const unread = run(baseInput({ events: denied(true, 0) })).filter((f) => f.facts.code === "DENIED_OUT_OF_ORG");
    expect(unread).toHaveLength(1);
    expect(unread[0]).toMatchObject({
      title: DENIED_MEMBERSHIP_UNREAD,
      coverage_note: "organization membership unverified (collector orgs)",
    });
    const outside = run(baseInput({ events: denied(false, 0) })).filter((f) => f.facts.code === "DENIED_OUT_OF_ORG");
    expect(outside[0]?.title).toBe(TITLES.DENIED_OUT_OF_ORG);
    expect(outside[0]?.severity.floor).toBe(unread[0]?.severity.floor);
  });
});
