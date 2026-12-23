import { describe, expect, it } from "vitest";
import { type EventRecord, type KeyedHash, sha256Hex } from "../../model/index.js";
import { ACCOUNT, baseInput, event } from "../__fixtures__/estate.js";
import { FLEET_NET, T_MINUS, warmAggregates } from "../__fixtures__/V-017a.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { V017A } from "./V-017a.js";

// Warden's own read role runs one session per scan pod. Its sessions from a network outside the estate's own egress are
// judged like anyone's: the run holds no keyed record of the install's own egress apart from the estate's, and the
// estate's egress never reaches this clause.

const h = (s: string): KeyedHash => sha256Hex(s).slice(0, 32) as KeyedHash;
const OWN_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`;
const OWN_ROLE_H = h(OWN_ROLE);
// The same name in an account the install does not run in: not in the proven set.
const TWIN_ROLE_H = h("arn:aws:iam::210987654321:role/Wardensec-Hub-ReadOnly");

function sessions(issuer: KeyedHash, prefix: string): EventRecord[] {
  const out: EventRecord[] = [];
  for (let s = 0; s < 4; s++) {
    for (let n = 0; n < 4; n++) {
      out.push(
        event({
          principal_h: h(`${prefix}/eks-wd-pod-${s}`),
          type: "AssumedRole",
          session_issuer_h: issuer,
          ip_h: h(`198.51.100.${10 + s}`),
          net_h: FLEET_NET,
          ip_class: "unknown",
          name: n % 2 === 0 ? "ListRoles" : "GetAccountAuthorizationDetails",
          source: "iam.amazonaws.com",
          read_only: true,
          ua_class: "aws_sdk_js",
          time: T_MINUS(50 - s * 4 - n),
        }),
      );
    }
  }
  return out;
}

function fleets(events: EventRecord[], own: readonly KeyedHash[]) {
  const input = baseInput({
    aggregates: warmAggregates(10),
    events,
    run: { ...baseInput().run, self_principals_h: [...own] },
  });
  return V017A.evaluate(buildRuleCtx(RuleCtxInput.parse(input))).filter((f) => f.facts.code === "SHARED_NETWORK_FLEET");
}

describe("V-017a's fleet on Warden's own read role", () => {
  it("the install's own role's sessions working as a fleet from an outside network are judged at full severity", () => {
    // Stolen credentials of Warden's own role are what a thief would run a fleet with: the role proves nothing.
    const [row] = fleets(sessions(OWN_ROLE_H, "own"), [OWN_ROLE_H]);
    expect(row?.severity.assigned).toBe("high");
    expect(row?.facts).toMatchObject({ principals: 4 });
  });

  it("a role named like Warden's but not in the proven set is a fleet at full severity", () => {
    const [row] = fleets(sessions(TWIN_ROLE_H, "twin"), [OWN_ROLE_H]);
    expect(row?.severity.assigned).toBe("high");
    expect(row?.facts).toMatchObject({ principals: 4 });
  });
});
