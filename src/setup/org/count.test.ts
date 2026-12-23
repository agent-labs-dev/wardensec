import { describe, expect, it } from "vitest";
import { FULL_ACCESS_POLICY_ID, ORG_GUARD_POLICIES, planGuardAttachments, SCP_DIRECT_LIMIT } from "./count.js";

// A15's per-target policy count. An account or OU may have at most five SCPs attached directly. A15 reads each target's
// attached policies (organizations:ListPoliciesForTarget), counts what the org stack would add, including the
// full-access policy every level needs, and refuses a target that would exceed five, naming the policies already there.

const full = { Id: FULL_ACCESS_POLICY_ID, Name: "FullAWSAccess", AwsManaged: true };
const own = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ Id: `p-own0000${i}`, Name: `Payments-Guard-${i}`, AwsManaged: false }));

describe("A15's per-target policy count", () => {
  it("adds the hub's two documents to the hub account and the member copy to each target OU", () => {
    expect(SCP_DIRECT_LIMIT).toBe(5);
    expect(ORG_GUARD_POLICIES).toEqual({
      hub: ["Wardensec-Guard-Hub", "Wardensec-Install-Guard"],
      ou: ["Wardensec-Guard-Member"],
    });
    const plan = planGuardAttachments({
      hub: { id: "000000000000", policies: [full] },
      ous: [{ id: "ou-ab12-cdefghij", policies: [full, ...own(2)] }],
    });
    expect(plan).toEqual({
      ok: true,
      targets: [
        {
          id: "000000000000",
          kind: "account",
          attached: 1,
          adding: ["Wardensec-Guard-Hub", "Wardensec-Install-Guard"],
          total: 3,
        },
        { id: "ou-ab12-cdefghij", kind: "ou", attached: 3, adding: ["Wardensec-Guard-Member"], total: 4 },
      ],
    });
  });

  it("counts the full-access policy a level is missing as one more it needs", () => {
    const plan = planGuardAttachments({
      hub: { id: "000000000000", policies: own(2) },
      ous: [],
    });
    expect(plan.ok).toBe(true);
    if (plan.ok)
      expect(plan.targets[0]).toMatchObject({
        adding: ["FullAWSAccess", "Wardensec-Guard-Hub", "Wardensec-Install-Guard"],
        total: 5,
      });
  });

  it("refuses a target that would exceed five, naming the policies already there", () => {
    const plan = planGuardAttachments({
      hub: { id: "000000000000", policies: [full, ...own(2)] },
      ous: [
        { id: "ou-ab12-aaaaaaaa", policies: [full, ...own(3)] },
        { id: "ou-ab12-bbbbbbbb", policies: [full, ...own(4)] },
      ],
    });
    expect(plan).toEqual({
      ok: false,
      refused: [
        {
          id: "ou-ab12-bbbbbbbb",
          kind: "ou",
          attached: ["FullAWSAccess", "Payments-Guard-0", "Payments-Guard-1", "Payments-Guard-2", "Payments-Guard-3"],
          adding: ["Wardensec-Guard-Member"],
          total: 6,
        },
      ],
    });
  });

  it("does not count a Warden document twice when the stack is run again", () => {
    const hubDocs = [
      { Id: "p-wd000001", Name: "Wardensec-Guard-Hub", AwsManaged: false },
      { Id: "p-wd000002", Name: "Wardensec-Install-Guard", AwsManaged: false },
    ];
    const plan = planGuardAttachments({
      hub: { id: "000000000000", policies: [full, ...own(2), ...hubDocs] },
      ous: [],
    });
    expect(plan).toEqual({
      ok: true,
      targets: [{ id: "000000000000", kind: "account", attached: 5, adding: [], total: 5 }],
    });
  });

  it("counts each attached policy once", () => {
    const plan = planGuardAttachments({
      hub: { id: "000000000000", policies: [full, full, ...own(1)] },
      ous: [],
    });
    expect(plan.ok && plan.targets[0]?.total).toBe(4);
  });

  it("refuses a malformed read rather than guessing a count", () => {
    expect(() =>
      planGuardAttachments({ hub: { id: "000000000000", policies: [{ Name: "x" } as never] }, ous: [] }),
    ).toThrow(/policy id/);
    expect(() => planGuardAttachments({ hub: { id: "12", policies: [] }, ous: [] })).toThrow(/account id/);
    expect(() =>
      planGuardAttachments({ hub: { id: "000000000000", policies: [] }, ous: [{ id: "r-ab12", policies: [] }] }),
    ).toThrow(/OU id/);
  });
});
