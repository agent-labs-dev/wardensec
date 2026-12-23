import { describe, expect, it } from "vitest";
import { PASS_THROUGH } from "../../rules/pass-through.js";
import { basisOf, providerTypeOf } from "./provenance.js";

const TITLE = (PASS_THROUGH[0] as (typeof PASS_THROUGH)[number]).title;
const row = (title: string) => ({ rule_id: "V-019", title, state: "OPEN" as const });

describe("a provider alert's type and basis", () => {
  it("reads the type its row names, and none where the type was withheld or not read", () => {
    expect(providerTypeOf(row(`${TITLE} · Recon:EC2/Portscan (abcdEFGH)`))).toBe("Recon:EC2/Portscan");
    expect(providerTypeOf(row(`${TITLE} · unknown (abcdEFGH)`))).toBeNull();
    expect(providerTypeOf(row(TITLE))).toBeNull();
    expect(providerTypeOf({ rule_id: "V-002", title: `${TITLE} · Recon:EC2/Portscan (abcdEFGH)` })).toBeNull();
  });

  it("tags a provider alert as a provider claim, an unread row as inferred and the rest as confirmed", () => {
    expect(basisOf(row(TITLE))).toBe("provider");
    expect(basisOf({ rule_id: "V-002", title: "x", state: "UNOBSERVED" })).toBe("inferred");
    expect(basisOf({ rule_id: "V-002", title: "x", state: "NEW" })).toBe("confirmed");
  });
});
