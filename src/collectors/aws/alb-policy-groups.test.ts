import { describe, expect, it } from "vitest";
import { documentedAlbOffer, loadAlbPolicyTable } from "../../pq/alb-policy-groups.js";
import { classifyEvidence } from "../../pq/classify.js";
import published from "./alb-policy-groups.json" with { type: "json" };

const policy = "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07";
const stamp = "2026-12-05T00:00:00Z";

describe("the published ALB policy table", () => {
  it("joins by exact name only, including case and suffix", () => {
    const protocols = ["TLSv1.3"];
    expect(documentedAlbOffer(policy, protocols, stamp)?.groups).toEqual(published.policies[policy]);
    for (const name of [policy.replace("INTEROP1", "INTEROQ1"), policy.toLowerCase(), `${policy}-custom`]) {
      expect(documentedAlbOffer(name, protocols, stamp)).toBeUndefined();
    }
  });

  it("never marks the published target plus classical fallback policy target-only", () => {
    const documented = documentedAlbOffer(policy, ["TLSv1.3"], stamp);
    expect(documented).toBeDefined();
    const result = classifyEvidence({ use: "key-establishment", configured: documented?.configured });
    expect(result.configured).toMatchObject({ fallback: "present", targetOnly: false });
    expect(result.configured.choices.map(({ match }) => match)).toEqual(["target", "interim"]);
    expect(result.observed.status).toBe("unknown");
  });

  it.each(["version", "sourceUrl", "dateRead", "sha256"] as const)("refuses a table with no %s", (key) => {
    const incomplete = { ...published };
    Reflect.deleteProperty(incomplete, key);
    expect(() => loadAlbPolicyTable(incomplete)).toThrow();
  });
});
