import { describe, expect, it } from "vitest";
import { ORG_SCOPE_DISCLOSURE, scopeApprovalNotes } from "./watch-scope.js";

describe("what the approval screen says about the chosen scope", () => {
  it("says an organization install needs a fresh setup to upgrade or to add Defend", () => {
    expect(scopeApprovalNotes({ watch_scope: "organization" })).toEqual([ORG_SCOPE_DISCLOSURE]);
    for (const word of ["cannot be upgraded in place", "Defend", "fresh setup", "this-account"])
      expect(ORG_SCOPE_DISCLOSURE).toContain(word);
  });

  it("says nothing for one account with every Region forwarded", () => {
    expect(scopeApprovalNotes({ watch_scope: "this-account", regional_audit: { opted_out: [] } })).toEqual([]);
  });

  it("names every Region left without live detection", () => {
    expect(
      scopeApprovalNotes({ watch_scope: "this-account", regional_audit: { opted_out: ["eu-west-3", "us-west-2"] } }),
    ).toEqual(["No live detection in eu-west-3, us-west-2: setup deploys no regional forwarding there."]);
  });
});
