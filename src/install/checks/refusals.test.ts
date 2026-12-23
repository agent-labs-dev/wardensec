import { describe, expect, it } from "vitest";
import { estate } from "../__fixtures__/estate.js";
import { AwsCallError, type DenyingPolicyType } from "../aws-call.js";
import { runChecklist } from "./index.js";
import type { ReadOnlyAws } from "./types.js";

// Regression: avoid wording Organizations' refusal of a member account as "this page's role may not call
// organizations:ListRoots. Allow it for wardensec-install": a grant that does not exist, to a role that does not exist,
// for a refusal no grant changes. Every row's refusal copy is held here to one rule: whose refusal AWS says it is, is
// whose refusal the row says it is.

function refusing(noAllowIn: DenyingPolicyType | null, deniedBy: DenyingPolicyType | null = null): ReadOnlyAws {
  return {
    call: (service, action) =>
      Promise.reject(
        new AwsCallError(service, action, "AccessDenied", 400, undefined, deniedBy, {
          action: `${service}:${action}`,
          noAllowIn,
        }),
      ),
  };
}

async function everyRow(aws: ReadOnlyAws) {
  const e = estate();
  const rows = await runChecklist(e.deps, { ...e.ctx, aws }, { onlyFinish: false, openDays: 0 }, 5000);
  return rows.map((r) => ({ id: r.id, text: `${r.summary} ${r.fix?.text ?? ""}`, status: r.status }));
}

describe("every row's refusal copy", () => {
  it("never words a service's refusal of the account as a grant to add", async () => {
    const rows = await everyRow(refusing("resource-based policy"));
    const refused = rows.filter((r) => /AccessDenied/.test(r.text));
    // The rows that read AWS at all said so.
    expect(refused.length).toBeGreaterThan(5);
    for (const r of rows) {
      expect(r.text, r.id).not.toMatch(/may not call/);
      expect(r.text, r.id).not.toMatch(/(^|\s)Allow \S+:\S+ for/);
      expect(r.text, r.id).not.toMatch(/Updating the edge stack to this release's template restores/);
    }
    for (const r of refused) expect(r.text, r.id).toContain("no resource-based policy allows");
  });

  it("words an explicit deny by its layer and offers no grant", async () => {
    const rows = await everyRow(refusing(null, "service control policy"));
    const refused = rows.filter((r) => /AccessDenied/.test(r.text));
    expect(refused.length).toBeGreaterThan(5);
    for (const r of refused) {
      expect(r.text, r.id).toContain("explicit deny in a service control policy");
      expect(r.text, r.id).not.toMatch(/(^|\s)Allow \S+:\S+ for/);
    }
  });

  it("still words a missing identity grant as a grant, so the guard above is not just silence", async () => {
    const rows = await everyRow(refusing("identity-based policy"));
    expect(rows.filter((r) => /may not call|Allow \S+:\S+ for/.test(r.text)).length).toBeGreaterThan(5);
  });
});
