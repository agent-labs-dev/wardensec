import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { copyFor } from "../../render/templates.js";
import { ACCOUNT, baseInput, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { secretRecord } from "../__fixtures__/V-040.js";
import { v100Receipts } from "../__fixtures__/V-100.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V040 } from "./V-040.js";
import { TITLES, V100 } from "./V-100.js";

type Read = boolean | "partial" | "one_region_failed" | "one_region_unread";

function run(evidence: EvidenceRecord[], read: Read = true): Finding[] {
  // Secrets Manager is read per Region: the account is planned in two.
  const regional: Record<Exclude<Read, boolean | "partial">, ReturnType<typeof receipt>[]> = {
    one_region_failed: [
      receipt("secretsmanager", { region: REGION }),
      receipt("secretsmanager", { region: REGION2, status: "FAILED", reason: "AccessDenied" }),
    ],
    one_region_unread: [receipt("secretsmanager", { region: REGION })],
  };
  const secrets =
    read === "one_region_failed" || read === "one_region_unread"
      ? regional[read]
      : [
          receipt(
            "secretsmanager",
            read === "partial"
              ? { status: "PARTIAL", reason: "Throttled" }
              : read
                ? {}
                : { status: "FAILED", reason: "AccessDenied" },
          ),
        ];
  const receipts = [...v100Receipts(), ...secrets];
  const regions =
    read === "one_region_failed" || read === "one_region_unread" ? { [ACCOUNT]: [REGION, REGION2] } : undefined;
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({ evidence, receipts, ...(regions === undefined ? {} : { regions_by_account: regions }) }),
    ),
  );
  const out = runEngine([V100, V040], ctx, "detect");
  expect(out.errors).toEqual([]);
  return out.findings;
}

const DAY = 86_400_000;
const hygiene = (fs: readonly Finding[]) => fs.filter((f) => f.title === TITLES.SECRETS_UNROTATED);

describe("V-100 secret rotation hygiene", () => {
  it("reports a database password never rotated in a year at low, once, while V-040 keeps the token at its grade", () => {
    const db = secretRecord("prod/db-password", { changedDaysAgo: 400 });
    const token = secretRecord("prod/api-token", { tokenNamed: true, changedDaysAgo: 400 });
    const fs = run([db, token]);
    const [one, ...more] = hygiene(fs);
    expect(more).toEqual([]);
    expect(one?.severity.assigned).toBe("low");
    expect(one?.facts).toMatchObject({ check: "secret_rotation", secrets: 1, oldest_days: 400 });
    expect(one?.resources.map((r) => r.handle)).toEqual([db.resource.handle]);
    expect(one?.evidence.map((e) => e.ref)).toEqual([db.eid]);
    const v040 = fs.filter((f) => f.rule_id === "V-040");
    expect(v040.map((f) => f.facts.check)).toEqual(["secret_token_unrotated"]);
    expect(v040[0]?.resources.map((r) => r.handle)).toEqual([token.resource.handle]);
    expect(v040[0]?.severity.assigned).not.toBe("low");
  });

  it("counts every such secret of the account in the one finding", () => {
    const fs = hygiene(
      run([
        secretRecord("a/signing-key", { changedDaysAgo: 366 }),
        secretRecord("b/db-password", { changedDaysAgo: 800 }),
      ]),
    );
    expect(fs).toHaveLength(1);
    expect(fs[0]?.facts).toMatchObject({ secrets: 2, oldest_days: 800 });
  });

  it("stays silent for a recent change, rotation on, a managed or replica secret, an unknown age or an unread store", () => {
    expect(hygiene(run([secretRecord("recent", { changedDaysAgo: 100 })]))).toEqual([]);
    expect(hygiene(run([secretRecord("rotated", { rotation: true, changedDaysAgo: 400 })]))).toEqual([]);
    expect(hygiene(run([secretRecord("managed", { serviceManaged: true, changedDaysAgo: 400 })]))).toEqual([]);
    expect(hygiene(run([secretRecord("replica", { replica: true, changedDaysAgo: 400 })]))).toEqual([]);
    expect(hygiene(run([secretRecord("ageless")]))).toEqual([]);
    expect(hygiene(run([secretRecord("unread", { changedDaysAgo: 400 })], false))).toEqual([]);
  });

  const dated = (name: string, changed: number, rotated?: number) => {
    const r = secretRecord(name, { changedDaysAgo: changed });
    if (rotated === undefined) return r;
    const at = new Date(Date.parse(String(r.volatile.LastChangedDate)) + (changed - rotated) * DAY);
    return { ...r, volatile: { ...r.volatile, LastRotatedDate: at.toISOString() } };
  };

  it("needs more than 365 days without a rotation or a change: 364 and 365 are silent, 366 fires", () => {
    expect(hygiene(run([dated("a", 364)]))).toEqual([]);
    expect(hygiene(run([dated("b", 365)]))).toEqual([]);
    const [f] = hygiene(run([dated("c", 366)]));
    expect(f?.facts).toMatchObject({ secrets: 1, oldest_days: 366 });
  });

  it("dates a secret by the later of its last rotation and its last change, and cites both dates", () => {
    // Changed long ago, rotated last month: not untouched for a year.
    expect(hygiene(run([dated("rotated-lately", 800, 30)]))).toEqual([]);
    const [f] = hygiene(run([dated("both-old", 800, 500)]));
    expect(f?.facts).toMatchObject({ oldest_days: 500 });
    expect(f?.evidence[0]?.fields).toEqual([
      "material.RotationEnabled",
      "material.TokenNamed",
      "volatile.LastRotatedDate",
      "volatile.LastChangedDate",
    ]);
  });

  it("says the count is every such secret only when the store was read whole", () => {
    const [whole] = hygiene(run([dated("a", 400)]));
    expect(whole?.facts.complete).toBe(true);
    const [part] = hygiene(run([dated("a", 400)], "partial"));
    expect(part?.facts).toMatchObject({ secrets: 1, complete: false });
  });

  it("marks the count observed when one Region failed or was never read, and says so in the finding's words", () => {
    for (const read of ["one_region_failed", "one_region_unread"] as const) {
      const [f] = hygiene(run([dated("a", 400)], read));
      expect(f?.facts, read).toMatchObject({ secrets: 1, complete: false });
      expect(copyFor(f as Finding).what, read).toContain("At least 1 secret has rotation off");
      expect(copyFor(f as Finding).what, read).toContain("not read whole in every Region");
    }
    const [whole] = hygiene(run([dated("a", 400)]));
    expect(copyFor(whole as Finding).what).toContain("1 secret has rotation off");
    expect(copyFor(whole as Finding).what).not.toContain("At least");
  });

  it("never calls a secret rotated more than a year ago never rotated", () => {
    const [f] = hygiene(run([dated("rotated-once", 800, 500)]));
    const copy = copyFor(f as Finding);
    const words = `${copy.label} ${copy.what ?? ""}`;
    expect(words).not.toMatch(/never rotated/i);
    expect(words).toContain("neither rotated nor changed for more than 365 days");
    expect(copy.what).toContain("the oldest was last touched 500 days ago");
  });
});
