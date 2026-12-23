import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  type CollectorReceipt,
  type DenialCause,
  ReceiptReason,
  ReceiptStatus,
  receiptExpected,
} from "../../model/receipt.js";
import { ACCOUNT, CLUSTER, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import {
  CELL_STATUSES,
  type Cell,
  type CellStatus,
  cellStatus,
  cellsOf,
  concentration,
  EXCLUDED_REASONS,
  GAP_STATUSES,
  isGap,
  wantedReads,
} from "./cells.js";

// The concentration share the design states (.5: "more than half"). The number itself is declared once in
// src/obs/thresholds.ts; this pure module takes it as an argument so it never imports observability.
const HALF = 0.5;

function rcpt(
  status: CollectorReceipt["status"],
  reason?: ReceiptReason,
  errors: { code: string; cause?: DenialCause }[] = [],
): CollectorReceipt {
  const r = receipt("ec2", { status, ...(reason !== undefined ? { reason } : {}) });
  r.errors = errors.map((e) => ({
    api: "DescribeInstances",
    code: e.code,
    count: 1,
    ...(e.cause ? { cause: e.cause } : {}),
  }));
  return r;
}

function cell(status: CellStatus, account: string, scope: { region?: string; cluster?: string } = {}): Cell {
  const base = { collector: "ec2" as const, account, status };
  return scope.cluster !== undefined
    ? { ...base, cluster: scope.cluster }
    : { ...base, region: scope.region ?? REGION };
}

describe("cellStatus: gap classes (observability 3.6.5)", () => {
  it("maps each row of the design's table", () => {
    const rows: [CollectorReceipt, CellStatus][] = [
      [rcpt("OK"), "OK"],
      // A resource whose own policy refuses Warden: an intruder can add exactly this deny.
      [rcpt("PARTIAL", "ResourcePolicy"), "DENIED"],
      [rcpt("FAILED", "ResourcePolicy"), "DENIED"],
      // A refusal by an SCP or a VPC endpoint policy.
      [rcpt("PARTIAL", "AccessDenied", [{ code: "AccessDeniedException", cause: "ScpDeny" }]), "DENIED"],
      [rcpt("FAILED", "AccessDenied", [{ code: "AccessDeniedException", cause: "VpceDeny" }]), "DENIED"],
      [rcpt("PARTIAL", "AccessDenied", [{ code: "AccessDenied", cause: "ResourcePolicy" }]), "DENIED"],
      // Warden's own allow set falling short is a gap with its own finding, not an estate refusal.
      [rcpt("PARTIAL", "AccessDenied", [{ code: "AccessDenied", cause: "IdentityPolicy" }]), "PARTIAL"],
      [rcpt("FAILED", "AccessDenied", [{ code: "AccessDenied" }]), "FAILED"],
      // One estate deny beside a missing permission of Warden's own is still a deny: an intruder must not be able
      // to hide an SCP behind a gap Warden's own role already had.
      [
        rcpt("PARTIAL", "AccessDenied", [
          { code: "AccessDenied", cause: "IdentityPolicy" },
          { code: "AccessDeniedException", cause: "ScpDeny" },
        ]),
        "DENIED",
      ],
      [
        rcpt("FAILED", "AccessDenied", [
          { code: "AccessDenied", cause: "IdentityPolicy" },
          { code: "AccessDeniedException", cause: "ScpDeny" },
        ]),
        "DENIED",
      ],
      // Volume past a query cap.
      [rcpt("PARTIAL", "HighVolumeSkipped"), "CAPPED"],
      // Throttling.
      [rcpt("PARTIAL", "Throttled"), "STARVED"],
      [rcpt("FAILED", "Throttled"), "STARVED"],
      [rcpt("PARTIAL", "ReadFailed", [{ code: "ThrottlingException" }, { code: "SlowDown" }]), "STARVED"],
      [rcpt("FAILED", "BudgetExhausted", [{ code: "Http429" }]), "STARVED"],
      // A signed decision excluded it.
      [rcpt("PARTIAL", "ByPolicy"), "EXCLUDED"],
      [rcpt("SKIPPED", "ByPolicy"), "EXCLUDED"],
      [rcpt("SKIPPED", "ByProfile"), "EXCLUDED"],
      [rcpt("SKIPPED", "NoOrganization"), "EXCLUDED"],
      // Everything else as named.
      [rcpt("PARTIAL", "PaginationIncomplete"), "PARTIAL"],
      [rcpt("PARTIAL", "ReadFailed", [{ code: "ThrottlingException" }, { code: "InternalError" }]), "PARTIAL"],
      [rcpt("FAILED", "Timeout"), "FAILED"],
      [rcpt("SKIPPED", "NoInClusterReader"), "SKIPPED"],
      [rcpt("SKIPPED", "ClustersNotEnumerated"), "SKIPPED"],
      [rcpt("SUSPECT_ZERO", "StreamSilent"), "SUSPECT_ZERO"],
      [rcpt("SUSPECT_ZERO", "MassGone"), "SUSPECT_ZERO"],
      // Data in doubt is the stronger statement, and no reason may soften it to a weaker gap class.
      [rcpt("SUSPECT_ZERO", "ResourcePolicy"), "SUSPECT_ZERO"],
      [rcpt("SUSPECT_ZERO", "HighVolumeSkipped"), "SUSPECT_ZERO"],
      [rcpt("SUSPECT_ZERO", "Throttled"), "SUSPECT_ZERO"],
      [rcpt("SUSPECT_ZERO", "AccessDenied", [{ code: "AccessDeniedException", cause: "ScpDeny" }]), "SUSPECT_ZERO"],
    ];
    for (const [r, want] of rows) {
      expect({ status: r.status, reason: r.reason, errors: r.errors, cell: cellStatus(r) }).toEqual({
        status: r.status,
        reason: r.reason,
        errors: r.errors,
        cell: want,
      });
    }
  });

  it("counts ResourcePolicy, HighVolumeSkipped and throttled cells as gaps, though the run's grade expects two of them", () => {
    const denied = rcpt("PARTIAL", "ResourcePolicy");
    const capped = rcpt("PARTIAL", "HighVolumeSkipped");
    const starved = rcpt("PARTIAL", "Throttled");
    // Today's grade (EXPECTED_PARTIAL) reads the first two "as reported, never as a gap" (AB H2). Coverage does not.
    expect(receiptExpected(denied)).toBe(true);
    expect(receiptExpected(capped)).toBe(true);
    for (const r of [denied, capped, starved]) expect(isGap(cellStatus(r))).toBe(true);
  });

  it("keeps ByPolicy out of the gaps but in the counts", () => {
    const cells = cellsOf([], [rcpt("PARTIAL", "ByPolicy"), rcpt("SKIPPED", "ByProfile"), rcpt("OK")]);
    expect(cells.map((c) => c.status)).toEqual(["EXCLUDED", "EXCLUDED", "OK"]);
    expect(isGap("EXCLUDED")).toBe(false);
    const reads = wantedReads(cells);
    expect(reads.by_status.EXCLUDED).toBe(2);
    expect(reads).toMatchObject({ expected: 3, excluded: 2, wanted: 1, ok: 1, ratio: 1 });
  });

  it("excludes only the reasons the design names, and only on the statuses it names", () => {
    expect([...EXCLUDED_REASONS].sort()).toEqual(["ByPolicy", "ByProfile", "NoOrganization"]);
    // A failure is never a decision, whatever its reason says.
    expect(cellStatus(rcpt("FAILED", "ByPolicy"))).toBe("FAILED");
    // A profile or an organisation is a shape of the install only when nothing was read.
    expect(cellStatus(rcpt("PARTIAL", "ByProfile"))).toBe("PARTIAL");
    expect(cellStatus(rcpt("PARTIAL", "NoOrganization"))).toBe("PARTIAL");
  });

  it("gives every receipt status and reason exactly one cell status, never MISSING, and OK only for OK", () => {
    const seen = new Set<CellStatus>();
    for (const status of ReceiptStatus.options) {
      for (const reason of ReceiptReason.options) {
        if (status === "OK") continue;
        for (const errors of [
          [],
          [{ code: "ThrottlingException" }],
          [{ code: "AccessDenied", cause: "ScpDeny" as const }],
        ]) {
          const s = cellStatus(rcpt(status, reason, errors));
          expect(CELL_STATUSES).toContain(s);
          expect(s).not.toBe("MISSING");
          expect(s).not.toBe("OK");
          seen.add(s);
        }
      }
    }
    seen.add(cellStatus(rcpt("OK")));
    seen.add("MISSING");
    expect([...seen].sort()).toEqual([...CELL_STATUSES].sort());
  });

  it("holds the label domain's order and its gap set", () => {
    // src/obs/labels.ts and the RunTelemetry status vector import this list; its order is the vector's index.
    expect(CELL_STATUSES).toEqual([
      "OK",
      "PARTIAL",
      "FAILED",
      "SKIPPED",
      "SUSPECT_ZERO",
      "MISSING",
      "DENIED",
      "CAPPED",
      "STARVED",
      "EXCLUDED",
    ]);
    expect([...GAP_STATUSES].sort()).toEqual(CELL_STATUSES.filter((s) => s !== "OK" && s !== "EXCLUDED").sort());
  });

  it("reads only closed fields: an error code an estate wrote never decides more than throttle or not", () => {
    // A code that merely contains a throttle word is not a throttle code.
    expect(cellStatus(rcpt("PARTIAL", "ReadFailed", [{ code: "MyThrottlingException" }]))).toBe("PARTIAL");
    expect(cellStatus(rcpt("PARTIAL", "ReadFailed", [{ code: "Http4290" }]))).toBe("PARTIAL");
  });
});

describe("cellsOf: planned cells with no receipt are MISSING", () => {
  it("files a planned cell without a receipt as MISSING and keeps receipts the planner wrote", () => {
    const planned = [
      { collector: "ec2" as const, account: ACCOUNT, region: REGION },
      { collector: "rds" as const, account: ACCOUNT, region: REGION },
    ];
    const receipts = [receipt("ec2"), receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" })];
    expect(cellsOf(planned, receipts)).toEqual([
      { collector: "ec2", account: ACCOUNT, region: REGION, status: "OK" },
      { collector: "orgs", account: ACCOUNT, region: "global", status: "EXCLUDED" },
      { collector: "rds", account: ACCOUNT, region: REGION, status: "MISSING" },
    ]);
  });

  it("matches a cluster cell by its cluster, though the planner also carries the cluster's region", () => {
    const planned = [{ collector: "k8s" as const, account: ACCOUNT, region: REGION2, cluster: CLUSTER }];
    expect(cellsOf(planned, [receipt("k8s", { cluster: CLUSTER })])).toEqual([
      { collector: "k8s", account: ACCOUNT, cluster: CLUSTER, status: "OK" },
    ]);
    expect(cellsOf(planned, [])).toEqual([{ collector: "k8s", account: ACCOUNT, cluster: CLUSTER, status: "MISSING" }]);
  });

  it("counts by multiplicity: two planned cells in one scope need two receipts", () => {
    const one = { collector: "flowlogs" as const, account: ACCOUNT, region: REGION };
    const cells = cellsOf([one, one], [receipt("flowlogs")]);
    expect(cells.map((c) => c.status)).toEqual(["OK", "MISSING"]);
  });

  it("does not let a receipt for another account, region or collector stand in for a planned cell", () => {
    const planned = [{ collector: "ec2" as const, account: ACCOUNT, region: REGION }];
    const elsewhere = [
      receipt("ec2", { region: REGION2 }),
      receipt("ec2", { account: "210987654321" }),
      receipt("rds"),
    ];
    expect(cellsOf(planned, elsewhere).map((c) => c.status)).toEqual(["OK", "OK", "OK", "MISSING"]);
  });
});

describe("wantedReads: OK / (expected - EXCLUDED)", () => {
  it("divides OK by every cell a signed decision did not exclude", () => {
    const cells = [
      ...Array.from({ length: 7 }, () => cell("OK", ACCOUNT)),
      cell("DENIED", ACCOUNT),
      cell("MISSING", ACCOUNT),
      cell("EXCLUDED", ACCOUNT),
      cell("SUSPECT_ZERO", ACCOUNT),
    ];
    const reads = wantedReads(cells);
    expect(reads).toMatchObject({ expected: 11, excluded: 1, wanted: 10, ok: 7, ratio: 0.7 });
    expect(reads.by_status).toEqual({
      OK: 7,
      PARTIAL: 0,
      FAILED: 0,
      SKIPPED: 0,
      SUSPECT_ZERO: 1,
      MISSING: 1,
      DENIED: 1,
      CAPPED: 0,
      STARVED: 0,
      EXCLUDED: 1,
    });
    expect(Object.keys(reads.by_status)).toEqual([...CELL_STATUSES]);
  });

  it("is unknown, never a pass, when nothing was wanted", () => {
    expect(wantedReads([]).ratio).toBeNull();
    expect(wantedReads([cell("EXCLUDED", ACCOUNT)]).ratio).toBeNull();
  });

  it("moves when an intruder denies, caps or throttles one place, though the run's grade would not", () => {
    const healthy = cellsOf([], [receipt("ec2"), receipt("rds"), receipt("s3"), receipt("kms")]);
    const blinded = cellsOf(
      [],
      [receipt("ec2"), receipt("rds"), rcpt("PARTIAL", "ResourcePolicy"), rcpt("PARTIAL", "HighVolumeSkipped")],
    );
    expect(wantedReads(healthy).ratio).toBe(1);
    expect(wantedReads(blinded).ratio).toBe(0.5);
  });
});

describe("concentration: one place more than half blind fails under a healthy estate ratio", () => {
  const accounts = Array.from({ length: 20 }, (_, i) => String(100000000000 + i));
  const regions = [REGION, REGION2, "eu-west-1"];

  function estate(blind: (account: string, region: string) => CellStatus | undefined): Cell[] {
    const out: Cell[] = [];
    for (const a of accounts) for (const r of regions) out.push(cell(blind(a, r) ?? "OK", a, { region: r }));
    return out;
  }

  it("names the one account an intruder blinded while the estate ratio stays above 0.90", () => {
    const victim = accounts[7] ?? "";
    const cells = estate((a) => (a === victim ? "DENIED" : undefined));
    const reads = wantedReads(cells);
    expect(reads.ratio).toBeGreaterThan(0.9);
    expect(concentration(cells, HALF)).toEqual([{ kind: "account", place: victim, wanted: 3, not_ok: 3 }]);
  });

  it("names one region blinded across every account", () => {
    const cells = estate((_, r) => (r === REGION2 ? "STARVED" : undefined));
    expect(concentration(cells, HALF)).toEqual([{ kind: "region", place: REGION2, wanted: 20, not_ok: 20 }]);
  });

  it("does not fire at exactly half, and fires just past it", () => {
    const half = [cell("OK", ACCOUNT), cell("CAPPED", ACCOUNT)];
    expect(concentration(half, HALF)).toEqual([]);
    const past = [cell("OK", ACCOUNT), cell("CAPPED", ACCOUNT), cell("MISSING", ACCOUNT)];
    expect(concentration(past, HALF)).toEqual([
      { kind: "account", place: ACCOUNT, wanted: 3, not_ok: 2 },
      { kind: "region", place: REGION, wanted: 3, not_ok: 2 },
    ]);
  });

  it("leaves excluded cells out of a place's denominator, and a wholly excluded place out of the rule", () => {
    const cells = [
      cell("OK", ACCOUNT),
      cell("EXCLUDED", ACCOUNT),
      cell("EXCLUDED", ACCOUNT),
      cell("EXCLUDED", ACCOUNT),
    ];
    expect(concentration(cells, HALF)).toEqual([]);
    const other = "210987654321";
    expect(concentration([cell("EXCLUDED", other, { region: REGION2 })], HALF)).toEqual([]);
  });

  it("counts a cluster cell in its account and in no region; a global cell in the place called global", () => {
    const cells = [
      cell("OK", ACCOUNT, { region: REGION }),
      cell("FAILED", ACCOUNT, { cluster: CLUSTER }),
      cell("FAILED", ACCOUNT, { cluster: "second-cluster" }),
      cell("DENIED", ACCOUNT, { region: "global" }),
    ];
    expect(concentration(cells, HALF)).toEqual([
      { kind: "account", place: ACCOUNT, wanted: 4, not_ok: 3 },
      { kind: "region", place: "global", wanted: 1, not_ok: 1 },
    ]);
  });

  it("orders its answer by kind, then place", () => {
    const b = "222222222222";
    const a = "111111111111";
    const cells = [cell("DENIED", b, { region: REGION2 }), cell("DENIED", a, { region: REGION })];
    expect(concentration(cells, HALF).map((c) => `${c.kind}:${c.place}`)).toEqual([
      `account:${a}`,
      `account:${b}`,
      `region:${REGION}`,
      `region:${REGION2}`,
    ]);
  });

  it("refuses a share outside [0, 1)", () => {
    for (const bad of [Number.NaN, -0.1, 1, 2, Number.POSITIVE_INFINITY]) {
      expect(() => concentration([], bad)).toThrow(RangeError);
    }
  });
});

describe("coverage truth survives observability being absent", () => {
  it("imports nothing from observability, analytics, export, the run or the model client", () => {
    const source = readFileSync(new URL("./cells.ts", import.meta.url), "utf8");
    const specifiers = [...source.matchAll(/\bfrom\s+"([^"]+)"/g)].map((m) => m[1] ?? "");
    expect(specifiers.length).toBeGreaterThan(0);
    for (const s of specifiers) {
      expect(s, s).toMatch(/^\.\.\/\.\.\/(model|collectors\/aws\/errors)[./]/);
    }
  });
});
