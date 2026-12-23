// Exceptions for vulnerabilities. An exception uses the kernel's existing kinds and nothing new: a `suppress` of one
// finding, or an `accept_class` for every finding of one rule with exactly these facts.

import { createHash } from "node:crypto";
import { exceptionFloor } from "../authority/kernel/classes.js";
import type { ExceptionView } from "../authority/kernel/fold.js";
import {
  boundComponentHolds,
  EXCEPTION_REASON_CODES,
  type ExceptionReasonCode,
  PRIVATE_PACKAGE,
  type SuppressTarget,
  suppressCapMs,
} from "../authority/kernel/kinds/exceptions.js";
import type { VulnMatch } from "./match/shape.js";

const DAY_MS = 86_400_000;
export const CLASS_MAX_MS = 90 * DAY_MS;
export const REASON_TEXT_MAX = 500;

export const EXCEPTION_SCOPES = ["match", "unit", "advisory_group"] as const;
export type ExceptionScope = (typeof EXCEPTION_SCOPES)[number];

type Sev = "info" | "low" | "medium" | "high" | "critical";

/** One finding of V-046 or V-047, with what an exception needs of it. */
export interface ExceptionSubject {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly fingerprint: string;
  /** The material hash of what the finding cites (policy/bind.ts materialAhashOf). */
  readonly ahash: string;
  readonly severity: Sev;
  /** `facts.check`: which check of the rule this is. */
  readonly check: string;
  /** The fix unit it belongs to (src/vulns/units.ts key). */
  readonly unit: string;
  /** The advisory group and the resource it matched on. */
  readonly group: string;
  readonly resource: string;
  /** The component's hash; null where the finding names no component. */
  readonly component_sha256: string | null;
  /** `facts` of the finding, for a class acceptance. */
  readonly facts: Readonly<Record<string, string | number | boolean>>;
}

/** The component a match names, as a hash: its identity, installed version and image digest. */
export function componentSha256(m: Pick<VulnMatch, "identity" | "installed" | "digest">): string {
  return createHash("sha256")
    .update(`${m.identity}\n${m.installed ?? ""}\n${m.digest ?? ""}`)
    .digest("hex");
}

export const EXCEPTION_REFUSALS = [
  "empty_scope",
  "scope_mismatch",
  "unknown_reason",
  "reason_text",
  "bad_days",
  "too_long",
  "private_package_unbound",
  "class_refused",
] as const;
export type VulnExceptionRefusal = (typeof EXCEPTION_REFUSALS)[number];

export interface SuppressSpec {
  readonly finding_id: string;
  readonly target: SuppressTarget;
  readonly reason_code: ExceptionReasonCode;
  readonly reason: string;
  /** The span asked, milliseconds; the kernel's cap holds it. */
  readonly span_ms: number;
}

export type SuppressPlan =
  | { readonly ok: true; readonly specs: readonly SuppressSpec[] }
  | { readonly ok: false; readonly refusal: VulnExceptionRefusal; readonly max_days?: number };

export interface SuppressRequest {
  readonly scope: ExceptionScope;
  readonly subjects: readonly ExceptionSubject[];
  readonly reason_code: string;
  readonly reason: string;
  readonly days: number;
}

function targetOf(s: ExceptionSubject, bind: boolean): SuppressTarget {
  return {
    rule_id: s.rule_id,
    fingerprint: s.fingerprint,
    ahash: s.ahash,
    max_severity: s.severity,
    finding_id: s.finding_id,
    check: s.check,
    ...(bind && s.component_sha256 !== null ? { component_sha256: s.component_sha256 } : {}),
  };
}

function scopeOk(scope: ExceptionScope, subjects: readonly ExceptionSubject[]): boolean {
  const first = subjects[0];
  if (first === undefined) return false;
  if (scope === "match") return subjects.length === 1;
  if (scope === "unit") return subjects.every((s) => s.unit === first.unit);
  return subjects.every((s) => s.group === first.group && s.resource === first.resource);
}

const isReason = (v: string): v is ExceptionReasonCode => (EXCEPTION_REASON_CODES as readonly string[]).includes(v);

/**
 * Each finding in the scope as a `suppress` the kernel will take, or the first reason it would not. The span is the
 * keeper's `days`; a finding whose cap is shorter refuses the whole request, naming the shortest cap, so a unit is
 * never half-excepted by surprise.
 */
export function planSuppressions(req: SuppressRequest): SuppressPlan {
  const no = (refusal: VulnExceptionRefusal, max_days?: number): SuppressPlan =>
    max_days === undefined ? { ok: false, refusal } : { ok: false, refusal, max_days };
  if (req.subjects.length === 0) return no("empty_scope");
  if (!scopeOk(req.scope, req.subjects)) return no("scope_mismatch");
  if (!isReason(req.reason_code)) return no("unknown_reason");
  const text = req.reason.trim();
  if (text.length < 1 || text.length > REASON_TEXT_MAX) return no("reason_text");
  if (!Number.isInteger(req.days) || req.days < 1) return no("bad_days");
  const span = req.days * DAY_MS;
  const bind = req.reason_code === PRIVATE_PACKAGE;
  let shortest = Number.POSITIVE_INFINITY;
  const specs: SuppressSpec[] = [];
  for (const s of req.subjects) {
    if (bind && s.component_sha256 === null) return no("private_package_unbound");
    const target = targetOf(s, bind);
    const cap = suppressCapMs(target, req.reason_code, s.severity === "critical" ? "quiet" : "quiet.narrow");
    // A check the finding does not name cannot be capped by the row, so it cannot be offered.
    if (cap === null) return no("scope_mismatch");
    shortest = Math.min(shortest, cap);
    specs.push({ finding_id: s.finding_id, target, reason_code: req.reason_code, reason: text, span_ms: span });
  }
  if (span > shortest) return no("too_long", Math.floor(shortest / DAY_MS));
  return { ok: true, specs };
}

/** How many days the longest offer is for these subjects and this reason: what the form shows as its limit. */
export function maxDaysFor(subjects: readonly ExceptionSubject[], reason_code: string): number {
  if (!isReason(reason_code)) return 0;
  let shortest = Number.POSITIVE_INFINITY;
  for (const s of subjects) {
    const target = targetOf(s, reason_code === PRIVATE_PACKAGE);
    const cap = suppressCapMs(target, reason_code, s.severity === "critical" ? "quiet" : "quiet.narrow");
    shortest = Math.min(shortest, cap ?? 0);
  }
  return Number.isFinite(shortest) ? Math.floor(shortest / DAY_MS) : 0;
}

export interface ClassSpec {
  readonly rule_id: string;
  readonly facts: Readonly<Record<string, string | number | boolean>>;
  readonly max_severity: Sev;
  readonly span_ms: number;
  readonly reason: string;
}

export type ClassPlan =
  | { readonly ok: true; readonly spec: ClassSpec }
  | { readonly ok: false; readonly refusal: VulnExceptionRefusal; readonly max_days?: number };

/**
 * A class acceptance: every finding of the subject's rule with exactly its facts (for example every Long-tail match on
 * resources that are not running). A rule with a floor row that allows none, V-047, is refused here as the kernel
 * refuses it; the class never takes more than the kernel's 90 days.
 */
export function planClassAcceptance(subject: ExceptionSubject, reason: string, days: number): ClassPlan {
  const floor = exceptionFloor(subject.rule_id);
  if (floor !== null && floor.accept_class_max_s === 0) return { ok: false, refusal: "class_refused" };
  const text = reason.trim();
  if (text.length < 1 || text.length > REASON_TEXT_MAX) return { ok: false, refusal: "reason_text" };
  if (!Number.isInteger(days) || days < 1) return { ok: false, refusal: "bad_days" };
  const cap = Math.min(CLASS_MAX_MS, floor === null ? CLASS_MAX_MS : floor.accept_class_max_s * 1000);
  if (days * DAY_MS > cap) return { ok: false, refusal: "too_long", max_days: Math.floor(cap / DAY_MS) };
  return {
    ok: true,
    spec: {
      rule_id: subject.rule_id,
      facts: subject.facts,
      max_severity: subject.severity,
      span_ms: days * DAY_MS,
      reason: text,
    },
  };
}

export interface AcceptedItem<T> {
  readonly item: T;
  readonly seq: number;
  readonly reason_code: ExceptionReasonCode | null;
  readonly ends_ms: number;
  /** Milliseconds left at `now_ms`, never negative. */
  readonly remaining_ms: number;
}

/**
 * Splits items into open and accepted without dropping any: an item whose fingerprint a live suppression names, and
 * whose bound component (private_package) is still the one present, is accepted with its countdown; every other item is
 * open. `open.length + accepted.length` always equals the items given.
 */
export function partitionAccepted<T extends { readonly fingerprint: string; readonly component_sha256: string | null }>(
  items: readonly T[],
  exceptions: readonly ExceptionView[],
  now_ms: number,
): { readonly open: T[]; readonly accepted: AcceptedItem<T>[] } {
  const open: T[] = [];
  const accepted: AcceptedItem<T>[] = [];
  for (const item of items) {
    const x = exceptions.find(
      (e) =>
        e.kind === "suppress" &&
        e.target?.fingerprint === item.fingerprint &&
        e.expires_ms > now_ms &&
        boundComponentHolds(e, item.component_sha256),
    );
    if (x === undefined) {
      open.push(item);
      continue;
    }
    accepted.push({
      item,
      seq: x.seq,
      reason_code: x.reason_code ?? null,
      ends_ms: x.expires_ms,
      remaining_ms: Math.max(0, x.expires_ms - now_ms),
    });
  }
  return { open, accepted };
}
