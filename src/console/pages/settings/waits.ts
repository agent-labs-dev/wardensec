import { countedAs } from "../../../authority/kernel/caps.js";
import { CHANGE_WAIT_ROWS, type ChangeWaitRowId } from "../../../authority/kernel/change-waits.js";
import { FLOORS, LOCK_ROWS, lockRow, UNLOCKED_CAP_KINDS, unlockedCapMin } from "../../../authority/kernel/classes.js";
import { changeWaitRowFor, type DraftWaitOutcome, judgeDraftWait } from "../../../authority/kernel/draft-wait.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { checkSpec, type RowVerdict } from "../../../authority/kernel/policykeys/row.js";
import { POLICY_DEFAULTS, type PolicyClass, type PolicyRow, policyRow } from "../../../authority/kernel/policykeys.js";
import { soloLockSeconds } from "../../../authority/kernel/solo.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { DERIVERS } from "../../../gate/derived/index.js";
import { DERIVED_AWS_EFFECT, durationWords, listWords, WAIT_WORDS } from "../../words/settings.js";
import { SBOM_EXPORT_AWS_EFFECT } from "../../words/vuln-enable.js";
import { dateTimeWords } from "../../words/when.js";
import type { RowAccess } from "./row.js";

const ROW_ORDER: readonly ChangeWaitRowId[] = CHANGE_WAIT_ROWS;

const isObj = (v: Json): v is Readonly<Record<string, Json>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function record(out: Map<ChangeWaitRowId, PolicyClass>, key: string, v: RowVerdict): void {
  if (!v.ok) return;
  const facts = { ...(v.long === true ? { long: true } : {}), ...(v.away_end === true ? { away_end: true } : {}) };
  out.set(changeWaitRowFor(v.class, facts, key), v.class);
}

function probeValue(row: PolicyRow, before: Json, out: Map<ChangeWaitRowId, PolicyClass>): void {
  const spec = checkSpec(row.check);
  if (spec?.kind === "bool") {
    for (const after of [true, false]) {
      if (after !== before) record(out, row.key, row.classify({ op: "set", before, after }));
    }
    return;
  }
  if (spec?.kind === "enum") {
    for (const after of spec.values) {
      if (after !== before) record(out, row.key, row.classify({ op: "set", before, after }));
    }
    return;
  }
  if (spec?.kind === "int") {
    const b = typeof before === "number" ? before : spec.min;
    const def = typeof POLICY_DEFAULTS[row.key] === "number" ? (POLICY_DEFAULTS[row.key] as number) : b;
    const clamp = (n: number) => Math.max(spec.min, Math.min(spec.max, n));
    const vals = new Set([spec.min, b - 1, b + 1, spec.max, def - 1, def, def + 1, 2 * def, 2 * def + 1].map(clamp));
    for (const after of vals) {
      if (after !== b) record(out, row.key, row.classify({ op: "set", before: b, after }));
    }
    return;
  }
  switch (row.key) {
    case "assurance.away_until":
      record(out, row.key, row.classify({ op: "set", before, after: "2099-01-01T00:00:00Z" }));
      if (before !== null) record(out, row.key, row.classify({ op: "set", before, after: null }));
      return;
    case "scan.paused":
      record(out, row.key, row.classify({ op: "set", before, after: { until: "2099-01-01T00:00:00Z" } }));
      if (before !== null) record(out, row.key, row.classify({ op: "set", before, after: null }));
      return;
    case "intel.advisories.sbom_admin_account":
      record(out, row.key, row.classify({ op: "set", before, after: before === "a" ? "b" : "a" }));
      if (before !== "") record(out, row.key, row.classify({ op: "set", before, after: "" }));
      return;
    case "digest.timezone":
    case "scan.anchor_utc":
      record(out, row.key, row.classify({ op: "set", before, after: before === "a" ? "b" : "a" }));
      return;
    case "scope.accounts":
    case "scope.regions":
    case "scope.clusters": {
      const field = row.key.slice("scope.".length);
      const mode = isObj(before) ? before.mode : "all";
      const items = isObj(before) && Array.isArray(before[field]) ? (before[field] as readonly Json[]) : [];
      const extra = items.includes("x") ? "y" : "x";
      if (mode === "all") {
        record(out, row.key, row.classify({ op: "set", before, after: { mode: "only", [field]: [extra] } }));
      } else {
        record(out, row.key, row.classify({ op: "set", before, after: { mode: "all", [field]: [] } }));
        const narrow =
          mode === "except"
            ? { mode: "except", [field]: [...items, extra] }
            : items.length > 1
              ? { mode: "only", [field]: items.slice(0, 1) }
              : null;
        if (narrow !== null) record(out, row.key, row.classify({ op: "set", before, after: narrow }));
      }
      return;
    }
    case "observe.endpoint": {
      const b = isObj(before) ? before : { families: [], health_json: false };
      const fams = Array.isArray(b.families) ? (b.families as readonly string[]) : [];
      if (fams.length < 3 || b.health_json !== true) {
        record(
          out,
          row.key,
          row.classify({
            op: "set",
            before: b,
            after: { families: ["detail", "estate", "defend"], health_json: true },
          }),
        );
      }
      if (fams.length > 0 || b.health_json === true) {
        record(out, row.key, row.classify({ op: "set", before: b, after: { families: [], health_json: false } }));
      }
      return;
    }
    case "observe.labels": {
      const b = isObj(before) ? before : { scope: "none", rules: false, orders: false };
      if (b.scope !== "account_region" || b.rules !== true || b.orders !== true) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { scope: "account_region", rules: true, orders: true } }),
        );
      }
      if (b.scope !== "none" || b.rules === true || b.orders === true) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { scope: "none", rules: false, orders: false } }),
        );
      }
      return;
    }
    case "observe.otlp": {
      const b = isObj(before) ? before : { signals: [], endpoint_sha256: null };
      const sigs = Array.isArray(b.signals) ? (b.signals as readonly string[]) : [];
      const nextEp = b.endpoint_sha256 === "a" ? "b" : "a";
      record(
        out,
        row.key,
        row.classify({
          op: "set",
          before: b,
          after: { signals: ["metrics", "traces", "logs"], endpoint_sha256: nextEp },
        }),
      );
      if (sigs.length > 0) {
        record(out, row.key, row.classify({ op: "set", before: b, after: { signals: [], endpoint_sha256: null } }));
      }
      return;
    }
    case "sensors.flowlogs": {
      const b = isObj(before) ? before : { on: false, regions: [], max_gb_per_run: 20 };
      const on = b.on === true;
      const regs = Array.isArray(b.regions) ? (b.regions as readonly string[]) : [];
      const gb = typeof b.max_gb_per_run === "number" ? b.max_gb_per_run : 20;
      const addReg = regs.includes("r") ? "r2" : "r";
      if (on || regs.length > 0 || gb > 1) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { on: false, regions: [], max_gb_per_run: 1 } }),
        );
      }
      if (regs.length < 64) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { on, regions: [...regs, addReg], max_gb_per_run: gb } }),
        );
      }
      if (!on) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { on: true, regions: regs, max_gb_per_run: gb } }),
        );
      }
      if (gb < 500) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { on, regions: regs, max_gb_per_run: gb + 1 } }),
        );
      }
      if (!on || gb < 500) {
        record(
          out,
          row.key,
          row.classify({ op: "set", before: b, after: { on: true, regions: regs, max_gb_per_run: 500 } }),
        );
      }
      return;
    }
    case "rules.vendor_pack":
    case "assets.embers":
      out.set("loud", "loud");
      if (before !== null) out.set("quiet", "quiet");
      return;
  }
}

function probeList(row: PolicyRow, before: Json, out: Map<ChangeWaitRowId, PolicyClass>): void {
  if (row.key === "dns.providers") return;
  const list = Array.isArray(before) ? before : [];
  const canAdd = list.length < (row.max_items ?? Number.POSITIVE_INFINITY);
  const canRemove = list.length > 0;
  if (row.key === "export.targets") {
    if (canAdd) {
      for (const item of [
        { sink: "files", text_mode: "ids_only" },
        { sink: "securityhub", text_mode: "ids_only" },
        { sink: "files", text_mode: "escaped" },
      ]) {
        record(out, row.key, row.classify({ op: "add", before: list, after: [...list, item], item }));
      }
    }
    if (canRemove) {
      record(out, row.key, row.classify({ op: "remove", before: list, after: list.slice(1), item: list[0] }));
    }
    return;
  }
  if (row.key === "rules.packs" || row.key === "detectors.packs") {
    if (canAdd) record(out, row.key, row.classify({ op: "add", before: list, after: [...list, "x"], item: "x" }));
    const drop = list.find((x) => x !== "core");
    if (drop !== undefined) {
      record(
        out,
        row.key,
        row.classify({ op: "remove", before: list, after: list.filter((x) => x !== drop), item: drop }),
      );
    }
    return;
  }
  if (canAdd) record(out, row.key, row.classify({ op: "add", before: list, after: [...list, "x"], item: "x" }));
  if (canRemove) {
    record(out, row.key, row.classify({ op: "remove", before: list, after: list.slice(1), item: list[0] }));
  }
}

function probeMap(row: PolicyRow, before: Json, out: Map<ChangeWaitRowId, PolicyClass>): void {
  const m = isObj(before) ? before : {};
  switch (row.key) {
    case "assurance.solo_locks":
      for (const id of LOCK_ROWS) {
        const r = lockRow(id);
        if (r.solo_lock_s <= 0) continue;
        const cur = soloLockSeconds(id, m);
        if (cur < r.max_s) {
          record(
            out,
            row.key,
            row.classify({ op: "set", before: m, after: { ...m, [id]: r.max_s }, subject: id, item: r.max_s }),
          );
        }
        if (cur > r.min_s) {
          record(
            out,
            row.key,
            row.classify({ op: "set", before: m, after: { ...m, [id]: r.min_s }, subject: id, item: r.min_s }),
          );
        }
      }
      return;
    case "assurance.unlocked_caps":
      for (const k of UNLOCKED_CAP_KINDS) {
        const bounds = FLOORS.assurance.unlocked_caps[k];
        const cur = typeof m[k] === "number" ? (m[k] as number) : bounds.default;
        const min = unlockedCapMin(k);
        if (cur > min) {
          record(
            out,
            row.key,
            row.classify({ op: "set", before: m, after: { ...m, [k]: min }, subject: k, item: min }),
          );
        }
        if (cur < bounds.ceiling) {
          record(
            out,
            row.key,
            row.classify({
              op: "set",
              before: m,
              after: { ...m, [k]: bounds.ceiling },
              subject: k,
              item: bounds.ceiling,
            }),
          );
        }
      }
      return;
    case "observe.slo":
      record(
        out,
        row.key,
        row.classify({ op: "set", before: m, after: { ...m, freshness: 999 }, subject: "freshness", item: 999 }),
      );
      record(
        out,
        row.key,
        row.classify({ op: "set", before: m, after: { ...m, freshness: 1 }, subject: "freshness", item: 1 }),
      );
      return;
    case "rules.status":
      record(
        out,
        row.key,
        row.classify({ op: "set", before: m, after: { ...m, "V-001": "live" }, subject: "V-001", item: "live" }),
      );
      record(
        out,
        row.key,
        row.classify({ op: "set", before: m, after: { ...m, "V-001": "shadow" }, subject: "V-001", item: "shadow" }),
      );
      return;
    case "rules.custom":
      out.set("loud", "loud");
      out.set("access", "access");
      if (Object.keys(m).length > 0) out.set("quiet", "quiet");
      return;
    case "cognito.pools":
      out.set("quiet", "quiet");
      return;
    case "agents.models":
      out.set("loud", "loud");
      out.set("root", "root");
      return;
    case "agents.model_target":
      // A launch choice is carried by genesis. These are the waits for changes after launch.
      out.set("restraint", "restraint");
      out.set("root", "root");
      out.set("root.long", "root");
      return;
  }
}

/** The `change_waits.rows` slots a change to `row` from `before` can reach, derived from the row's own classifier. */
export function keyWaitRows(
  row: PolicyRow,
  before: Json,
): readonly { readonly row: ChangeWaitRowId; readonly cls: PolicyClass }[] {
  const out = new Map<ChangeWaitRowId, PolicyClass>();
  if (row.shape === "value") probeValue(row, before, out);
  else if (row.shape === "list") probeList(row, before, out);
  else probeMap(row, before, out);
  return ROW_ORDER.filter((id) => out.has(id)).map((id) => ({ row: id, cls: out.get(id) as PolicyClass }));
}

function awayHoldForOutcome(
  w: NonNullable<FoldState["change_waits"]>,
  lock_s: number,
  solo: boolean,
  away: number | null,
  firstWeek: boolean,
): number | null {
  if (away !== null) return away;
  if (firstWeek && w.first_week !== null && solo && w.away_hold_until_ms !== null) {
    const shorter = Math.min(lock_s, w.first_week.lock_s);
    if (w.away_hold_until_ms > w.at_ms + shorter * 1000) return w.away_hold_until_ms;
  }
  return null;
}

/** The waits one setting's Change form states before Review, derived from the fold's own `judgeDraftWait` rule. */
export function changeWaits(state: FoldState, access: RowAccess, key: string): string | undefined {
  const w = state.change_waits;
  const row = policyRow(key);
  if (w === undefined || row === null) return undefined;
  const before = Object.hasOwn(state.policy, key) ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] ?? null);
  const author = access.kind === "keeper" ? (access.keeper ?? "") : "";
  type AvailableEntry = {
    readonly kind: "available";
    readonly row: ChangeWaitRowId;
    readonly cls: PolicyClass;
    readonly out: DraftWaitOutcome;
    readonly firstWeek: boolean;
    readonly mayCap: boolean;
    readonly away: number | null;
  };
  type DropEntry = {
    readonly kind: "census_drop";
    readonly row: ChangeWaitRowId;
    readonly until_ms: number;
  };
  const entries = keyWaitRows(row, before).flatMap((k): (AvailableEntry | DropEntry)[] => {
    const raw = w.rows[k.row];
    const verdict = judgeDraftWait(w, { row: k.row, cls: k.cls, key, author, at_ms: w.at_ms, quiet: null });
    if (raw === undefined) return [];
    if (!verdict.ok) {
      return verdict.reason === "census_drop_unavailable" && verdict.until_ms !== null
        ? [{ kind: "census_drop", row: k.row, until_ms: verdict.until_ms }]
        : [];
    }
    const firstWeek = k.row === "quiet" && row.ceiling === true && w.first_week !== null;
    const mayCap = raw.available && countedAs(k.cls, raw.lock_s) === "authority";
    const away = awayHoldForOutcome(w, verdict.lock_s, verdict.solo, verdict.away_hold_until_ms, firstWeek);
    return [{ kind: "available", ...k, out: verdict, firstWeek, mayCap, away }];
  });
  if (entries.length === 0) return undefined;

  const clauses = [
    ...new Set(
      entries.map((e) => {
        const what = WAIT_WORDS.wait_kind[e.row];
        if (e.kind === "census_drop") return WAIT_WORDS.clause_census_drop(what, dateTimeWords(e.until_ms));
        if (e.out.lock_s === 0) return WAIT_WORDS.clause_at_once(what, e.out.quorum, e.out.keepers);
        if (e.out.capped) return WAIT_WORDS.clause_capped(what, durationWords(e.out.lock_s));
        if (e.out.quorum > 1) return WAIT_WORDS.clause_approvals_waits(what, e.out.quorum, durationWords(e.out.lock_s));
        return WAIT_WORDS.clause_waits(what, durationWords(e.out.lock_s));
      }),
    ),
  ];

  const available = entries.filter((e): e is AvailableEntry => e.kind === "available");
  const hasFirstWeek = available.some((e) => e.firstWeek);
  const uncappedLoud = available.some((e) => e.mayCap && !e.out.capped);
  const noticed = available.filter((e) => e.out.solo_notice).map((e) => WAIT_WORDS.wait_kind[e.row]);
  const heldAway = available.filter((e) => e.away !== null);
  const awayUntil = heldAway[0]?.away ?? null;

  return [
    `${WAIT_WORDS.before_review_prefix}${clauses.join("; ")}.`,
    hasFirstWeek && w.first_week !== null
      ? WAIT_WORDS.first_week(dateTimeWords(w.first_week.until_ms), durationWords(w.first_week.lock_s))
      : "",
    noticed.length > 0 ? WAIT_WORDS.solo_notice_for(listWords(noticed), noticed.length > 1) : "",
    awayUntil !== null
      ? WAIT_WORDS.away_hold_for(
          listWords(heldAway.map((e) => WAIT_WORDS.wait_kind[e.row])),
          heldAway.length > 1,
          dateTimeWords(awayUntil),
          w.away_now,
        )
      : "",
    uncappedLoud && w.past_cap_s > 0 ? WAIT_WORDS.past_cap_loud(durationWords(w.past_cap_s)) : "",
  ].join("");
}

export interface ComputedDirection {
  readonly cls: PolicyClass;
  readonly quiet: boolean;
  readonly line: string;
}

export interface ComputedFormEffect {
  readonly canQuiet: boolean;
  readonly summaryText: string;
  readonly intPreview?: {
    readonly current: number;
    readonly lower: ComputedDirection | null;
    readonly higher: ComputedDirection | null;
  };
}

function undoSentence(
  w: NonNullable<FoldState["change_waits"]>,
  row: PolicyRow,
  author: string,
  cls: PolicyClass,
): string {
  const rowId = changeWaitRowFor(cls, {}, row.key);
  const verdict = judgeDraftWait(w, { row: rowId, cls, key: row.key, author, at_ms: w.at_ms, quiet: null });
  if (!verdict.ok) return WAIT_WORDS.undo_unknown;
  if (verdict.lock_s === 0)
    return verdict.quorum > 1
      ? `${WAIT_WORDS.clause_at_once("Going back later", verdict.quorum, verdict.keepers)}.`
      : WAIT_WORDS.undo_at_once;
  if (verdict.quorum > 1) return WAIT_WORDS.undo_approvals_waits(verdict.quorum, durationWords(verdict.lock_s));
  return WAIT_WORDS.undo_waits(durationWords(verdict.lock_s));
}

const DERIVED_ROWS: ReadonlySet<string> = new Set(DERIVERS.flatMap((d) => d.rows));

/** What AWS stack settings a policy key's signature rolls via the install gate, or "nothing." when none. */
export function awsChangesLine(key: string): string {
  if (!DERIVED_ROWS.has(key)) return WAIT_WORDS.aws_changes_nothing;
  const target = DERIVED_AWS_EFFECT[key];
  if (target === undefined) return WAIT_WORDS.aws_changes_gate;
  const line = WAIT_WORDS.aws_changes_stack(target);
  if (key !== "intel.advisories.sbom_export" && key !== "intel.advisories.sbom_admin_account") return line;
  return `${line} ${SBOM_EXPORT_AWS_EFFECT}`;
}

function directionLine(
  w: NonNullable<FoldState["change_waits"]>,
  row: PolicyRow,
  author: string,
  action: string,
  forward: RowVerdict,
  reverse: RowVerdict,
): ComputedDirection | null {
  if (!forward.ok) return null;
  const fwdRow = changeWaitRowFor(forward.class, {}, row.key);
  const fwd = judgeDraftWait(w, { row: fwdRow, cls: forward.class, key: row.key, author, at_ms: w.at_ms, quiet: null });
  if (!fwd.ok) return null;
  const undo = reverse.ok ? undoSentence(w, row, author, reverse.class) : WAIT_WORDS.undo_at_once;
  const aws = awsChangesLine(row.key);
  const wait = durationWords(fwd.lock_s);
  let line: string;
  if (forward.class === "loud") {
    line =
      fwd.lock_s === 0
        ? WAIT_WORDS.effect_louder_now(action, undo, aws)
        : WAIT_WORDS.effect_louder_wait(action, wait, undo, aws);
  } else if (forward.class === "quiet") {
    line =
      fwd.lock_s === 0
        ? WAIT_WORDS.effect_quieter_now(action, undo, aws, WAIT_WORDS.clause_at_once("It", fwd.quorum, fwd.keepers))
        : WAIT_WORDS.effect_quieter_wait(action, wait, undo, aws);
  } else if (forward.class === "access") {
    line = WAIT_WORDS.effect_access_wait(action, wait, undo, aws);
  } else if (forward.class === "root") {
    line = WAIT_WORDS.effect_root_wait(action, wait, undo, aws);
  } else {
    line = WAIT_WORDS.effect_restraint_now(action, undo, aws);
  }
  return { cls: forward.class, quiet: forward.class === "quiet", line };
}

/** Computed per-change direction, wait, AWS effect and undo cost derived from `judgeDraftWait` and `row.classify`. */
export function computedFormEffect(
  state: FoldState,
  access: RowAccess,
  row: PolicyRow,
  before: Json,
): ComputedFormEffect | null {
  const w = state.change_waits;
  if (w === undefined) return null;
  const author = access.kind === "keeper" ? (access.keeper ?? "") : "";
  const reachable = keyWaitRows(row, before);
  const canQuiet = reachable.some((k) => k.cls === "quiet");
  const spec = checkSpec(row.check);
  if (row.shape === "value" && spec?.kind === "int" && typeof before === "number") {
    const lowerVal = Math.max(spec.min, before - 1);
    const higherVal = Math.min(spec.max, before + 1);
    const lower =
      lowerVal < before
        ? directionLine(
            w,
            row,
            author,
            "Lowering this value",
            row.classify({ op: "set", before, after: lowerVal }),
            row.classify({ op: "set", before: lowerVal, after: before }),
          )
        : null;
    const higher =
      higherVal > before
        ? directionLine(
            w,
            row,
            author,
            "Raising this value",
            row.classify({ op: "set", before, after: higherVal }),
            row.classify({ op: "set", before: higherVal, after: before }),
          )
        : null;
    const summaryText = [lower?.line, higher?.line].filter((x): x is string => x !== undefined).join(" ");
    return { canQuiet, summaryText, intPreview: { current: before, lower, higher } };
  }
  const summaryText = awsChangesLine(row.key);
  return { canQuiet, summaryText };
}

/** Computed wait for `scan.paused` from the fold's `judgeDraftWait`, never static prose. */
export function pauseWaitDuration(state: FoldState, access: RowAccess): string {
  const w = state.change_waits;
  const author = access.kind === "keeper" ? (access.keeper ?? "") : "";
  if (w !== undefined) {
    const out = judgeDraftWait(w, {
      row: "quiet",
      cls: "quiet",
      key: "scan.paused",
      author,
      at_ms: w.at_ms,
      quiet: null,
    });
    if (out.ok && out.lock_s > 0) return durationWords(out.lock_s);
  }
  const signed = state.policy["assurance.solo_locks"] ?? null;
  return durationWords(soloLockSeconds("quiet", signed));
}

/** Use the same quiet-change verdict for a rule, its editor and its pack. */
export function quietWait(state: FoldState | null, key = "rules.status"): string {
  const w = state?.change_waits;
  if (!w || state?.degraded !== null) return WAIT_WORDS.wait_unknown;
  const out = judgeDraftWait(w, { row: "quiet", cls: "quiet", key, author: "", at_ms: w.at_ms, quiet: null });
  if (!out.ok) return WAIT_WORDS.wait_unknown;
  if (out.lock_s === 0) return WAIT_WORDS.clause_at_once("", out.quorum, out.keepers).trim();
  const wait = durationWords(out.lock_s);
  return out.quorum > 1
    ? WAIT_WORDS.clause_approvals_waits("", out.quorum, wait).trim()
    : `waits ${wait} after signing`;
}

/** The wait summary for adding a deployer on `allowlists.deployer_principals`, qualified identically to `changeWaits`. */
export function deployerWait(state: FoldState): string | null {
  const w = state.change_waits;
  if (w === undefined) return null;
  const out = judgeDraftWait(w, {
    row: "quiet",
    cls: "quiet",
    key: "allowlists.deployer_principals",
    author: "",
    at_ms: w.at_ms,
    quiet: null,
  });
  if (!out.ok) {
    return out.reason === "census_drop_unavailable" && out.until_ms !== null
      ? WAIT_WORDS.deployer_census_drop(dateTimeWords(out.until_ms))
      : null;
  }
  const away = awayHoldForOutcome(w, out.lock_s, out.solo, out.away_hold_until_ms, w.first_week !== null);
  return [
    WAIT_WORDS.deployer_add(out.quorum, durationWords(out.lock_s)),
    w.first_week === null
      ? ""
      : WAIT_WORDS.first_week(dateTimeWords(w.first_week.until_ms), durationWords(w.first_week.lock_s)),
    out.solo_notice ? WAIT_WORDS.solo_notice_one : "",
    away === null ? "" : ` ${WAIT_WORDS.held_away(dateTimeWords(away))}`,
  ].join("");
}
