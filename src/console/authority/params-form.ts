import { createHash } from "node:crypto";
import { type AuthorityClass, readBody } from "../../authority/kernel/body.js";
import { hasHiddenChar } from "../../authority/kernel/canon.js";
import type { Warrant } from "../../authority/kernel/describe.js";
import type { FoldState, InstallParamValue } from "../../authority/kernel/fold.js";
import {
  isAdminSwitch,
  isGenesisSeal,
  OWNER_PARAMS,
  type ParamChange,
  type ParamEffect,
  type ParamsManifest,
  paramWait,
  readInstallParams,
  STACK_TEMPLATES,
  type StackKey,
  TIME_BOXED_PARAMS,
} from "../../authority/kernel/kinds/install-params.js";
import { GATE_DRIFT_PARAMS } from "../../gate/derived/index.js";
import {
  changedWith,
  listedParameter,
  parameterAddressesConflict,
  supportsParameter,
  supportsParameterValue,
  validTrailChange,
} from "../../install/parameter-changes.js";
import { formValue } from "../http.js";
import type { JournalEntry } from "../pages/settings/state.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { authorityDraftPath } from "./draft-form.js";

// Install › Parameters: one `install.params` change for one keeper parameter of the adopted release's params.json.
// The form names the stack, the parameter, the value the keeper typed and the value hash the page showed as the one
// in force; everything else is the ledger's or the release's own. The value before is the fold's newest effective
// signed value (genesis's snapshot, then each install.params record), which is what the gate carries; a page that
// showed another one is stale and drafts nothing. The effect and the class are computed from that release's
// params.json for the review only: the kernel recomputes both and refuses a body that disagrees. Nothing here signs,
// writes or decides.

export const PARAMS_DRAFT_ACTION = authorityDraftPath("install.params");
/** The field every Install › Parameters form carries, so the draft route knows the form is one. */
export const PARAMS_FORM_FIELD = "param_form";
/** The longest value the record can carry in clear (the kernel's `shown` bound). */
export const PARAM_VALUE_MAX = 200;
/**
 * How a row can change: by this form, never (fixed after genesis), by the signed setting the gate derives it from, or
 * only by the AWS administrator's own stack edit (an administrator's switch, which no record signs).
 */
export type ParamControl = "change" | "fixed" | "setting" | "not_public" | "admin" | "unavailable";

export interface ParamRow {
  readonly stack: StackKey;
  readonly name: string;
  readonly effect: ParamEffect;
  readonly cls: AuthorityClass;
  /** Widening it adds a principal who may change Warden, or it is the owner address: its root wait is the long one. */
  readonly long: boolean;
  readonly time_boxed: boolean;
  readonly control: ParamControl;
  /** A signed parameter edited by another row's form, still compared with the running stack. */
  readonly changedWith?: string;
  /** The newest effective signed value, or null when the ledger has signed none. */
  readonly signed: InstallParamValue | null;
}

/** sha256 of the empty value: the value before when the ledger has signed none. */
export const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const sha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const STACKS = Object.keys(STACK_TEMPLATES) as StackKey[];
const DERIVED_BY_GATE: ReadonlySet<string> = new Set<string>(GATE_DRIFT_PARAMS);

/** The anchor of a parameter's row, which the design's named rows link to. */
export function paramAnchor(stack: StackKey, name: string): string {
  return `param-${stack}-${name}`;
}

export function stackPresent(installed: ReadonlySet<string> | null, stack: StackKey): boolean {
  return installed?.has(STACK_TEMPLATES[stack].slice("wardensec-".length, -".yaml".length)) === true;
}

/** Every keeper parameter of the release's params.json, by stack then name, with what is in force and how it changes. */
export function paramRows(
  manifest: ParamsManifest,
  state: FoldState,
  hosting?: "ecs",
  installed?: ReadonlySet<string> | null,
): readonly ParamRow[] {
  const rows: ParamRow[] = [];
  const ecs =
    hosting === "ecs" ||
    (state.genesis?.params ?? []).some(
      (p) => p.stack === "hub" && p.name === "Hosting" && p.value_sha256 === sha256("ecs"),
    );
  for (const stack of STACKS) {
    const entries = manifest.templates.get(STACK_TEMPLATES[stack]);
    if (entries === undefined) continue;
    for (const name of [...entries.keys()].sort()) {
      const e = entries.get(name);
      if (e === undefined || e.class !== "keeper") continue;
      const time_boxed = TIME_BOXED_PARAMS.includes(name) || manifest.time_boxed.includes(name);
      const primary = changedWith(stack, name);
      const paired = primary !== null && e.public && !time_boxed && listedParameter(manifest, stack, primary);
      const unavailable =
        !supportsParameter(manifest, state, ecs, stack, name) ||
        (installed !== undefined && !stackPresent(installed, stack));
      const control: ParamControl = isGenesisSeal(stack, name)
        ? "fixed"
        : isAdminSwitch(stack, name)
          ? "admin"
          : paired || DERIVED_BY_GATE.has(`${stack}.${name}`)
            ? "setting"
            : !e.public
              ? "not_public"
              : unavailable
                ? "unavailable"
                : "change";
      // The kernel's own judgement of the wait, so the row says what the record will wait.
      const wait = paramWait(name, e.effect);
      rows.push(
        Object.freeze({
          stack,
          name,
          effect: e.effect,
          cls: wait.cls,
          long: wait.long,
          time_boxed,
          control,
          ...(paired ? { changedWith: primary } : {}),
          signed: state.install_records.params.find((p) => p.stack === stack && p.name === name) ?? null,
        }),
      );
    }
  }
  return rows;
}

export function previousRefusal(
  record: string | null | undefined,
  records: readonly JournalEntry[] | null | undefined,
) {
  return records?.find(
    (r) =>
      r.record_sha256 === record &&
      r.outcome === "refused" &&
      typeof r.retry_nonce === "string" &&
      /^[A-Za-z0-9_-]{22}$/.test(r.retry_nonce),
  );
}

export interface ParamsForm {
  readonly stack: StackKey;
  readonly name: string;
  /** Exactly what the keeper typed. */
  readonly value: string;
  /** The value hash the page showed as the one in force. */
  readonly before: string;
  readonly refusedRecord?: string;
  readonly trailLocation?: "local" | "other";
  /** Hours in force, for a time-boxed parameter; null when the form carried none. */
  readonly hours: number | null;
}

/** The form's own fields, or null when one is missing or malformed. The value is taken exactly as typed. */
export function readParamsForm(form: URLSearchParams | null): ParamsForm | null {
  const stack = formValue(form, "stack", 32);
  const name = formValue(form, "name", 64);
  const value = formValue(form, "value", 4 * PARAM_VALUE_MAX);
  const before = formValue(form, "before", 64);
  if (
    stack === null ||
    !Object.hasOwn(STACK_TEMPLATES, stack) ||
    name === null ||
    !/^[A-Za-z][A-Za-z0-9]{0,63}$/.test(name)
  ) {
    return null;
  }
  if (value === null || before === null || !/^[0-9a-f]{64}$/.test(before)) return null;
  const h = form?.getAll("hours") ?? [];
  let hours: number | null = null;
  if (h.length > 1) return null;
  if (h.length === 1 && h[0] !== "") {
    if (!/^[0-9]{1,2}$/.test(h[0] ?? "")) return null;
    hours = Number(h[0]);
  }
  const refused = form?.getAll("refused_record") ?? [];
  if (refused.length > 1 || (refused.length === 1 && !/^[a-f0-9]{64}$/.test(refused[0] ?? ""))) return null;
  const locations = form?.getAll("trail_location") ?? [];
  const location = locations[0];
  if (
    locations.length &&
    (locations.length !== 1 ||
      stack !== "hub" ||
      name !== "TrailLogGroupName" ||
      (location !== "local" && location !== "other"))
  )
    return null;
  return {
    stack: stack as StackKey,
    name,
    value,
    before,
    hours,
    ...(refused[0] ? { refusedRecord: refused[0] } : {}),
    ...(location === "local" || location === "other" ? { trailLocation: location } : {}),
  };
}

export const PARAMS_FORM_REFUSALS = Object.freeze([
  "params_unread",
  "param_unknown",
  "param_fixed",
  "param_admin_switch",
  "param_setting",
  "param_not_public",
  "param_unavailable",
  "param_stale",
  "bad_value",
  "no_change",
  "param_expires",
  "param_owner_required",
  "param_notice_is_owner",
  "console_behind",
  "console_unknown",
] as const);
export type ParamsFormRefusal = (typeof PARAMS_FORM_REFUSALS)[number];

export type ParamsFormOutcome =
  | {
      readonly ok: true;
      readonly cls: AuthorityClass;
      readonly long: boolean;
      /** The kind's own fields as JSON text, for draftAuthority. */
      readonly fields: string;
      /** One prior value per change for the warrant, null when unavailable. */
      readonly before: readonly (string | null)[];
      readonly row: ParamRow;
      readonly retryNonce?: string;
    }
  | { readonly ok: false; readonly refusal: ParamsFormRefusal };

/**
 * Why this console may sign no setting now, or null. A setting is written for the adopted release. A console of another
 * release cannot read that record, and from then on it can sign nothing, not even the repair. A console that plans
 * deployments must therefore know which release it runs. A difference in trust files alone does not matter here.
 */
export function settingsHold(
  authority: Pick<AuthorityConsoleDeps, "release" | "reviewDeploymentSetting"> | undefined,
  state: FoldState,
): "console_behind" | "console_unknown" | null {
  const adopted = state.trust.adopted?.release_sha256;
  if (authority === undefined || adopted === undefined) return null;
  const running = authority.release?.release_sha256;
  if (running === undefined) return authority.reviewDeploymentSetting === undefined ? null : "console_unknown";
  return running === adopted ? null : "console_behind";
}

const no = (refusal: ParamsFormRefusal): ParamsFormOutcome => ({ ok: false, refusal });

/**
 * One parameter's change as `install.params` fields. `release_sha256` is the adopted release whose params.json
 * `manifest` is. The stack must be present in the install inventory.
 */
export function paramsForm(
  state: FoldState,
  release_sha256: string,
  manifest: ParamsManifest | null,
  input: ParamsForm,
  installed: ReadonlySet<string> | null,
  hosting?: "ecs",
  journal?: readonly JournalEntry[] | null,
  priorBody?: string | null,
): ParamsFormOutcome {
  if (manifest === null) return no("params_unread");
  const row = paramRows(manifest, state, hosting, installed ?? null).find(
    (r) => r.stack === input.stack && r.name === input.name,
  );
  if (row === undefined) return no("param_unknown");
  if (row.control === "fixed") return no("param_fixed");
  if (row.control === "admin") return no("param_admin_switch");
  if (row.control === "setting") return no("param_setting");
  if (row.control === "not_public") return no("param_not_public");
  if (row.control === "unavailable") return no("param_unavailable");
  const before_sha256 = row.signed?.value_sha256 ?? EMPTY_SHA256;
  if (input.before !== before_sha256) return no("param_stale");
  const v = input.value;
  if ([...v].length > PARAM_VALUE_MAX || hasHiddenChar(v) || !supportsParameterValue(row.stack, row.name, v))
    return no("bad_value");
  const after_sha256 = sha256(v);
  if (journal?.some((r) => r.record_sha256 === row.signed?.by && r.outcome === "pending")) return no("params_unread");
  const previous = previousRefusal(row.signed?.by, journal);
  if (input.refusedRecord && input.refusedRecord !== previous?.record_sha256) return no("param_stale");
  const retryNonce = input.refusedRecord && after_sha256 === before_sha256 ? previous?.retry_nonce : undefined;
  if (after_sha256 === before_sha256 && !retryNonce) return no("no_change");
  if (OWNER_PARAMS.includes(row.name) && after_sha256 === EMPTY_SHA256) return no("param_owner_required");
  if (row.stack === "hub" && v !== "" && noticeMeetsOwner(state, row.name, v)) return no("param_notice_is_owner");
  if (input.hours !== null) return no("param_expires");
  let signedBefore = before_sha256;
  let retriedFlag: ParamChange | undefined;
  if (retryNonce) {
    if (!priorBody || sha256(priorBody) !== row.signed?.by) return no("param_stale");
    const prior = readBody(priorBody);
    const original = prior.ok ? readInstallParams(prior.body)?.changes : undefined;
    const change = original?.find((c) => c.stack === row.stack && c.name === row.name);
    retriedFlag = original?.find((c) => c.stack === "hub" && c.name === "TrailLogGroupInAccount");
    if (change?.after_sha256 !== after_sha256) return no("param_stale");
    signedBefore = change.before_sha256;
  }
  const before = [retryNonce || row.signed === null ? null : shownBefore(row.signed)];
  const changes: ParamChange[] = [
    {
      stack: row.stack,
      name: row.name,
      before_sha256: signedBefore,
      after_sha256,
      shown: v === "" ? null : v,
      effect: row.effect,
    },
  ];
  if (row.stack === "hub" && row.name === "TrailLogGroupName" && (input.trailLocation || retriedFlag)) {
    const name = "TrailLogGroupInAccount";
    const prior = state.install_records.params.find((p) => p.stack === "hub" && p.name === name);
    const old = prior && clearBefore(prior);
    if (!prior || (old !== "true" && old !== "false")) return no("params_unread");
    const shown = input.trailLocation ? String(input.trailLocation === "local") : old;
    if (retryNonce && shown !== old) return no("param_stale");
    if (shown !== old || retriedFlag) {
      const spec = manifest.templates.get(STACK_TEMPLATES.hub)?.get(name);
      if (
        !spec ||
        spec.effect !== row.effect ||
        !supportsParameter(manifest, state, hosting === "ecs", "hub", name, changes)
      )
        return no("param_unavailable");
      changes.push({
        stack: "hub",
        name,
        before_sha256: retriedFlag?.before_sha256 ?? prior.value_sha256,
        after_sha256: sha256(shown),
        shown,
        effect: spec.effect,
      });
      before.push(retryNonce ? null : old);
    }
    if (!validTrailChange(changes, old)) return no("bad_value");
  }
  const fields = JSON.stringify({ release_sha256, changes, expires: null });
  return { ok: true, cls: row.cls, long: row.long, fields, before, row, ...(retryNonce ? { retryNonce } : {}) };
}

/**
 * True when `value` for the hub's NoticeEmail would be the signed OwnerEmail, or for the hub's OwnerEmail would be the
 * signed NoticeEmail. Compared by hash, as the kernel does, and by clear value without regard to case, since a mail
 * endpoint in another case is the same mailbox.
 */
function noticeMeetsOwner(state: FoldState, name: string, value: string): boolean {
  const other = name === "NoticeEmail" ? "OwnerEmail" : name === "OwnerEmail" ? "NoticeEmail" : null;
  if (other === null) return false;
  const p = state.install_records.params.find((x) => x.stack === "hub" && x.name === other);
  return parameterAddressesConflict(p, { value_sha256: sha256(value), shown: value });
}

/** The clear value a signed value carries, when it hashes to it; the empty value when it is the empty hash. */
function clearBefore(p: InstallParamValue): string | null {
  if (p.shown !== null && sha256(p.shown) === p.value_sha256) return p.shown;
  return p.value_sha256 === EMPTY_SHA256 ? "" : null;
}

/**
 * The value before as the warrant prints it: its clear form when a record could carry it, else null, which the kernel
 * and the signer print as not shown beside its hash. Genesis's snapshot may hold a longer value than a record shows,
 * and the warrant refuses a clear value past that bound, so passing it would leave the change unsignable.
 */
function shownBefore(p: InstallParamValue): string | null {
  const clear = clearBefore(p);
  return clear !== null && [...clear].length <= PARAM_VALUE_MAX ? clear : null;
}

/** The review's words for each change: the warrant's own rows for it, so the console and the signer say the same. */
export function paramsChangeWords(w: Warrant): string {
  return w.rows
    .filter((r) => /^Setting [0-9]+: /.test(r.label))
    .map((r) => `${r.label}: ${r.value}.`)
    .join(" ");
}
