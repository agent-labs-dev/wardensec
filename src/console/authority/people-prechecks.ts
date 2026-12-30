import {
  type AssuranceKeeper,
  censusAtFloor,
  effectiveFloor,
  FLOOR_ROWS,
  type FloorRow,
  maxClass,
  meetable,
  meetsFloor,
} from "../../authority/kernel/assurance.js";
import type { AuthorityKind } from "../../authority/kernel/body.js";
import { settingValueText } from "../../authority/kernel/describe.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { freezeInForce } from "../../authority/kernel/freeze.js";
import { keeperViews } from "../../authority/kernel/keepers.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import {
  CONFIGURED_CLASSES,
  type ConfiguredQuorums,
  census,
  checkQuorumSet,
  DEFAULT_QUORUMS,
  type KeeperView,
  quorumNeed,
} from "../../authority/kernel/quorum.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { KEY_CLASSES, type KeyClass } from "../../authority/kernel/webauthn.js";
import { wholeSecondNow } from "../../authority/time.js";
import { KEY_CLASS_SHORT } from "../../authority/words/keyclass.js";
import { INVITE_EMAIL_WORDS } from "../words/invite-email.js";
import { PEOPLE_WORDS } from "../words/settings.js";

// Pre-draft trust checks for Settings › People and its authority draft routes.
// Reuses the kernel's pure quorum, assurance and freeze functions without altering the kernel contract.

export interface ApproverRef {
  readonly keeper_id: string;
  readonly display: string;
}

export type FloorPolicyKey = `assurance.key_floor.${FloorRow}`;

export type PeoplePrecheckAction =
  | { readonly kind: "keeper.remove"; readonly keeper_id: string }
  | { readonly kind: "credential.revoke"; readonly credential_id: string }
  | { readonly kind: "credential.freeze"; readonly credential_id: string }
  | { readonly kind: "trust.restrict"; readonly deny_aaguids: readonly string[] }
  | { readonly kind: "quorum.set"; readonly quorums: ConfiguredQuorums }
  | { readonly kind: "policy.change"; readonly key: FloorPolicyKey; readonly value: KeyClass };

export type PeoplePrecheckCode = "last_approver" | "last_credential" | "quorum_exceeds_keepers" | "floor_unmeetable";

export type PeoplePrecheckResult =
  | {
      readonly allowed: true;
      readonly remainingApprovers: readonly ApproverRef[];
      readonly remainingCredentialsForSubject: number;
      /** A plain warning shown beside an allowed change (freezing the last approving passkey). */
      readonly warning?: string;
    }
  | {
      readonly allowed: false;
      readonly code: PeoplePrecheckCode;
      readonly whatToAddFirst: string;
      readonly remainingApprovers: readonly ApproverRef[];
    };

export interface FloorPrecheckSummary {
  readonly blocked: readonly { readonly value: KeyClass; readonly label: string; readonly whatToAddFirst: string }[];
  readonly anyAllowed: boolean;
}

const FLOOR_POLICY_KEYS: ReadonlySet<string> = new Set(FLOOR_ROWS.map((row) => `assurance.key_floor.${row}`));

/** Whether a policy key is one of the assurance key-floor rows. */
export function isFloorPolicyKey(key: string): key is FloorPolicyKey {
  return FLOOR_POLICY_KEYS.has(key);
}

/** Credential ids with a freeze in force at `nowMs` (or at the fold's time when `nowMs` is omitted). */
export function activeFreezes(state: FoldState, nowMs?: number): ReadonlySet<string> {
  const now = nowMs === undefined ? null : wholeSecondNow(nowMs);
  const out = new Set<string>();
  for (const f of state.freezes) {
    if (!f.in_force) continue;
    if (now === null || freezeInForce(f, now).in_force) out.add(f.credential_id);
  }
  return out;
}

function readPolicy(state: FoldState): (key: string) => Json {
  return (key) => (Object.hasOwn(state.policy, key) ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] ?? null));
}

function approversAt(state: FoldState, views: readonly KeeperView[], floor: KeyClass): readonly ApproverRef[] {
  const displays = new Map(state.roster.keepers.map((k) => [k.keeper_id, k.display]));
  const out: ApproverRef[] = [];
  for (const k of views) {
    if (k.state !== "confirmed") continue;
    if (!k.credentials.some((c) => c.state === "live" && meetsFloor(c.key_class, floor))) continue;
    out.push({ keeper_id: k.keeper_id, display: displays.get(k.keeper_id) ?? k.keeper_id });
  }
  return out;
}

/** Plain-word line naming who can still approve after a proposed change. */
export function afterChangeLine(remainingApprovers: readonly ApproverRef[]): string {
  if (remainingApprovers.length === 0) return PEOPLE_WORDS.precheck_after_none;
  const names = remainingApprovers.map((a) => a.display).join(", ");
  return PEOPLE_WORDS.precheck_after_some(names, remainingApprovers.length);
}

/**
 * Computes who can still approve after a proposed People / Passkey / Approvals / Key-floor change,
 * and refuses total lockout or kernel-refused quorum/floor changes before a draft record is created.
 */
export function precheckPeopleChange(
  state: FoldState,
  action: PeoplePrecheckAction,
  nowMs?: number,
): PeoplePrecheckResult {
  const read = readPolicy(state);
  const authFloor = effectiveFloor("authority", read);
  const views = keeperViews(state.roster, activeFreezes(state, nowMs));

  switch (action.kind) {
    case "keeper.remove": {
      const k = census(views, action.keeper_id, authFloor);
      const need = quorumNeed("keeper.remove", "root", k, state.quorums);
      const afterViews = views.map((v) => (v.keeper_id === action.keeper_id ? { ...v, state: "removed" as const } : v));
      const remainingApprovers = approversAt(state, afterViews, authFloor);
      if (!need.available || remainingApprovers.length === 0) {
        return {
          allowed: false,
          code: "last_approver",
          whatToAddFirst: PEOPLE_WORDS.precheck_last_approver,
          remainingApprovers,
        };
      }
      return { allowed: true, remainingApprovers, remainingCredentialsForSubject: 0 };
    }
    case "credential.revoke":
    case "credential.freeze": {
      let ownerId: string | null = null;
      const afterViews = views.map((v) => ({
        ...v,
        credentials: v.credentials.map((c) => {
          if (c.credential_id !== action.credential_id) return c;
          ownerId = v.keeper_id;
          const next =
            action.kind === "credential.revoke"
              ? ("revoked" as const)
              : c.state === "live"
                ? ("frozen" as const)
                : c.state;
          return { ...c, state: next };
        }),
      }));
      const remainingApprovers = approversAt(state, afterViews, authFloor);
      const subjectView = ownerId === null ? undefined : afterViews.find((v) => v.keeper_id === ownerId);
      const remainingCredentialsForSubject =
        subjectView === undefined ? 0 : subjectView.credentials.filter((c) => c.state === "live").length;
      if (remainingApprovers.length === 0) {
        // A freeze ends by itself (the kernel lapses it 72 hours after its position), so it stays draftable for
        // the emergency it exists for; it warns plainly instead of refusing. A revoke is permanent and refuses.
        if (action.kind === "credential.freeze") {
          return {
            allowed: true,
            remainingApprovers,
            remainingCredentialsForSubject,
            warning: PEOPLE_WORDS.precheck_freeze_last,
          };
        }
        return {
          allowed: false,
          code: "last_credential",
          whatToAddFirst: PEOPLE_WORDS.precheck_last_credential,
          remainingApprovers: [],
        };
      }
      return { allowed: true, remainingApprovers, remainingCredentialsForSubject };
    }
    case "trust.restrict": {
      // Mirror the kernel: only a credential whose attestation verified the denied model is distrusted.
      const deny = new Set([...state.roster.deny_aaguids, ...action.deny_aaguids]);
      const verifiedModel = new Map<string, string>();
      for (const k of state.roster.keepers) {
        for (const c of k.credentials) {
          if (c.attestation.status === "verified") verifiedModel.set(c.credential_id, c.attestation.model);
        }
      }
      const afterViews = views.map((v) => ({
        ...v,
        credentials: v.credentials.map((c) =>
          c.state === "live" && deny.has(verifiedModel.get(c.credential_id) ?? "")
            ? { ...c, state: "distrusted" as const }
            : c,
        ),
      }));
      const remainingApprovers = approversAt(state, afterViews, authFloor);
      if (approversAt(state, views, authFloor).length > 0 && remainingApprovers.length === 0) {
        return {
          allowed: false,
          code: "last_credential",
          whatToAddFirst: PEOPLE_WORDS.precheck_last_credential,
          remainingApprovers: [],
        };
      }
      return { allowed: true, remainingApprovers, remainingCredentialsForSubject: 0 };
    }
    case "quorum.set": {
      const k = census(views);
      const current: ConfiguredQuorums = { ...DEFAULT_QUORUMS, ...state.quorums };
      const check = checkQuorumSet(action.quorums, current, k);
      const remainingApprovers = approversAt(state, views, authFloor);
      if (!check.ok && check.reason === "quorum_exceeds_keepers") {
        const requested = Math.max(...CONFIGURED_CLASSES.map((c) => action.quorums[c]));
        return {
          allowed: false,
          code: "quorum_exceeds_keepers",
          whatToAddFirst: PEOPLE_WORDS.precheck_quorum_exceeds(k, requested),
          remainingApprovers,
        };
      }
      return { allowed: true, remainingApprovers, remainingCredentialsForSubject: 0 };
    }
    case "policy.change": {
      const row = action.key.slice("assurance.key_floor.".length) as FloorRow;
      const effBefore = effectiveFloor(row, read);
      const effAfter = row === "authority" ? action.value : maxClass(action.value, authFloor);
      const assuranceKeepers: readonly AssuranceKeeper[] = views.map((v) => ({
        confirmed: v.state === "confirmed",
        live: v.credentials.filter((c) => c.state === "live").map((c) => c.key_class ?? KEY_CLASSES[0]),
        frozen: v.credentials.filter((c) => c.state === "frozen").map((c) => c.key_class ?? KEY_CLASSES[0]),
      }));
      const remainingApprovers = approversAt(state, views, effAfter);
      if (!meetable(assuranceKeepers, effBefore, effAfter)) {
        const required = Math.min(2, censusAtFloor(assuranceKeepers, effBefore));
        return {
          allowed: false,
          code: "floor_unmeetable",
          whatToAddFirst: PEOPLE_WORDS.precheck_floor_unmeetable(required, KEY_CLASS_SHORT[effAfter]),
          remainingApprovers,
        };
      }
      return { allowed: true, remainingApprovers, remainingCredentialsForSubject: 0 };
    }
  }
}

/** Pre-checks every alternative value of an assurance key-floor row for Settings forms before Review. */
export function floorPrecheckSummary(state: FoldState, key: FloorPolicyKey, nowMs?: number): FloorPrecheckSummary {
  const raw = readPolicy(state)(key);
  const current: KeyClass =
    typeof raw === "string" && (KEY_CLASSES as readonly string[]).includes(raw) ? (raw as KeyClass) : KEY_CLASSES[0];
  const blocked: { readonly value: KeyClass; readonly label: string; readonly whatToAddFirst: string }[] = [];
  let anyAllowed = false;
  for (const value of KEY_CLASSES) {
    if (value === current) continue;
    const res = precheckPeopleChange(state, { kind: "policy.change", key, value }, nowMs);
    if (res.allowed) anyAllowed = true;
    else blocked.push({ value, label: settingValueText(key, value), whatToAddFirst: res.whatToAddFirst });
  }
  return { blocked, anyAllowed };
}

/** Pre-draft trust refusal for People/Passkey/Approvals actions before calling draftAuthority, or null when allowed. */
export function peoplePrecheckRefusal(
  state: FoldState,
  kind: AuthorityKind,
  fields: string,
  nowMs: number,
): string | null {
  // The route leaves an invite's fields empty when the typed address is one no sign-in can be made for.
  if ((kind === "keeper.invite" || kind === "people.set") && fields === "") return INVITE_EMAIL_WORDS.refused;
  if (
    kind !== "keeper.remove" &&
    kind !== "credential.revoke" &&
    kind !== "credential.freeze" &&
    kind !== "trust.restrict" &&
    kind !== "quorum.set"
  ) {
    return null;
  }
  const parsed = parseStrict(fields);
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const f = parsed.value;
  if (kind === "keeper.remove" && typeof f.keeper_id === "string") {
    const res = precheckPeopleChange(state, { kind, keeper_id: f.keeper_id }, nowMs);
    return res.allowed ? null : res.whatToAddFirst;
  }
  if ((kind === "credential.revoke" || kind === "credential.freeze") && typeof f.credential_id === "string") {
    const res = precheckPeopleChange(state, { kind, credential_id: f.credential_id }, nowMs);
    return res.allowed ? null : res.whatToAddFirst;
  }
  if (kind === "trust.restrict" && Array.isArray(f.deny_aaguids)) {
    const deny = (f.deny_aaguids as readonly unknown[]).filter((a): a is string => typeof a === "string");
    if (deny.length > 0 && deny.length === (f.deny_aaguids as readonly unknown[]).length) {
      const res = precheckPeopleChange(state, { kind, deny_aaguids: deny }, nowMs);
      return res.allowed ? null : res.whatToAddFirst;
    }
    return null;
  }
  if (kind === "quorum.set") {
    const raw = isObject(f.quorum ?? null) ? (f.quorum as Readonly<Record<string, Json>>) : f;
    if (CONFIGURED_CLASSES.every((c) => typeof raw[c] === "number")) {
      const quorums: ConfiguredQuorums = {
        quiet: raw.quiet as number,
        access: raw.access as number,
        root: raw.root as number,
        defend: raw.defend as number,
      };
      const res = precheckPeopleChange(state, { kind, quorums }, nowMs);
      return res.allowed ? null : res.whatToAddFirst;
    }
  }
  return null;
}
