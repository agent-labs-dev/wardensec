import { createHash } from "node:crypto";
import { readBody } from "../authority/kernel/body.js";
import type { FoldInput, FoldState, InstallParamValue } from "../authority/kernel/fold.js";
import {
  EMPTY_VALUE_SHA256,
  type InstallParams,
  isGenesisSeal,
  type ParamsManifest,
  readInstallParams,
  STACK_TEMPLATES,
  type StackKey,
  TIME_BOXED_PARAMS,
} from "../authority/kernel/kinds/install-params.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { isGateZipVersion } from "../install/contract.js";
import {
  listedParameter,
  parameterAddressesConflict,
  supportsParameter,
  supportsParameterValue,
  validTrailChange,
} from "../install/parameter-changes.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { AdoptionProof } from "./adoption-proof.js";
import { GATE_STACK_NAMES } from "./api.js";
import { valueSha256 } from "./apply/params.js";
import type { JournalRecord } from "./journal.js";
import type { GateStore } from "./lease.js";
import {
  executionNonce,
  gateDecision,
  observationPending,
  readRecordExecution,
  recordDecision,
  refuseRecord,
} from "./record-refusal.js";

function staticRefusal(record: InstallParams, manifest: ParamsManifest): JournalRecord["refusal"] {
  for (const c of record.changes) {
    // The administrator applies base values. Only their signed hashes go to the readback.
    if (c.stack === "base") {
      const entry = manifest.templates.get(STACK_TEMPLATES.base)?.get(c.name);
      if (
        entry?.class !== "keeper" ||
        (!entry.public && c.shown !== null) ||
        isGenesisSeal(c.stack, c.name) ||
        record.expires_ms !== null ||
        TIME_BOXED_PARAMS.includes(c.name) ||
        manifest.time_boxed.includes(c.name)
      )
        return "GATE_PARAM_UNSUPPORTED";
      continue;
    }
    const value = c.shown ?? (c.after_sha256 === EMPTY_VALUE_SHA256 ? "" : null);
    if (value === null || !supportsParameterValue(c.stack, c.name, value)) return "GATE_PARAM_TRANSITION";
    if (record.expires_ms !== null || !listedParameter(manifest, c.stack, c.name, record.changes))
      return "GATE_PARAM_UNSUPPORTED";
  }
  return undefined;
}

interface StackParameters {
  readonly settled: boolean;
  readonly params: Readonly<Record<string, string>>;
}

/** Rebuild the writer's desired values from genesis and whole admitted records. The fold's latest
 * row alone loses the other changes in a batch, and an expired row omits its record. */
export async function signedRecordWriterParams(
  state: FoldState,
  input: FoldInput,
  ecs: boolean,
  store: GateStore,
  readManifest: (release: string) => Promise<ParamsManifest | null>,
  readLive: (stack: StackKey) => Promise<StackParameters | null>,
  writeDecisions = true,
) {
  const decisions = state.decisions.filter(
    (d) => d.kind === "install.params" && d.status === "applied" && !d.notice_held,
  );
  const refusals: JournalRecord[] = [];
  const held = new Map<string, Set<string> | "fixed">();
  const signedBefore = new Map<string, string>();
  const finished = new Set<string>();
  const result = (folded: FoldState) => {
    if (!hasReleaseAdoption(folded)) return { state: folded, refusals, held, signedBefore, finished };
    // Reconciliation must compare release-owned pins to the adoption, never to the earlier genesis snapshot.
    const params = folded.install_records.params.filter((p) => p.stack !== "gate" || !gateCodeNames.has(p.name));
    return {
      state: { ...folded, install_records: { ...folded.install_records, params } },
      refusals,
      held,
      signedBefore,
      finished,
    };
  };
  if (!decisions.length || state.degraded !== null) return result(state);
  const adopted = state.trust.adopted?.release_sha256;
  const manifest = adopted === undefined ? null : await readManifest(adopted);
  if (manifest === null) throw new Error("the install service could not verify the adopted parameter manifest");
  const byPosition = new Set(decisions.map((d) => d.seq));
  const walk = walkObjects(input.hub, input.mailbox);
  const bodies = new Map(
    [...walk.hub, ...walk.mailbox]
      .filter((c) => byPosition.has(c.seq))
      .map((c) => [valueSha256(c.record.body_c14n), c.record.body_c14n]),
  );
  const params = new Map<string, InstallParamValue>();
  for (const p of state.genesis?.params ?? []) {
    if (Object.hasOwn(STACK_TEMPLATES, p.stack))
      params.set(`${p.stack}.${p.name}`, {
        ...p,
        stack: p.stack as StackKey,
        by: null,
        until_ms: null,
        shown: valueSha256(p.shown) === p.value_sha256 ? p.shown : null,
      });
  }
  const stacks = new Map<StackKey, StackParameters | null | undefined>();
  const live = async (stack: StackKey) => {
    if (!stacks.has(stack)) stacks.set(stack, await readLive(stack).catch(() => undefined));
    return stacks.get(stack);
  };
  const previous = new Map<string, { sha: string; after: string; refusal: JournalRecord | null }>();
  for (const d of decisions.sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm))) {
    const body = readBody(bodies.get(d.body_sha256) ?? "");
    const record = body.ok ? readInstallParams(body.body) : null;
    if (!record) throw new Error("the install service could not verify the signed parameter record");
    const decision = await recordDecision(store, d.body_sha256);
    const recorded = decision?.outcome === "refused" ? decision : null;
    if (decision?.outcome === "applied") finished.add(d.body_sha256);
    const applied = finished.has(d.body_sha256);
    const started =
      !decision &&
      ((await observationPending(store, d.body_sha256)) ||
        (
          await Promise.all(
            [...new Set(record.changes.map((c) => c.stack))].map((stack) =>
              readRecordExecution(store, d.body_sha256, GATE_STACK_NAMES[stack]),
            ),
          )
        ).some(Boolean));
    let refusal = recorded?.refusal ?? (applied || started ? undefined : staticRefusal(record, manifest));
    for (const c of record.changes) {
      const signed = previous.get(`${c.stack}.${c.name}`);
      if (applied || started || signed?.after !== c.after_sha256) continue;
      const prior = signed.refusal;
      const attempt =
        prior || finished.has(signed.sha)
          ? null
          : await readRecordExecution(store, signed.sha, GATE_STACK_NAMES[c.stack]);
      const nonce = prior?.retry_nonce ?? (attempt && executionNonce(attempt));
      if (!nonce || !body.ok || body.header.nonce !== nonce) refusal ??= "GATE_PARAM_REAPPROVAL_INVALID";
    }
    if (
      !refusal &&
      !applied &&
      !started &&
      !validTrailChange(record.changes, params.get("hub.TrailLogGroupInAccount")?.shown)
    )
      refusal = "GATE_PARAM_TRANSITION";
    let unavailable = false;
    if (!refusal && !started) {
      for (const c of record.changes) {
        if (c.stack === "base") continue;
        if (!supportsParameter(manifest, state, ecs, c.stack, c.name, record.changes)) unavailable = true;
        const stack = await live(c.stack);
        if (stack === null) unavailable = true;
      }
    }
    if (unavailable && !refusal) {
      // An already settled change may be carried unchanged when its prerequisite ends. A journal
      // result alone authorizes no write: verify the values here and keep them fixed on every re-plan.
      const matches = await Promise.all(
        record.changes.map(async (c) => {
          const current = await live(c.stack);
          const value = current?.params[c.name];
          return current?.settled === true && value !== undefined && valueSha256(value) === c.after_sha256;
        }),
      );
      if (!applied) refusal = "GATE_PARAM_PREREQUISITE";
      else if (!matches.every(Boolean)) for (const c of record.changes) held.set(`${c.stack}.${c.name}`, "fixed");
    }
    if (
      !refusal &&
      !applied &&
      !started &&
      record.changes.some((c) => c.stack === "hub" && (c.name === "NoticeEmail" || c.name === "OwnerEmail"))
    ) {
      const address = (name: string) => {
        const change = record.changes.find((c) => c.stack === "hub" && c.name === name);
        return change ? { value_sha256: change.after_sha256, shown: change.shown } : params.get(`hub.${name}`);
      };
      if (parameterAddressesConflict(address("NoticeEmail"), address("OwnerEmail"))) refusal = "GATE_PARAM_TRANSITION";
    }
    const rejected = !refusal
      ? null
      : (recorded ??
        (writeDecisions
          ? await refuseRecord(store, d.body_sha256, refusal, true, gateDecision)
          : { record_sha256: d.body_sha256, outcome: "refused" as const, refusal }));
    for (const c of record.changes) {
      const key = `${c.stack}.${c.name}`;
      previous.set(key, { sha: d.body_sha256, after: c.after_sha256, refusal: rejected });
      if (rejected && listedParameter(manifest, c.stack, c.name, record.changes)) {
        held.set(key, "fixed");
      } else if (unavailable || refusal === "GATE_PARAM_PREREQUISITE") {
        const hashes = held.get(key) ?? new Set<string>();
        if (hashes !== "fixed") {
          hashes.add(c.after_sha256);
          held.set(key, hashes);
        }
        held.set(key, hashes);
      } else if (!refusal) held.delete(key);
    }
    if (rejected) {
      refusals.push(rejected);
      continue;
    }
    for (const c of record.changes) {
      if (!applied) signedBefore.set(`${d.body_sha256}:${c.stack}.${c.name}`, c.before_sha256);
      params.set(`${c.stack}.${c.name}`, {
        stack: c.stack,
        name: c.name,
        value_sha256: c.after_sha256,
        shown: c.shown,
        by: d.body_sha256,
        until_ms: null,
      });
    }
  }
  return result({ ...state, install_records: { ...state.install_records, params: [...params.values()] } });
}

const gateCodeKeys = ["GateZipKey", "GateZipVersion", "GateZipSha256"] as const;
export const gateCodeNames: ReadonlySet<string> = new Set<string>(gateCodeKeys);
type GateCodeParams = Readonly<Record<(typeof gateCodeKeys)[number], string>>;

export function hasReleaseAdoption(state: FoldState): boolean {
  return (
    state.status === "folded" &&
    state.degraded === null &&
    state.install_records.adoptions.some(
      (a) =>
        a.body_sha256 !== null && a.lane === "effective" && a.release_sha256 === state.trust.adopted?.release_sha256,
    )
  );
}

/** Gate code comes from the adopted manifest and the same immutable object whose bytes we verify. */
export async function adoptionWriterParams(
  state: FoldState,
  release: VerifiedRelease,
  readZip: (digest: string) => Promise<{ body: Uint8Array; versionId: string | null }>,
): Promise<GateCodeParams | Exclude<AdoptionProof, { kind: "proven" }>> {
  const read = "gate package" as const;
  if (!hasReleaseAdoption(state) || state.trust.adopted?.release_sha256 !== release.release_sha256)
    return { kind: "unread", read };
  const zip = release.text.files.find((line) => line.name === "wardensec-gate.zip");
  if (!zip) return { kind: "mismatch", read, expected: "present", observed: "absent" };
  const object = await readZip(zip.sha256).catch(() => null);
  if (object === null) return { kind: "unread", read };
  const observed = createHash("sha256").update(object.body).digest("hex");
  if (observed !== zip.sha256) return { kind: "mismatch", read, expected: zip.sha256, observed };
  if (object.body.length !== zip.bytes)
    return { kind: "mismatch", read, expected: String(zip.bytes), observed: String(object.body.length) };
  if (!isGateZipVersion(object.versionId)) return { kind: "unread", read };
  return { GateZipKey: "stock", GateZipVersion: object.versionId, GateZipSha256: zip.sha256 } as const;
}
