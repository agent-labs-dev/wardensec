import { FACT_PARAMETERS, RUNTIME_GATE_PARAMS } from "../gate/api.js";
import { STACK_NAMES } from "../install/contract.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { RuntimePublication } from "../runtime/ecs-runtime-inputs.js";
import { printable } from "./dispatch-surface.js";
import type { GateClient } from "./gate-client.js";
import type { Journal } from "./journal.js";

// A11e's read of the runtime settings the install service renders for the verified release: a preview of
// wardensec-ecs that is never applied. Every way it can fail is named, so the person reads the cause.

export type RuntimeReview = { ok: true; derived: Record<string, string> } | { ok: false; reason: string };

const short = (sha: string) => printable(sha, 16).slice(0, 16);

/**
 * The preview's request carries setup's own values and the hashes of every source of the rendered settings. Facts
 * (the install id among them) are the install service's own: they are not sent, and the answer must show the same.
 */
export async function reviewRuntimeInputs(
  gate: GateClient,
  release: VerifiedRelease,
  templateSha256: string,
  parameters: Readonly<Record<string, string>>,
  publication: RuntimePublication,
): Promise<RuntimeReview> {
  const keeper = Object.fromEntries(Object.entries(parameters).filter(([name]) => !FACT_PARAMETERS.includes(name)));
  const read = await gate.send({
    op: "plan",
    stack: STACK_NAMES.runtime,
    release_sha256: release.release_sha256,
    index_chain: [],
    keeper_params: keeper,
    preview: true,
    runtime_publication: publication,
  });
  if (!read.ok) {
    if (
      read.code === "GATE_PLAN_STALE" &&
      /^Runtime (?:source list|source (?:[A-Za-z0-9]+\.)+[A-Za-z0-9]+) differs from the approved plan\.$/.test(
        read.detail,
      )
    )
      throw new Error(read.detail);
    return { ok: false, reason: `the install service refused the preview: ${read.code}: ${printable(read.detail)}` };
  }
  if (read.op !== "plan") return { ok: false, reason: "the install service answered another operation" };
  const plan = read.plan;
  if (plan.stack !== STACK_NAMES.runtime)
    return { ok: false, reason: `the preview names stack ${printable(plan.stack, 64)}, not ${STACK_NAMES.runtime}` };
  if (plan.change_set_arn !== "") return { ok: false, reason: "the preview kept a change set" };
  if (plan.release_sha256 !== release.release_sha256)
    return {
      ok: false,
      reason: `the preview is for release ${short(plan.release_sha256)}, not ${short(release.release_sha256)}`,
    };
  if (plan.template.raw_sha256 !== templateSha256)
    return { ok: false, reason: "the preview's template is not the approved wardensec-ecs template" };
  if (plan.refusals.length !== 0) {
    const first = plan.refusals[0];
    return {
      ok: false,
      reason: `the preview carries refusals: ${printable(first?.code ?? "", 64)}: ${printable(first?.detail ?? "")}`,
    };
  }
  for (const name of Object.keys(parameters).filter((key) => FACT_PARAMETERS.includes(key))) {
    // A fact the preview shows must be the plan's; one it does not show is proven from its stack when A11e submits.
    const row = plan.params.find((param) => param.name === name);
    if (row !== undefined && row.shown !== null && row.shown !== parameters[name])
      return { ok: false, reason: `the install service's ${name} is not the approved plan's` };
  }
  const derived: Record<string, string> = {};
  for (const key of RUNTIME_GATE_PARAMS) {
    const row = plan.params.find(({ name }) => name === key);
    if (!row || row.class !== "derived" || row.shown === null)
      return { ok: false, reason: `the preview does not show the derived ${key}` };
    derived[key] = row.shown;
  }
  const expected: Readonly<Record<string, string | undefined>> = {
    ReleaseSha256: release.release_sha256,
    ReleaseSeq: String(release.text.seq),
    ReleaseVersion: release.text.release.replace(/^v/, ""),
    KernelSha256: release.manifest.files["authority-kernel.js"]?.sha256,
    ImageDigest: release.text.image.index,
  };
  for (const [key, value] of Object.entries(expected))
    if (derived[key] !== value) return { ok: false, reason: `the preview's ${key} is not the verified release's` };
  return { ok: true, derived };
}

/** A11e's refusal, said and journaled with its cause before anything is submitted. */
export function refuseRuntimeReview(
  journal: Pick<Journal, "append">,
  stderr: (text: string) => void,
  reason: string,
  now: Date,
): void {
  const line = `A11e could not read the runtime settings for this verified release: ${reason}. Nothing was submitted.`;
  journal.append({ act_id: "A11e", event: "failed", status: "A11E_RUNTIME_UNREAD", reason: line }, now);
  stderr(`${line}\n`);
}
