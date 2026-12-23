import { createHash } from "node:crypto";
import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import {
  judgeInstallParams,
  type ParamChange,
  readInstallParams,
  readParamsManifest,
} from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { planStackSetting } from "../console/authority/deployment-setting.js";
import { draftAuthority, signLink } from "../console/authority/draft.js";
import { deploymentIntentSetSha256, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { removalStarted } from "../verifier/removal.js";
import type { authoritySnapshot } from "./a17-walk.js";
import type { EdgeOutcome } from "./edge-door.js";
import { EDGE_CONSOLE_CLOSED, signerAdministratorSteps } from "./edge-words.js";
import type { LocalRelease } from "./gate-client.js";
import { raiseSetupRefusal } from "./refusal.js";
import type { Described } from "./stack-reads.js";

const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const refused = (line: string): EdgeOutcome => ({
  ok: false,
  code: raiseSetupRefusal("EDGE_REFUSED", "APPROVED"),
  lines: [line],
});
const settled = (status: string | undefined) =>
  ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(status ?? "");

interface SignedEdgeSwitch {
  readonly account: string;
  readonly region: string;
  readonly release: LocalRelease;
  readonly now: Date;
  live(): Promise<Described | null>;
  ledger(): ReturnType<typeof authoritySnapshot>;
  reconcile(): Promise<boolean>;
}

function parameter(stack: Described | null, name: string): string | undefined {
  return stack?.Parameters?.find((row) => row.ParameterKey === name)?.ParameterValue;
}

/** Draft or apply the same keeper warrant whether the console is reachable or closed. */
export async function signedEdgeSwitch(deps: SignedEdgeSwitch, to: "no" | "yes"): Promise<EdgeOutcome> {
  const [live, ledger] = await Promise.all([deps.live(), deps.ledger()]);
  if ("unread" in ledger) return refused(`The approval ledger could not be verified. ${ledger.unread}`);
  const { state, snapshot } = ledger;
  const install = state.install;
  const installId = parameter(live, "InstallId");
  const host = parameter(live, "SigningHostname");
  const before = parameter(live, "EdgeEnabled");
  if (
    state.status !== "folded" ||
    state.degraded !== null ||
    install === null ||
    removalStarted(state) ||
    !live?.StackId?.startsWith(`arn:aws:cloudformation:${deps.region}:${deps.account}:stack/wardensec-edge/`) ||
    !settled(live.StackStatus) ||
    live.StackStatus === undefined ||
    !installId ||
    install.hub_account_id !== deps.account ||
    !host ||
    host !== install.signing_rp_id ||
    install.signing_origin !== `https://${host}` ||
    (before !== "yes" && before !== "no")
  )
    return refused("The installed console, signing address and approval ledger could not be verified together.");

  const complete = (): EdgeOutcome => ({
    ok: true,
    lines: to === "no" ? [EDGE_CONSOLE_CLOSED, signerAdministratorSteps(host)] : ["The console is open."],
  });
  if (before === to) return complete();

  const release = deps.release.verified;
  const release_sha256 = release.release_sha256;
  if (state.trust.adopted?.release_sha256 !== release_sha256)
    return refused(
      "The installed release on this machine differs from the approved release. Run warden refresh first.",
    );
  const signed = state.install_records.params.find((row) => row.stack === "edge" && row.name === "EdgeEnabled");
  const wantedHash = sha256(to);
  const command = to === "no" ? "warden edge stop" : "warden edge start";
  if (
    signed?.value_sha256 === wantedHash &&
    state.decisions.some(
      (decision) =>
        decision.kind === "install.params" &&
        decision.body_sha256 === signed.by &&
        decision.status === "applied" &&
        decision.notice_held !== true,
    )
  ) {
    const applied = await deps.reconcile();
    const after = await deps.live();
    if (after?.StackId === live.StackId && parameter(after, "EdgeEnabled") === to && settled(after.StackStatus))
      return complete();
    if (!applied) return refused(`The install service has not applied the approved switch. Run \`${command}\` again.`);
    return { ok: true, lines: [`The switch is approved. Run \`${command}\` again to read whether it has finished.`] };
  }

  const records = new Map(
    walkObjects(snapshot.input.hub, snapshot.input.mailbox, snapshot.input.capped).hub.map((item) => [item.seq, item]),
  );
  for (const decision of state.decisions) {
    if (
      decision.kind !== "install.params" ||
      decision.seq === null ||
      !(decision.status === "pending" || decision.status === "locked" || decision.notice_held === true)
    )
      continue;
    const record = records.get(decision.seq);
    if (!record || state.chain.get(decision.seq) !== sha256(record.raw)) continue;
    const text = record.record.body_c14n;
    const body = readBody(text);
    const setting = body.ok ? readInstallParams(body.body) : null;
    if (setting?.edge_switch !== true || setting.release_sha256 !== release_sha256) continue;
    if (setting.changes[0]?.shown !== to)
      return refused(
        "A switch in the other direction is awaiting approval. Resolve it before drafting another switch.",
      );
    if (decision.status !== "pending")
      return { ok: true, lines: [`The signed switch is waiting to take effect. Run \`${command}\` again later.`] };
    return links(
      state,
      host,
      deps.now,
      command,
      {
        kind: "approve",
        cls: decision.cls,
        fields: canon({ ref: { seq: decision.seq, body_sha256: decision.body_sha256 }, ref_body_c14n: text }),
        note: "Approve this console switch.",
      },
      decision.counted,
    );
  }

  const bytes = deps.release.read("params.json");
  if (bytes === null || sha256(bytes) !== release.manifest.params_sha256)
    return refused("The approved release's parameter rules could not be verified on this machine.");
  const manifest = readParamsManifest(manifestJson(bytes));
  const entry = manifest?.templates.get("wardensec-edge.yaml")?.get("EdgeEnabled");
  if (manifest === null || !entry) return refused("The approved release has no console switch rules.");
  const change: ParamChange = {
    stack: "edge",
    name: "EdgeEnabled",
    before_sha256: sha256(before),
    after_sha256: wantedHash,
    shown: to,
    effect: entry.effect,
  };
  const template = deps.release.read("wardensec-edge.yaml");
  if (template === null) return refused("The approved console endpoint template could not be read.");
  const intent = planStackSetting(
    {
      stackId: live.StackId,
      stackStatus: live.StackStatus,
      parameters: (live.Parameters ?? []).map((row) => ({
        key: row.ParameterKey ?? "",
        value: row.ParameterValue ?? null,
      })),
    },
    { account: deps.account, region: deps.region, installId },
    release,
    {
      release_sha256,
      changes: [change],
      expires_ms: null,
    },
    template,
  );
  if (intent === null) return refused("The running console stack could not be verified for the deployment plan.");
  const fields = {
    release_sha256,
    changes: [change],
    expires: null,
    deployment_intent: intent,
    deployment_intents_sha256: deploymentIntentSetSha256([deploymentIntentSha256(intent)]),
  };
  const settings = readInstallParams(JSON.parse(canon(fields)));
  const judgment =
    settings === null
      ? null
      : judgeInstallParams(settings, manifest, () => signed?.value_sha256 ?? null, deps.now.getTime());
  if (!judgment?.ok) return refused("The approval ledger and the live console value do not agree on this switch.");
  return links(
    state,
    host,
    deps.now,
    command,
    {
      kind: "install.params",
      cls: judgment.cls,
      fields: canon(fields),
      note: to === "no" ? "Close the console and keep the signing page reachable." : "Reopen the console.",
      lock_facts: { long: judgment.long },
      before: [before],
    },
    [],
  );
}

function links(
  state: FoldState,
  host: string,
  now: Date,
  command: string,
  input: Omit<Parameters<typeof draftAuthority>[1], "actor">,
  counted: readonly string[],
): EdgeOutcome {
  const lines: string[] = [];
  for (const keeper of state.roster.keepers) {
    if (counted.includes(keeper.keeper_id)) continue;
    const draft = draftAuthority(state, { ...input, actor: keeper.keeper_id }, now);
    if (draft.ok) lines.push(`${keeper.display} (${keeper.keeper_id})`, signLink(host, draft.draft, null));
  }
  if (lines.length === 0) return refused("No remaining approver with a live passkey can sign this switch.");
  return {
    ok: true,
    lines: [
      "Open your approval link on the signing page and sign with your passkey.",
      ...lines,
      `Run \`warden authority submit <signed-file>\`, then run \`${command}\` again.`,
    ],
  };
}
