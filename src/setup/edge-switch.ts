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
import { releaseCommand } from "../release/command.js";
import { removalStarted } from "../verifier/removal.js";
import type { authoritySnapshot } from "./a17-walk.js";
import type { EdgeOutcome } from "./edge-door.js";
import { consoleAdministratorSteps, EDGE_CONSOLE_CLOSED, signerAdministratorSteps } from "./edge-words.js";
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
  /** The hash of the release that the console runs, or null when it could not be read. */
  consoleRelease(): Promise<string | null>;
  /** The canonical hash of the template that this stack holds, or null when it could not be read. */
  liveTemplate(stackId: string): Promise<string | null>;
}

function parameter(stack: Described | null, name: string): string | undefined {
  return stack?.Parameters?.find((row) => row.ParameterKey === name)?.ParameterValue;
}

/**
 * An upgrade moves the ledger writer before the console. A setting signed between the two is a record that the earlier
 * console cannot read, and from then on it cannot sign anything. Null when the console runs the adopted release.
 */
async function unfinishedUpgrade(deps: SignedEdgeSwitch, state: FoldState): Promise<string | null> {
  const adopted = deps.release.verified;
  const running = await deps.consoleRelease().catch(() => null);
  if (running === adopted.release_sha256) return null;
  if (running === null)
    return `Warden could not read which release the console runs, so the upgrade to ${adopted.text.release} may not be finished.`;
  const earlier = state.install_records.adoptions.find((row) => row.release_sha256 === running)?.version;
  const name = earlier === undefined ? "another release" : versionName(earlier);
  return `The console still runs ${name}, and ${adopted.text.release} is approved. The upgrade is not finished.`;
}

/**
 * The applier accepts a switch only on the template and the signing page code of the release that the switch names. A
 * switch signed while the endpoint is still on the earlier release would never be applied: the console would stay open
 * and could sign nothing more. So the live endpoint must prove that it holds the approved release.
 */
async function endpointMoved(deps: SignedEdgeSwitch, live: Described, stackId: string): Promise<boolean> {
  const { release, canon: files } = deps.release.verified.text;
  const signed = files.find((row) => row.name === "wardensec-edge.yaml")?.sha256;
  if (signed === undefined || parameter(live, "Release") !== release) return false;
  return (await deps.liveTemplate(stackId).catch(() => null)) === signed;
}

const versionName = (version: string) => `v${version.replace(/^v/, "")}`;
/** The command that continues the approved move. */
function moveCommand(state: FoldState, release_sha256: string, name: string): string {
  const adoption = state.install_records.adoptions.filter((row) => row.release_sha256 === release_sha256).at(-1);
  return adoption?.rollback === true
    ? releaseCommand("rollback", undefined, [], name)
    : releaseCommand("upgrade", undefined, [], name);
}

const NO_MORE_SIGNING =
  "After this setting an earlier console can sign nothing, not even the next upgrade or the return to the earlier release. Finish the upgrade or return first.";

/** Draft or apply the same keeper warrant whether the console is reachable or closed. */
export async function signedEdgeSwitch(
  deps: SignedEdgeSwitch,
  to: "no" | "yes",
  /** The person accepts that an earlier console can sign nothing after this. It can only close the console. */
  duringUpgrade = false,
): Promise<EdgeOutcome> {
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
  const approved = state.trust.adopted;
  if (approved?.release_sha256 !== release_sha256) {
    const here = `This command ran with ${release.text.release}`;
    if (approved === null) return refused(`${here}, and the ledger names no approved release. Nothing was drafted.`);
    const name = versionName(approved.version);
    const close =
      "run `warden refresh`, which records the approved release on this machine, then `warden edge stop --during-upgrade`";
    if (to === "no" && duringUpgrade)
      return refused(`${here}, and ${name} is approved. To close the console, ${close} again. Nothing was drafted.`);
    return refused(
      `${here}, and ${name} is approved. Run \`${moveCommand(state, approved.release_sha256, name)}\` to finish that move first.${to === "no" ? ` To close the console before that, ${close}.` : ""} Nothing was drafted.`,
    );
  }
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

  const unfinished = await unfinishedUpgrade(deps, state);
  const waitForUpgrade = () =>
    refused(
      `${unfinished} ${NO_MORE_SIGNING}${to === "no" ? " To close the console anyway, run `warden edge stop --during-upgrade`." : ""} Nothing was drafted.`,
    );
  const endpointBehind =
    unfinished !== null && to === "no" && duringUpgrade && !(await endpointMoved(deps, live, live.StackId));
  const waitForEndpoint = () =>
    refused(
      `The console endpoint does not hold ${release.text.release} yet, so the install service could not apply a switch signed now. Nothing was drafted. Run \`${moveCommand(state, release_sha256, release.text.release)}\` again and follow what it says. It moves the endpoint before the console. Then run \`warden edge stop --during-upgrade\` again. ${consoleAdministratorSteps(parameter(live, "ConsoleHostname"))}`,
    );
  /** Every signing link goes through here, so that no link exists before these checks. */
  const draft = (input: Omit<Parameters<typeof draftAuthority>[1], "actor">, counted: readonly string[]) => {
    if (unfinished === null) return links(state, host, deps.now, command, input, counted, to === "no");
    if (to === "yes" || !duringUpgrade) return waitForUpgrade();
    if (endpointBehind) return waitForEndpoint();
    const plan = links(state, host, deps.now, "warden edge stop --during-upgrade", input, counted, true);
    return plan.ok ? { ...plan, lines: [`${unfinished} ${NO_MORE_SIGNING}`, ...plan.lines] } : plan;
  };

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
    return draft(
      {
        kind: "approve",
        cls: decision.cls,
        fields: canon({ ref: { seq: decision.seq, body_sha256: decision.body_sha256 }, ref_body_c14n: text }),
        note: "Approve this console switch.",
      },
      decision.counted,
    );
  }

  if (endpointBehind) return waitForEndpoint();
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
    { account: deps.account, region: deps.region, installId, upgraded: unfinished === null },
    release,
    {
      release_sha256,
      changes: [change],
      expires_ms: null,
    },
    template,
  );
  if (intent === null)
    return unfinished !== null && !duringUpgrade
      ? waitForUpgrade()
      : refused("The running console stack could not be verified for the deployment plan.");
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
  return draft(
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
  closes: boolean,
): EdgeOutcome {
  const lines: string[] = [];
  for (const keeper of state.roster.keepers) {
    if (counted.includes(keeper.keeper_id)) continue;
    const draft = draftAuthority(state, { ...input, actor: keeper.keeper_id }, now);
    if (draft.ok) lines.push(`${keeper.display} (${keeper.keeper_id})`, signLink(host, draft.draft, null));
  }
  if (lines.length === 0) return refused("No remaining approver with a live passkey can sign this switch.");
  // The launcher takes a closing file also on a release that it otherwise refuses to run.
  const submit = closes ? "warden authority submit --closing <signed-file>" : "warden authority submit <signed-file>";
  return {
    ok: true,
    lines: [
      "Open your approval link on the signing page and sign with your passkey.",
      ...lines,
      `Run \`${submit}\`, then run \`${command}\` again.`,
    ],
  };
}
