import { createHash } from "node:crypto";
import type { FoldState } from "../../authority/kernel/fold.js";
import { secretsManagerPath } from "../../embers/registry.js";
import type { AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { removalRead } from "../../install/removal-reconcile.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { readRemovalStack } from "../../install/stack-removal.js";
import { EMBER_TYPE_LABELS, EmberRegistry } from "../../model/config.js";
import { readDecoyRegistry } from "../footprint.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { UninstallEntryDeps, UninstallEntryResult } from "../uninstall-entry.js";
import type { StoppedDeps, StoppedResult } from "./kept.js";
import { PASSED, type SharedCheck, type sharedPrivateDns } from "./private-dns.js";
import { ChangedChild } from "./remove-stack.js";

// Deleting the hub deletes the decoy registry, and decoys carry no tag, so their identifiers would then be recorded
// nowhere. An uninstall stops while the registry holds a set, is scheduled for deletion, or cannot be read.
//
// All of this is told from the secret's version metadata, because its policy lets only the scanner read the value. A
// reset is recognized by its version ID, which is the token in the printed command. The ID proves only that the write
// used that token. It does not prove which command ran or what the write contained.

type Deps = Pick<UninstallEntryDeps, "transport" | "sleep" | "print">;
type Reader = Parameters<typeof readDecoyRegistry>[0] & Pick<StoppedDeps, "sleep">;
type Metadata = NonNullable<Awaited<ReturnType<typeof readDecoyRegistry>>>;
type Registry =
  | { readonly is: "empty" }
  | { readonly is: "recorded"; readonly version: string }
  | { readonly is: "deleting" }
  | { readonly is: "unread"; readonly why: string };
type At = keyof typeof CONSEQUENCE;

// The same rules and commands as registryState and its neighbors in src/install/embers.ts. No uninstall code may import that
// module, which creates decoys, so decoys.test.ts holds the two copies equal.
const INITIAL_DESCRIPTION = "Decoy identifiers initialized by Warden with an empty list.";
const digest = (text: string): string => createHash("sha256").update(text).digest("hex");
const resetToken = (path: string, current: string): string => digest(`embers-empty:${path}:${current}`);

const clearCommand = (region: string, path: string, current: string): string =>
  `aws secretsmanager put-secret-value --region ${region} --secret-id ${path} --secret-string '{"v":1,"embers":[]}' --client-request-token ${resetToken(path, current)}`;

const restoreCommand = (region: string, path: string): string =>
  `aws secretsmanager restore-secret --region ${region} --secret-id ${path}`;

/** Whether the registry's only version is the one the hub's creation wrote, so that it never held a set. */
function isInitial(path: string, answer: Metadata): boolean {
  const [only, second] = Object.entries(answer.VersionIdsToStages ?? {});
  if (only === undefined || second !== undefined) return false;
  const [version, stages] = only;
  return (
    stages.length === 1 &&
    stages[0] === "AWSCURRENT" &&
    answer.Description === INITIAL_DESCRIPTION &&
    version !== digest(`embers:${path}`)
  );
}

function stateOf(path: string, answer: Metadata): Registry {
  if (answer.DeletedDate !== null) return { is: "deleting" };
  const versions = Object.entries(answer.VersionIdsToStages ?? {});
  const at = (stage: string) => versions.filter(([, stages]) => stages.includes(stage));
  const [current, second] = at("AWSCURRENT");
  if (current === undefined || second !== undefined)
    return { is: "unread", why: "AWS did not name one current version" };
  const [version] = current;
  const reset = at("AWSPREVIOUS").some(([previous]) => version === resetToken(path, previous));
  return reset || isInitial(path, answer) ? { is: "empty" } : { is: "recorded", version };
}

async function readRegistry(from: Reader, region: string, path: string, createFailed = false): Promise<Registry> {
  try {
    const answer = await removalRead(from.sleep, () => readDecoyRegistry(from, region, path));
    if (answer === null) return { is: "empty" };
    // A hub whose creation failed has its own rollback delete the registry. Only the initial version shows that it never
    // held a set: a cleared registry may have held one.
    if (createFailed && isInitial(path, answer)) return { is: "empty" };
    return stateOf(path, answer);
  } catch (e) {
    return { is: "unread", why: `secretsmanager:DescribeSecret answered ${codeOf(e)}` };
  }
}

/** The decoys the signed registration counts, by type. Null without one: the registry itself cannot be counted. */
function registeredDecoys(state: Pick<FoldState, "policy">): string | null {
  const read = EmberRegistry.safeParse(state.policy["assets.embers"]);
  if (!read.success) return null;
  const { embers, count } = read.data;
  const types = Object.values(EMBER_TYPE_LABELS).flatMap((label) => {
    const n = embers.filter((e) => e.type_label === label).length;
    return n === 0 ? [] : [`${n} ${label}${n === 1 ? "" : "s"}`];
  });
  return `${count} registered ${count === 1 ? "decoy" : "decoys"}: ${types.join(", ")}`;
}

const CONSEQUENCE = {
  start: "Removing Warden deletes the only record of which resources they are. Nothing was removed in this run.",
  hub: "Removing the hub deletes the only record of which resources they are. The hub was not removed.",
  preview:
    "Removing Warden deletes the only record of which resources they are. Uninstall stops until you do this, so finish before you sign the removal.",
} as const;

const BAIT = "  2. Remove any bait you placed.";
const RESOURCES =
  "With the identifiers shown at creation, delete the access key and its IAM user, the role and the secret.";
const EXPIRY = "  A signed removal may expire meanwhile. If it does, sign it again.";

function deletingLines(at: At, registered: string | null, path: string, command: string, expiry: boolean): string[] {
  return [
    `DECOYS  The decoy registry ${path} is scheduled for deletion in Secrets Manager. It may hold the only record of live decoys.`,
    ...(registered === null ? [] : [`  A signed registration is still in force for ${registered}.`]),
    `  ${CONSEQUENCE[at]}`,
    "  If any decoy may still exist:",
    "  1. Restore the registry:",
    `     ${command}`,
    BAIT,
    `  3. ${RESOURCES}`,
    "  4. Run `warden uninstall` again. If the registry still records a set, it prints the command that clears it.",
    "  If you have confirmed that every decoy is deleted, you can instead wait until AWS finishes deleting the registry. Then run `warden uninstall` again.",
    ...(expiry ? [EXPIRY] : []),
  ];
}

function recordedLines(at: At, registered: string | null, command: string, expiry: boolean): string[] {
  const what =
    registered === null
      ? "This install's decoy registry has been written to, and Warden cannot read how many decoys it lists."
      : `${registered}.`;
  return [
    `DECOYS  ${what}`,
    `  ${CONSEQUENCE[at]}`,
    "  1. Remove any bait you placed.",
    `  2. ${RESOURCES}`,
    "  3. Clear the registry:",
    `     ${command}`,
    "  4. Run `warden uninstall` again.",
    "  Step 3 erases the record, so do it only after the deletions. If you already cleared the registry by hand, run it once.",
    ...(expiry ? [EXPIRY] : []),
  ];
}

const unreadLine = (path: string, why: string): string =>
  `The decoy registry ${path} could not be read (${why}). It may hold the only record of live decoys.`;

/** What stops a removal at a registry that is not empty: its code, and what the person does about it. */
function hold(
  registry: Exclude<Registry, { is: "empty" }>,
  at: At,
  scope: RemovalScope,
  path: string,
  registered: string | null,
  expiry: boolean,
): { readonly code: string; readonly lines: string[] } {
  switch (registry.is) {
    case "unread":
      return {
        code: "DecoysUnread",
        lines: [`${unreadLine(path, registry.why)}${at === "hub" ? " The hub was not removed." : ""}`],
      };
    case "deleting":
      return {
        code: "DecoysDeleting",
        lines: deletingLines(at, registered, path, restoreCommand(scope.region, path), expiry),
      };
    case "recorded":
      return {
        code: "DecoysRecorded",
        lines: recordedLines(at, registered, clearCommand(scope.region, path, registry.version), expiry),
      };
  }
}

/** The signed uninstall's looks at the decoy registry. `notRead` ends a run whose reads did not succeed. */
export function decoyGuard(
  d: Deps,
  credentials: Reader["credentials"],
  scope: RemovalScope,
  faults: Set<string>,
  notRead: () => Promise<UninstallEntryResult>,
  admin: AwsCaller,
  hub: string,
) {
  const path = secretsManagerPath(scope.install);
  const read = () => readRegistry({ credentials, transport: d.transport, sleep: d.sleep }, scope.region, path);
  const printStanding = (state: Pick<FoldState, "policy">) => {
    const registered = registeredDecoys(state);
    if (registered !== null)
      d.print([
        `DECOYS  The registry holds no decoys, but a signed registration is still in force for ${registered}. Check that you deleted them.`,
      ]);
  };
  /** Whether the hub is gone, or its delete has started. A hold cannot keep its registry then. */
  const hubGoing = async () => {
    try {
      const status = (await readRemovalStack(admin, scope, STACK_NAMES.hub, hub))?.StackStatus;
      return status === undefined || status === "DELETE_IN_PROGRESS" || status === "DELETE_COMPLETE";
    } catch {
      return false;
    }
  };
  return {
    /** Prints what an uninstall would stop for. The preview itself is still issued. */
    async preview(state: Pick<FoldState, "policy">): Promise<void> {
      const registry = await read();
      if (registry.is === "empty") return printStanding(state);
      const { lines } = hold(registry, "preview", scope, path, registeredDecoys(state), false);
      d.print(registry.is === "unread" ? lines.map((line) => `DECOYS  ${line}`) : lines);
    },
    /** Before anything is asked or signed for: how the run ends, or null to go on. */
    async refusal(state: Pick<FoldState, "policy">): Promise<UninstallEntryResult | null> {
      const registry = await read();
      if (registry.is === "empty") {
        printStanding(state);
        return null;
      }
      const { lines } = hold(registry, "start", scope, path, registeredDecoys(state), true);
      if (registry.is === "unread") {
        for (const line of lines) faults.add(line);
        return notRead();
      }
      d.print(lines);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_REFUSED", "APPROVED") };
    },
    /**
     * Again before every request that asks the install service to delete stacks: one request can delete every stack it
     * removes, the hub included. A request can be put off and sent again much later, so no earlier answer stands.
     */
    async beforeRetirement(state: Pick<FoldState, "policy">) {
      const registry = await read();
      if (registry.is === "empty" || (await hubGoing())) return null;
      const { code, lines } = hold(registry, "hub", scope, path, registeredDecoys(state), true);
      return { ok: false as const, code, detail: lines.join("\n") };
    },
  };
}

// A hub in one of these states ran its creation, and it failed. REVIEW_IN_PROGRESS is not one: nothing ran, so a registry
// beside it is not that stack's.
const CREATE_FAILED = new Set(["CREATE_FAILED", "ROLLBACK_FAILED", "ROLLBACK_COMPLETE"]);

/**
 * The same looks for an install removed before its first signature, where nothing signed can count the decoys. `hub` is
 * the hub stack this run found, if any. When its delete was already `started`, only a new delete request is checked: a
 * hold cannot stop the running one.
 */
export function stoppedDecoyGuard(
  d: Pick<StoppedDeps, "credentials" | "transport" | "sleep" | "print">,
  scope: RemovalScope,
  hub: { readonly StackStatus?: string | undefined } | undefined,
  started: boolean,
) {
  const path = secretsManagerPath(scope.install);
  const held = async (at: At) => {
    const registry = await readRegistry(d, scope.region, path, CREATE_FAILED.has(hub?.StackStatus ?? ""));
    return registry.is === "empty" ? null : hold(registry, at, scope, path, null, false);
  };
  return {
    /** Before the question, and again before anything is changed: how the run ends, or null to go on. */
    async refusal(
      unconfirmed: (detail: string, remedy: readonly string[]) => Promise<StoppedResult>,
    ): Promise<StoppedResult | null> {
      const found = hub === undefined || started ? null : await held("start");
      if (found === null) return null;
      if (found.code === "DecoysUnread")
        return unconfirmed(found.lines.join(" "), ["Restore that read and run `warden uninstall`."]);
      d.print(found.lines);
      return { state: "unconfirmed", detail: found.code };
    },
    /** The hub's own check before anything about it changes, followed by the shared traffic check when there is one. */
    beforeHub:
      (then: typeof sharedPrivateDns | null) =>
      async (...at: Parameters<typeof sharedPrivateDns>): Promise<SharedCheck> => {
        const found = started ? null : await held("hub");
        if (found !== null) return { ok: false, ...found };
        return then === null ? PASSED : then(...at);
      },
    /**
     * The last look before a delete request for `stack`, or undefined when it is not the hub. It runs for every new
     * request, because a delete that was running when this run began can fail and be sent again.
     */
    beforeDelete: (stack: string) =>
      stack !== STACK_NAMES.hub
        ? undefined
        : async (): Promise<void> => {
            const found = await held("hub");
            if (found !== null) throw new ChangedChild(`${found.code}: ${found.lines.join("\n")}`);
          },
  };
}
