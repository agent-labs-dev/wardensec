import { join } from "node:path";
import { formatStop, type Stop } from "../cli/stop-format.js";
import { READ_LEDGER_PERMISSIONS } from "../cli/words.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  authorityGenerationOf,
  INSTALL_ID_SHAPE,
  LEDGER_LOG_GROUP_SHAPE,
  ledgerLogGroupOf,
  STATE_BUCKET_SHAPE,
} from "../install/hub-names.js";
import { shortCommand } from "../release/command.js";
import { raiseSetupRefusal } from "./refusal.js";

// `setup reader`: the deployed entry's config on a workstation, for the launcher's read-only commands, from the base
// and hub stacks' outputs read as the gate reads them (install/hub-names.ts). Names only, never a secret.

/** The file in the launcher's estate directory, replaced whole on every run. */
export const READER_FILE = "reader-config.json";

export type ReaderConfig =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly reasons: string[] };

type Outputs = Readonly<Record<string, string>>;
type HubRelease = { readonly account: string; readonly parameters: Outputs };

const SHA256 = /^[0-9a-f]{64}$/;

// The release the hub runs, from its stack parameters, so a reader can judge signed settings by that release's files.
// Left out unless whole: the reader then folds as one that does not know its release.
function readerRelease(from: HubRelease | undefined, install: string | undefined) {
  const release_sha256 = from?.parameters.ReleaseSha256?.trim() ?? "";
  const kernel_sha256 = from?.parameters.KernelSha256?.trim() ?? "";
  const bucket = from?.parameters.ReleaseBucket?.trim() ?? "";
  return SHA256.test(release_sha256) &&
    SHA256.test(kernel_sha256) &&
    bucket === `wardensec-release-${from?.account}-${install}`
    ? { reader_release: { release_sha256, kernel_sha256, bucket } }
    : {};
}

/**
 * The fixed keys are the in-cluster config's (gate-docs.ts); the cluster side is off and the one admission manager is
 * the gate's own hands. reader.test.ts holds the result to the deployed entry's schema.
 */
export function readerConfig(outputs: {
  readonly base: Outputs | null;
  readonly hub: Outputs | null;
  readonly release?: HubRelease;
}): ReaderConfig {
  if (outputs.base === null)
    return { ok: false, reasons: [`${STACK_NAMES.base} does not exist in this account and region`] };
  if (outputs.hub === null)
    return { ok: false, reasons: [`${STACK_NAMES.hub} does not exist in this account and region`] };
  const reasons: string[] = [];
  const read = <T>(stack: "base" | "hub", key: string, value: (raw: string) => T | undefined): T | undefined => {
    const raw = (stack === "base" ? outputs.base : outputs.hub)?.[key]?.trim() ?? "";
    const v = raw === "" ? undefined : value(raw);
    if (v === undefined)
      reasons.push(
        `${STACK_NAMES[stack]} output ${key} is ${raw === "" ? "missing" : "not in the shape Warden writes"}`,
      );
    return v;
  };
  const shaped = (re: RegExp) => (raw: string) => (re.test(raw) ? raw : undefined);
  const instance_id = read("base", "InstallId", shaped(INSTALL_ID_SHAPE));
  const bucket = read("hub", "StateBucketName", shaped(STATE_BUCKET_SHAPE));
  const logGroup = read("hub", "LedgerLogGroupArn", (raw) => {
    const g = ledgerLogGroupOf(raw);
    return g !== undefined && LEDGER_LOG_GROUP_SHAPE.test(g) ? g : undefined;
  });
  const generation = read("hub", "AuthorityBucketName", authorityGenerationOf);
  if (reasons.length > 0) return { ok: false, reasons };
  const tree = {
    instance_id,
    aws: { enabled: true },
    partition: "aws",
    spoke_role_name: "Wardensec-Spoke-ReadOnly",
    state: { bucket },
    ledger: { log_group: logGroup },
    authority: { generation },
    kubernetes: { enabled: false },
    admission: { managers: ["wardensec-gate"] },
    ...readerRelease(outputs.release, instance_id),
  };
  return { ok: true, text: `${JSON.stringify(tree, null, 2)}\n` };
}

export interface ReaderDeps {
  readonly readOnly: ReadOnlyAws;
  readonly account: string;
  readonly caller?: string;
  readonly region: string;
  /** The launcher's estate directory (the journal mount). */
  readonly dir: string;
  readonly write: (path: string, text: string) => void;
  readonly rename: (from: string, to: string) => void;
}

/** Reads the two stacks and writes the reader's config, or says why it cannot; never writes a partial file. */
export async function writeReaderConfig(d: ReaderDeps): Promise<{ ok: boolean; lines: string[] }> {
  const stop = (code: Stop["code"], cause: string, next: string, detail: readonly string[] = []) => ({
    ok: false,
    lines: formatStop({ code, cause, next, detail }).lines,
  });
  let base: Awaited<ReturnType<typeof readStack>>;
  let hub: Awaited<ReturnType<typeof readStack>>;
  let stack: string = STACK_NAMES.base;
  try {
    base = await readStack(d.readOnly, STACK_NAMES.base);
    stack = STACK_NAMES.hub;
    hub = await readStack(d.readOnly, STACK_NAMES.hub);
  } catch (e) {
    const why = e instanceof AwsCallError ? e.code : "no answer";
    return stop(
      raiseSetupRefusal("READER_STACK_UNREAD", "APPROVED"),
      `${d.caller ?? "Your AWS session"} could not read ${stack} in account ${d.account}, Region ${d.region} (${why}).`,
      shortCommand("help", "verify"),
      [
        "For state reports, use the hub account's configured analyst role. The default wardensec-analyst role requires an allowed Identity Center sign-in.",
        "If you signed in as an IAM user, ask the account administrator for the reader role configured for this install and retry with that profile.",
      ],
    );
  }
  if (base !== null && hub === null) {
    return stop(
      raiseSetupRefusal("HUB_NOT_CREATED", "APPROVED"),
      "The hub stack does not exist. Setup creates it before reader commands can run.",
      shortCommand("setup", "plan"),
    );
  }
  const c = readerConfig({
    base: base?.outputs ?? null,
    hub: hub?.outputs ?? null,
    ...(hub === null ? {} : { release: { account: d.account, parameters: hub.parameters } }),
  });
  if (!c.ok) {
    return stop(
      raiseSetupRefusal("READER_CONFIG", "LOCAL"),
      `Warden cannot read install records in account ${d.account}, Region ${d.region}.`,
      base === null ? shortCommand("setup", "plan") : shortCommand("help", "verify"),
      [
        ...c.reasons,
        base === null
          ? "Check that this is the hub account and Region before continuing."
          : "Ask the account administrator to inspect the named stack outputs before retrying the report.",
      ],
    );
  }
  const file = join(d.dir, READER_FILE);
  d.write(`${file}.tmp`, c.text);
  d.rename(`${file}.tmp`, file);
  return { ok: true, lines: [] };
}

// The two roles a person can sign in to that the signed-records bucket's policy admits (AuthorityBucketPolicy).
export const LEDGER_READER_ROLES = ["Wardensec-Installer", "wardensec-analyst"] as const;

// Setup reads the ledger in the caller's own session. When that read fails, say which sessions the bucket admits.
export const LEDGER_READ_REMEDY = `Run this command again in a ${LEDGER_READER_ROLES[0]} session or as the hub account’s configured analyst role (${LEDGER_READER_ROLES[1]} by default). The launcher assumes ${LEDGER_READER_ROLES[0]} for warden setup once that role exists. The signed-records bucket policy admits the analyst role, whose installed IAM policy lacks the required grants. Ask the hub account administrator to grant that role s3:ListBucket, s3:GetObject, and ${READ_LEDGER_PERMISSIONS.signedRecordsBucket.actions.join(" and ")} on ${READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource}. The bucket policy refuses every role outside its allowlist`;

// `warden defend undo --print` reads the Defend ledger through a Wardensec-Installer session taken from the caller's.
export const DEFEND_UNDO_UNREAD = `The Defend ledger could not be read. This command reads it through the install service, called in a ${LEDGER_READER_ROLES[0]} session taken from yours: renew your AWS sign-in as a principal ${LEDGER_READER_ROLES[0]} trusts, then run it again.`;

export function ledgerUnreadWhy(unread: string): string {
  return `the ledger could not be read: ${unread}. ${LEDGER_READ_REMEDY}`;
}
