import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { cleanupReceipt } from "../../src/setup/cleanup-receipt.js";

// Every name below is one a writer in this repository gives a file it puts in the data directory, in that writer's
// exact shape: a fixed word, a digest, a run, a stack this product makes or a random name. A name that is not here is
// not Warden's to delete, however it starts: cleanup stops at it and names it.
const H = "[0-9a-f]{64}";
const ID = "[a-z2-7]{8}";
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
// What randomUUID() makes, and nothing else of that length: version 4, in the RFC 4122 variant.
const RANDOM_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
// A go run (go-output.ts RUN_ID): the launcher's private temporary directory, by mktemp's name for it, or the 24 hex
// digits setup gives a run of its own. A plan is named by its whole hash. The two never stand in for each other.
const RUN = "(?:tmp\\.[A-Za-z0-9]{6,32}|[0-9a-f]{24})";
// A removal run (a ULID), and the random name a record has beside itself while it is replaced.
const ULID = "[0-9A-HJKMNP-TV-Z]{26}";
const SWAP = `(?:\\.${UUID}\\.tmp)?`;
/** The stacks a removal approves and keeps a record of: removal-target.ts UNINSTALL_STACKS, held equal by the test. */
export const CLEANUP_STACKS: readonly string[] = [
  "wardensec-edge",
  "wardensec-address",
  "wardensec-member-defend",
  "wardensec-defend",
  "wardensec-cluster",
  "wardensec-hub-global",
  "wardensec-hub",
  "wardensec-ecs",
  "wardensec-gate",
  "wardensec-applier",
  "wardensec-release",
  "wardensec-base-deploy",
  "wardensec-boundaries",
  "wardensec-base-sign-in",
  "wardensec-base",
  "wardensec-release-foundation",
];
// One of those, or a member audit stack, which is named for its Region (regional-audit.ts REGION).
const STACK = `(?:${CLEANUP_STACKS.join("|")}|wardensec-member-audit-[a-z]{2}(?:-[a-z]+)+-[0-9])`;
// localWindowWrites and windowClosure: <partition>-<account>.
const WINDOW = "aws(?:-[a-z]+)*-\\d{12}";
// kube/address.ts: a namespace is a DNS label and an object's name a DNS subdomain.
const LABEL = "[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?";
const PART = "[a-z0-9](?:[-a-z0-9]*[a-z0-9])?";
const NAME = `${PART}(?:\\.${PART})*`;
const anyOf = (names: readonly string[]) => new RegExp(`^(?:${names.join("|")})$`);

const directories = anyOf([
  "bin|run|tmp|trust|cache(?:/sha256)?",
  "releases(?:/v[0-9][a-z0-9.-]*(?:/(?:root|index|witness))?)?",
  "estate",
  "estate/(?:bootstrap-change-sets|dns-changes)",
  // session-handoff.ts: the lock a run holds while its approval is taken up is a directory, and holds nothing.
  `estate/go-${RUN}\\.sha\\.consume`,
  `estate/(?:eks-)?deploy-window-${WINDOW}`,
  `estate/deploy-window-writes-${WINDOW}(?:/[0-9a-f]{16})?`,
  `estate/${ID}(?:/(?:uninstall-batches|uninstall-stopped-approval-left(?:/${H})?))?`,
]);
const local =
  /^(?:root-shown|trial-host\.mjs|deployment\.(?:license|sha256)|bin\/warden|trust\/(?:state|index\.txt|root-[1-9]\d*\.txt)|cache\/sha256\/[a-f0-9]{64})$/;
// estate/: the answers, the release markers the launcher keeps, the journal, each plan and its go files, the logs,
// the private setup words, the licence, and the cluster and network records of an EKS install.
const estate = anyOf([
  "answers\\.json|hosting\\.json|install-id|stopped-release|removal-complete",
  "regional-audit-done\\.txt|defend-confirmed\\.txt|reader-config\\.json",
  "journal\\.(?:ndjson(?:\\.lock)?|md|html)",
  "plan-[0-9a-f]{8}\\.txt",
  // Named for the run: its approval and the pair shown with it, the plan it approved, and its reserved slots.
  `go-${RUN}\\.(?:sha(?:\\.pair)?|plan-sha|reservation)`,
  // Named for the plan: its settings, the inputs approved with it, its baseline, its foundation trust, its slots.
  `go-${H}\\.(?:settings\\.json|inputs|baseline|foundation-trust|reservation)`,
  // A run's log is named for the first 24 hex digits of its plan; earlier releases named it for the run.
  `run-${RUN}\\.log`,
  "(?:upgrade|rollback|uninstall)-[0-9a-f]{24}\\.log",
  "setup-error-\\d{8}T\\d{6}Z\\.log",
  `setup-words-[0-9a-f]{16}\\.txt|setup-${H}\\.sealed|setup-license\\.txt`,
  `founding-receipt\\.pending|founding-receipt-${H}\\.shown`,
  "deployment\\.(?:license|sha256)|deploy-window-recovery\\.jsonl",
  `shared-${ID}\\.json`,
  `eks-access-(?:${ID}\\.yaml|${H}\\.previous\\.yaml|${ID}-${H}\\.(?:yaml|previous))`,
  `eks-network-(?:${ID}|${H})\\.(?:receipt\\.)?json|eks-network-${H}\\.(?:stack|removed-groups\\.json)`,
  `eks-node-${H}\\.json|eks-review-${H}|eks-reader-exit\\.json|eks-reader-complete-${H}`,
  // accessReceipts, for a chart object (kube/address.ts KUBE_KINDS, held equal by the test): its kind, "cluster" or
  // its namespace, and its name, which the "-version" and "-security" records extend into a longer name.
  `eks-uid-${H}-(?:Namespace|ClusterRole(?:Binding)?|ValidatingAdmissionPolicy(?:Binding)?)-cluster-${NAME}`,
  `eks-uid-${H}-(?:ResourceQuota|ServiceAccount|ConfigMap|Service|Role|RoleBinding|SecretStore)-${LABEL}-${NAME}`,
  `eks-uid-${H}-(?:ExternalSecret|SecurityGroupPolicy|NetworkPolicy|PodDisruptionBudget)-${LABEL}-${NAME}`,
  `eks-uid-${H}-(?:TargetGroupBinding|Deployment|CronJob)-${LABEL}-${NAME}`,
  // bootstrapChangeSetReceipts: the install's reservation, then one file per request, proposal or reply, by its digest.
  `bootstrap-change-sets/(?:install-reservation|${H}(?:\\.(?:request|proposal|proposal-intent|proposal-ack))?)\\.json`,
  // dnsChangeJournal: a change by its digest, its reply or its absence after the wait, and a zone cut's evidence.
  `dns-changes/(?:${H}(?:\\.reply|\\.absent)?|cut-${H}\\.json)`,
  `(?:eks-)?deploy-window-${WINDOW}/[0-9a-f]{16}`,
  // localWindowWrites: one appended file for a window, or one file for each of its events, by time and a random name.
  `deploy-window-writes-${WINDOW}/[0-9a-f]{16}(?:/\\d+-${RANDOM_UUID})?`,
]);
// The launcher removes these three when removal finishes. One that is still here means removal has not finished, so it
// is never deleted and never reported as a stray file.
const unfinished = /^estate\/(?:removal-started|installer-release|planning-release)$/;
// estate/<install id>/: what removal records as it goes, grouped by the writer that names it. A record that carries an
// install id in its own name carries this install's.
const records = (install: string) =>
  anyOf([
    // recordAdoption, window-stop.ts and serial-removal.ts.
    `adopted|legacy-sender-ended-${UUID}\\.json|deploy-window-recovery-\\d+\\.json`,
    // names.ts, recordNow, localApproval, phaseReceiptLog, certificatesJournal.
    `uninstall-names${SWAP}|uninstall-now|uninstall-approval(?:\\.${UUID})?`,
    `uninstall-(?:signed|stopped)-receipts\\.ndjson${SWAP}|uninstall-stopped-certificates${SWAP}`,
    // targetsJournal: the approved stacks, each one's delete tokens, its completion and what a review of it found.
    `uninstall(?:-stopped)?-(?:targets|submit-wardensec-remove-[0-9a-f]{24})`,
    `uninstall(?:-stopped)?-complete-${STACK}(?:-review-(?:fault|observation))?`,
    `uninstall-stopped-attempt-${STACK}${SWAP}`,
    // stoppedApproval and expired locked storage (retained.ts), which is this install's two buckets and no other's.
    `uninstall-stopped-approval(?:-freeze|-kube-${H})?|uninstall-stopped-approval-left/${H}/record`,
    `uninstall-stopped-expired-wardensec-(?:authority-\\d{12}-${install}-g\\d\\d|state-\\d{12}-${install})`,
    // writerFence, endingNoticeReceipt, and a signed removal run's attempt, organization, bucket version, namespaces
    // and steps.
    `uninstall-(?:writer|notice)-${H}${SWAP}`,
    `uninstall-${ULID}-(?:attempt${SWAP}|organization${SWAP}|state-version|namespace(?:\\.${UUID})?|step-\\d+)`,
    // window-freeze.ts: the freeze intent and its serial proof, an orphan cleanup, the release versions approved.
    `uninstall-window-freeze-(?:stopped|${ULID})(?:-serial)?|uninstall-window-cleanup-${UUID}`,
    `uninstall-release-versions-${ULID}`,
    // batchRecorder: each batch's request and reply, each accepted revision and each withdrawn delegation.
    `uninstall-batches/(?:${UUID}\\.(?:request|reply)|revision-${H}|delegation-${H}${SWAP})`,
    // The shared settings removal's sequence, under the removal record's digest (shared-restoration.ts).
    `shared-removal-${H}`,
  ]);
const metadata =
  /^(?:(?:(?:release|index)\.txt|(?:index|root)\/[1-9]\d*\.txt)(?:\.wd[rp]-[0-9a-f]{16}\.sig)?|publication\.txt|witness\/(?:journal\.txt|(?:log|wdw-[a-f0-9]{16})\.sig))$/;

function read(path: string): string | null {
  try {
    if (!lstatSync(path).isFile()) throw new Error("Expected file");
    return readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/** Why cleanup stopped: a path it does not recognise as Warden's, or one that is a link or belongs elsewhere. */
export type Blocked = (reason: "unknown" | "foreign", relative: string) => void;

// Check the full inventory before touching even the first image. Never walk a link, another device or a live run.
// A refusal over one path reports that path, the first in name order, so the same directory always names the same one.
export function workstation(data: string, home: string, pid: string, remove: boolean, blocked?: Blocked): boolean {
  if (realpathSync(data) !== data || !data.endsWith("/warden") || (home !== "" && !home.startsWith("/"))) return false;
  const { dev: device, uid: owner } = lstatSync(data);
  if (owner !== process.getuid?.()) return false;
  const lock = join(data, "lock");
  const journal = join(data, "estate");
  if (!lstatSync(journal).isDirectory() || readlinkSync(lock) !== pid) return false;
  const install = read(join(journal, "install-id"))?.trim();
  if (!install || !/^[a-z2-7]{8}$/.test(install)) return false;
  const own = records(install);
  const files: string[] = [];
  const dirs: string[] = [];
  let look: string | undefined;
  const stop = (reason: "unknown" | "foreign", relative: string): false => {
    blocked?.(reason, relative);
    return false;
  };
  function walk(prefix: string): boolean {
    const dir = join(data, prefix);
    for (const name of readdirSync(dir).sort()) {
      const relative = join(prefix, name);
      if (relative === "lock") continue;
      const path = join(data, relative);
      const stat = lstatSync(path);
      const { dev } = stat;
      if (stat.uid !== owner || dev !== device) return stop("foreign", relative);
      if (stat.isDirectory()) {
        // A local look's directory is emptied only by `warden try --clear`, which leaves the directory itself. Empty,
        // it holds no look and goes with the rest; with anything in it (a saved or live look, a link, a file of any
        // name) it is reported whole, and the launcher names the command that clears it.
        if (relative === "trial") {
          if (readdirSync(path).length > 0) return stop("unknown", relative);
          look = path;
          continue;
        }
        // The only install directory is this install's own.
        if (!directories.test(relative) || (prefix === "estate" && /^[a-z2-7]{8}$/.test(name) && name !== install))
          return stop("unknown", relative);
        if (!walk(relative)) return false;
        dirs.push(path);
        continue;
      }
      if (!stat.isFile()) return stop("foreign", relative);
      if (unfinished.test(relative)) return false;
      if (relative.startsWith("releases/")) {
        const [, release, ...parts] = relative.split("/");
        if (!release || !parts.length) return stop("unknown", relative);
        if (!metadata.test(parts.join("/"))) {
          const text = read(join(data, "releases", release, "release.txt"));
          if (parts.length !== 1 || !text?.includes(`\nfile ${name} sha256:`)) return stop("unknown", relative);
        }
      } else if (relative.startsWith("estate/")) {
        if (
          !estate.test(relative.slice(7)) &&
          !(relative.startsWith(`estate/${install}/`) && own.test(relative.slice(16)))
        )
          return stop("unknown", relative);
      } else if (!local.test(relative)) return stop("unknown", relative);
      files.push(path);
    }
    return true;
  }
  if (!walk("") || read(join(journal, "removal-complete")) !== cleanupReceipt(journal, { read })) return false;
  if (!remove) return true;
  // First, and only while it is still empty: a look that started since the check stops cleanup before anything is gone.
  if (look !== undefined) rmdirSync(look);
  const bin = join(home, ".local/bin");
  const link = join(bin, "warden");
  if (
    home !== "" &&
    lstatSync(link, { throwIfNoEntry: false })?.isSymbolicLink() &&
    realpathSync(bin) === bin &&
    readlinkSync(link) === join(data, "bin/warden")
  )
    unlinkSync(link);
  for (const path of files) unlinkSync(path);
  for (const path of dirs) rmdirSync(path);
  unlinkSync(lock);
  rmdirSync(data);
  return true;
}
