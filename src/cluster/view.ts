import { EKS_READER_WORDS } from "../console/words/status.js";
import type { ClusterRead } from "../model/manifest.js";
import type { CollectorId } from "../model/receipt.js";

// One cluster's row, in plain words, computed once for every surface that shows it (multi-cluster).

// The AWS-side collectors that answer for a cluster.
export const AWS_SIDE_CLUSTER_COLLECTORS: readonly CollectorId[] = ["eks", "eks-audit"];

// What this build does not read about a cluster, by mode.
export const NOT_READ_HERE = {
  inside:
    "what is written in pod specs and ConfigMaps (the hard-coded credentials check, V-001) and the cluster's own RBAC roles and bindings: no AWS API returns them, and Warden does not run inside this cluster",
} as const;

export interface ClusterFacts {
  account: string;
  region: string;
  name: string;
  // The register's mode as the run recorded it. A plain string, not the enum: a manifest older or newer than this build
  // may carry a word this build does not know, and an unknown word must render as itself, never as a default that
  // claims more than was observed.
  observation: string;
  observed_from_aws: boolean;
  inside_read_at?: string | undefined;
  inside_attempted_at?: string | undefined;
  inside_reason?: string | undefined;
}

export interface ReceiptFacts {
  collector: string;
  account: string;
  region?: string | undefined;
  cluster?: string | undefined;
  status: string;
  reason?: string | undefined;
}

// The one next step for this row: what would close the gap, and a command that can be pasted.
export interface NextStep {
  words: string;
  command?: string;
}

export type InsideCause =
  | "access_denied"
  | "resident_access_denied"
  | "endpoint_unreachable"
  | "not_enrolled"
  | "aws_only_non_resident"
  | "aws_only_other_account"
  | "skipped_by_profile"
  | "excluded"
  | "read_incomplete";

export interface ClusterView {
  account: string;
  region: string;
  name: string;
  observation: string;
  // The AWS-side read: the receipts that answer for this cluster, and whether the run said they were all OK.
  aws: { ok: boolean; words: string; receipts: readonly ReceiptFacts[] };
  // The inside read: when it landed, or the one word saying why it did not, in plain words.
  inside: { ok: boolean; words: string; at?: string; detail?: string; cause?: InsideCause };
  // True when nothing read this cluster from inside this run — the count the overview says out loud.
  unread: boolean;
  next: NextStep;
  // What is not read about this cluster by this build, one sentence each.
  notRead: readonly string[];
}

// Whether Warden's in-cluster checks ran in a cluster, and — when they did not — what that costs and what closes
// it. Plain words: a reader who never saw the design has to be able to act on them.
export const INSIDE_READ: Readonly<Partial<Record<string, { words: string; next: string }>>> = {
  NoInClusterReader: {
    words: "none — Warden does not run inside this cluster; it is watched from AWS",
    next: "Nothing is broken: Warden runs inside its home cluster and watches every other cluster from AWS, which still covers this cluster's settings, access and control-plane logs. What is written in pod specs and ConfigMaps is not visible from AWS, so the hard-coded credentials check (V-001) does not cover it. Nothing to do unless you want that check here; meanwhile, confirm its control plane is logging audit so the AWS-side watch stays whole.",
  },
  ByPolicy: {
    words: "none — excluded by the register",
    next: "Nothing to do: the exclusion is declared in config with its reason, it stays in the denominator, and the excluded set is diffed every run. Remove the entry to have it read again.",
  },
  ReadFailed: {
    words: "none — Warden's read inside this cluster failed",
    next: "The receipt for this cluster names the cause; a failed read of the home cluster is a run failure, not a coverage choice.",
  },
  // `inside_reason` is the k8s receipt's own `ReceiptReason` verbatim (run/steps/common.ts withObservation), so every
  // collector failure token lands here too — and the single most likely 3am case, RBAC broken in the home cluster after
  // an upgrade, is `AccessDenied`.
  AccessDenied: {
    words: "none — the in-cluster read was denied",
    next: "Compare `kubectl get clusterrole wardensec-reader -o yaml` and the ClusterRoleBinding for the `wardensec/wardensec` service account with the reader RBAC in the chart for your installed release. Run `warden setup eks-access` from the setup machine to review the reader access.",
  },
  Timeout: {
    words: "none — the in-cluster read timed out",
    next: "The API server did not answer inside the collection step's wall. The run page's receipt carries the scope; a cluster that times out every run needs its step budget raised or its API server looked at.",
  },
  Throttled: {
    words: "partial — the API server throttled the read",
    next: "The read was rate-limited before it drained. It is not a coverage choice: re-read the receipt on the next run, and raise the concern if it recurs three days running.",
  },
  BudgetExhausted: {
    words: "partial — the read stopped at its budget",
    next: "This cluster's read hit a configured call or byte budget before it finished. Raise the budget for it, or accept a reduced read and say so — silence is the one thing it must not become.",
  },
  PaginationIncomplete: {
    words: "partial — a list was left unfinished",
    next: "A page token was never followed, so objects exist that this run never saw. Treat the cluster as unread for anything the missing page could hold, and re-read the receipt on the next run.",
  },
  SchemaRejected: {
    words: "none — the API served a shape this build does not accept",
    next: "The object was never seen at all, which is a coverage gap and an upgrade candidate — not a field this build refused to carry out (that is `FieldPolicy`). The run page's receipt names the API.",
  },
  FieldPolicy: {
    words: "partial — a field policy refused to carry a value out",
    next: "Warden read the object and declined to carry a value out of it. That is deliberate; nothing to do unless the policy is wrong for this cluster.",
  },
  ResourcePolicy: {
    words: "none — your account itself refused the read",
    next: "An SCP or a resource policy said no, not Warden's allow set — a role change does not lift it. Read the policy that denies it before changing anything on this side.",
  },
};

// An `inside_reason` this build has no plain-words entry for.
function insideWords(reason: string | undefined): { words: string; next: string } {
  const known = reason !== undefined && Object.hasOwn(INSIDE_READ, reason) ? INSIDE_READ[reason] : undefined;
  return known ?? unknownInside(reason);
}

function unknownInside(reason: string | undefined): { words: string; next: string } {
  if (reason === undefined || reason === "") {
    return {
      words: "none — no receipt named a reason",
      next: "The run did not record why the in-cluster checks did not run here. The run page carries the receipts as they were written.",
    };
  }
  return {
    words: `none — the receipt named ${reason}, which this build has no plain-words entry for`,
    next: `The run's receipt for this cluster carries ${reason} verbatim; this build has no plain-words entry for it, so read the receipt on the run page rather than this row.`,
  };
}

// A read-only AWS CLI line for the condition, or none.
function commandFor(c: ClusterFacts, awsOk: boolean, run_id: string | undefined): string | undefined {
  if (!awsOk) return `aws eks describe-cluster --name ${c.name} --region ${c.region}`;
  if (c.inside_reason === "NoInClusterReader") {
    return `aws eks describe-cluster --name ${c.name} --region ${c.region} --query cluster.logging`;
  }
  if (c.inside_read_at !== undefined || c.inside_reason === "ByPolicy") return undefined;
  return run_id === undefined ? undefined : `warden show ${run_id}`;
}

// The cluster's AWS-side reads by what they read, never by the collector's id.
const READ_NAME: Readonly<Record<string, string>> = {
  eks: "EKS",
  "eks-audit": "EKS audit log",
  k8s: "in-cluster reader",
};
const readName = (collector: string): string => READ_NAME[collector] ?? collector;

// A receipt's status in words; the code and its reason stay on the run's page, in its fold.
const STATUS_WORD: Readonly<Record<string, string>> = {
  OK: "complete",
  PARTIAL: "partly read",
  SKIPPED: "not read",
  FAILED: "failed",
  SUSPECT_ZERO: "read nothing where something was expected",
};
const statusWord = (status: string): string => STATUS_WORD[status] ?? "did not complete";

function awsWords(ok: boolean, receipts: readonly ReceiptFacts[]): string {
  if (ok) {
    // A run that recorded the read as clean, on a board that does not carry the receipt for it (the board caps its
    // receipt list, gaps first). Say both halves: the claim, and that this surface cannot show its evidence.
    return receipts.length === 0
      ? "read — the run recorded it clean, and this board carries no receipt for it"
      : `read — ${receipts.map((r) => `${readName(r.collector)} ${statusWord(r.status)}`).join(", ")}`;
  }
  if (receipts.length === 0) {
    return "not confirmed — no AWS-side receipt answers for this cluster, so nothing vouches for it";
  }
  const bad = receipts.filter((r) => r.status !== "OK");
  const named = (bad.length === 0 ? receipts : bad)
    .map((r) => `${readName(r.collector)} ${statusWord(r.status)}`)
    .join(", ");
  return `not confirmed — ${named}`;
}

// An AWS-side receipt that counts as the cluster read: OK, or a PARTIAL whose reason is a cap this run chose and wrote
// on the receipt — the scan budget that narrowed the window (`reached_from` says from where) and the bulk-stream cap.
export const CAPPED_PARTIALS: ReadonlySet<string> = new Set(["HighVolumeSkipped"]);
export function awsReceiptClean(r: Pick<ReceiptFacts, "status" | "reason">): boolean {
  return r.status === "OK" || (r.status === "PARTIAL" && r.reason !== undefined && CAPPED_PARTIALS.has(r.reason));
}

// The receipts that answer for one cluster's AWS side: a cluster-scoped receipt from one of those collectors, or the
// region-scoped one that read every cluster in its region.
export function awsSideReceipts(
  c: { account: string; region: string; name: string },
  receipts: readonly ReceiptFacts[],
): ReceiptFacts[] {
  return receipts.filter(
    (r) =>
      (AWS_SIDE_CLUSTER_COLLECTORS as readonly string[]).includes(r.collector) &&
      r.account === c.account &&
      (r.cluster === c.name || r.region === c.region),
  );
}

function readDetail(read: ClusterRead | undefined): string | undefined {
  if (read === undefined) return undefined;
  const parts: string[] = [
    read.via === "in_process"
      ? "read in process"
      : read.via === "bundle"
        ? "read from a verified bundle"
        : "no in-cluster read",
  ];
  if (read.items !== undefined) parts.push(`${read.items} items`);
  if (read.seq !== undefined) parts.push(`seq ${read.seq}`);
  if (read.collected_to !== undefined) parts.push(`collected to ${read.collected_to}`);
  if (read.freshness !== undefined) parts.push(`freshness ${read.freshness}`);
  if (read.sig_ok !== undefined) parts.push(read.sig_ok ? "signature verified" : "signature refused");
  return parts.join(" · ");
}

function notReadHere(c: ClusterFacts, insideOk: boolean): string[] {
  const out: string[] = [];
  // The resident cluster is the one Warden DOES run in, so "nothing in this build reads a cluster it does not run
  // in" is not why its inside read is missing — the receipt is.
  if (!insideOk && c.observation !== "resident") out.unshift(NOT_READ_HERE.inside);
  return out;
}

export interface ClusterViewInput {
  clusters: readonly ClusterFacts[];
  receipts: readonly ReceiptFacts[];
  // The manifest's `cluster_reads`, keyed `<account>/<region>/<name>`.
  reads?: Readonly<Record<string, ClusterRead | undefined>>;
  // The run the rows were read off, when the caller knows it.
  run_id?: string | undefined;
  ownNetwork?: boolean;
  hubAccount?: string | null | undefined;
}

export function clusterViews(input: ClusterViewInput): ClusterView[] {
  return input.clusters.map((c) => {
    const receipts = awsSideReceipts(c, input.receipts);
    const awsOk = c.observed_from_aws;
    const insideOk = c.inside_read_at !== undefined;
    const remote = c.inside_attempted_at !== undefined;
    const excluded = c.observation === "excluded" || (!input.ownNetwork && c.inside_reason === "ByPolicy");
    const otherAccount = input.hubAccount != null && c.account !== input.hubAccount;
    const reasonKnown = !insideOk && c.inside_reason !== undefined && c.inside_reason !== "";
    const words =
      remote && reasonKnown
        ? {
            words:
              c.inside_reason === "EksEndpointUnreachable"
                ? EKS_READER_WORDS.enrolledUnreachable
                : EKS_READER_WORDS.enrolledIncomplete,
            next:
              c.inside_reason === "AccessDenied"
                ? "Ask the cluster administrator to repeat the reader access command from the approved setup plan."
                : c.inside_reason === "EksEndpointUnreachable"
                  ? "The scanner could not reach the endpoint. Check that it admits Warden's egress address, then run a scan."
                  : "The Kubernetes API read did not finish. Read the scan receipt and check the cluster endpoint and access mapping.",
          }
        : input.ownNetwork && reasonKnown
          ? excluded
            ? insideWords("ByPolicy")
            : c.inside_reason === "ByProfile"
              ? {
                  words: EKS_READER_WORDS.profileSkipped,
                  next: "Run a full scan to read the Kubernetes API.",
                }
              : otherAccount
                ? {
                    words: EKS_READER_WORDS.otherAccountAwsOnly,
                    next: "Watch setup enrols Kubernetes API readers only in the install account; clusters in other watched accounts are read from AWS only.",
                  }
                : {
                    words: EKS_READER_WORDS.notEnrolled,
                    next: "This cluster has no active Kubernetes API reader. Select it when setting up Watch.",
                  }
          : insideWords(c.inside_reason);
    const detail = readDetail(input.reads?.[`${c.account}/${c.region}/${c.name}`]);
    const next: NextStep = awsOk
      ? insideOk
        ? { words: "Nothing: this run watched this cluster from AWS and ran its in-cluster checks." }
        : { words: words.next }
      : {
          words:
            "The AWS-side read is what every cluster gets for free, so this is the gap to close first: the receipt names the collector and the cause.",
        };
    const command = commandFor(c, awsOk, input.run_id);
    if (command !== undefined) next.command = command;
    const cause: InsideCause | undefined = !reasonKnown
      ? undefined
      : remote
        ? c.inside_reason === "AccessDenied"
          ? "access_denied"
          : c.inside_reason === "EksEndpointUnreachable"
            ? "endpoint_unreachable"
            : "read_incomplete"
        : excluded
          ? "excluded"
          : c.inside_reason === "ByProfile"
            ? "skipped_by_profile"
            : input.ownNetwork
              ? otherAccount
                ? "aws_only_other_account"
                : awsOk || c.inside_reason === "NoInClusterReader" || c.inside_reason === "ByPolicy"
                  ? "not_enrolled"
                  : c.inside_reason === "AccessDenied"
                    ? "access_denied"
                    : c.inside_reason === "EksEndpointUnreachable"
                      ? "endpoint_unreachable"
                      : "read_incomplete"
              : c.inside_reason === "AccessDenied"
                ? "resident_access_denied"
                : c.inside_reason === "EksEndpointUnreachable"
                  ? "endpoint_unreachable"
                  : c.inside_reason === "NoInClusterReader"
                    ? "aws_only_non_resident"
                    : "read_incomplete";
    return {
      account: c.account,
      region: c.region,
      name: c.name,
      observation: c.observation,
      aws: { ok: awsOk, words: awsWords(awsOk, receipts), receipts },
      inside: {
        ok: insideOk,
        words: insideOk ? (remote ? EKS_READER_WORDS.enrolledReading : "Warden runs inside this cluster") : words.words,
        ...(c.inside_read_at === undefined
          ? c.inside_attempted_at === undefined
            ? {}
            : { at: c.inside_attempted_at }
          : { at: c.inside_read_at }),
        ...(detail === undefined ? {} : { detail }),
        ...(cause === undefined ? {} : { cause }),
      },
      unread: !insideOk,
      next,
      notRead: remote || input.ownNetwork ? [EKS_READER_WORDS.embedded] : reasonKnown ? notReadHere(c, insideOk) : [],
    };
  });
}

export function unreadClusters(views: readonly ClusterView[]): number {
  return views.filter((v) => v.unread).length;
}

// The sentence the overview and the board carry about the inside read, in three states rather than two.
export const NO_CLUSTERS_COUNTED =
  "No cluster was counted in your accounts this run, so nothing here is evidence about any cluster: an empty count is not a clean one.";

export function unreadSentence(unread: number, total: number, awsWatched?: number): string | undefined {
  if (total <= 0) return NO_CLUSTERS_COUNTED;
  if (awsWatched !== undefined && awsWatched === 0) {
    return `0 of ${total} ${total === 1 ? "cluster" : "clusters"} watched (not yet read from AWS). Warden's checks did not read ${total === 1 ? "this cluster" : "these clusters"} from AWS or from inside.`;
  }
  if (awsWatched !== undefined && awsWatched < total) {
    const missingAws = total - awsWatched;
    const inside = Math.max(0, total - unread);
    return `${awsWatched} of ${total} ${total === 1 ? "cluster" : "clusters"} read from AWS (${missingAws} not yet read from AWS); Warden's checks ran inside ${inside} of ${total}.`;
  }
  if (unread <= 0) return undefined;
  // `unread` counts every cluster whose in-cluster read did not land, which includes the home cluster on the day its
  // own read failed.
  const one = unread === 1;
  const cost = `watched from AWS only, so silence about ${one ? "its" : "their"} workloads is not evidence ${one ? "it is" : "they are"} clean`;
  if (unread >= total) {
    return total === 1
      ? `Warden's checks did not run inside the 1 cluster in your accounts this run. It was ${cost}.`
      : `Warden's checks ran inside none of the ${total} clusters in your accounts this run. They were ${cost}.`;
  }
  return `Warden runs inside ${total - unread} of the ${total} clusters in your accounts. The other ${one ? "1 is" : `${unread} are`} ${cost}.`;
}

// ---------------------------------------------------------------------------------------------------------------
//
// A cluster under the signed scope, as Settings › Watching › Clusters shows it.

/** How a scope row treats one place: fixed (Warden's own), watched, or skipped by a narrowed scope. */
export type WatchState = "fixed" | "watched" | "skipped";

export const WATCH_WORDS: Readonly<Record<WatchState, string>> = Object.freeze({
  fixed: "Always watched",
  watched: "Watched",
  skipped: "Skipped, nothing removed",
});

const CLUSTER_ARN =
  /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;

export interface ClusterPlace {
  readonly account: string;
  readonly region: string;
  readonly name: string;
}

/** A cluster ARN's account, Region and name, or null when the text is not a cluster ARN. */
export function clusterOfArn(arn: string): ClusterPlace | null {
  const m = CLUSTER_ARN.exec(arn);
  if (m === null) return null;
  return { account: m[2] as string, region: m[1] as string, name: m[3] as string };
}

const samePlace = (a: ClusterPlace, b: ClusterPlace | null): boolean =>
  b !== null && a.account === b.account && a.region === b.region && a.name === b.name;

/**
 * How a signed scope value (`{mode, <field>: [...]}`) treats one item: `fixed` when the item is the install's own, else
 * watched or skipped by the mode.
 */
export function scopeWatch(
  scope: unknown,
  field: string,
  matches: (item: string) => boolean,
  own: boolean,
): WatchState {
  if (own) return "fixed";
  if (typeof scope !== "object" || scope === null || Array.isArray(scope)) return "watched";
  const o = scope as Readonly<Record<string, unknown>>;
  const raw = o[field];
  const items = Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string") : [];
  const listed = items.some(matches);
  if (o.mode === "only") return listed ? "watched" : "skipped";
  if (o.mode === "except") return listed ? "skipped" : "watched";
  return "watched";
}

/** How `scope.clusters` treats one cluster; ARNs are matched by their parts, so a partition never splits one. */
export function clusterWatch(c: ClusterPlace, scope: unknown, ownArn: string | null): WatchState {
  const own = ownArn !== null && samePlace(c, clusterOfArn(ownArn));
  return scopeWatch(scope, "clusters", (arn) => samePlace(c, clusterOfArn(arn)), own);
}

/** The install gate's access-entry step for one cluster, by its ARN's parts; null when it reported none. */
export function accessStepFor(
  c: ClusterPlace,
  steps: readonly { readonly check: string; readonly subject: string; readonly reason: string }[] | null,
): string | null {
  if (steps === null) return null;
  const s = steps.find((x) => x.check === "eks_access_entries" && samePlace(c, clusterOfArn(x.subject)));
  return s?.reason ?? null;
}

/** What the last run read about one cluster, from AWS and inside, in one line: the Seen column. */
export function seenWords(v: ClusterView): string {
  const inside = v.inside.ok
    ? `ran${v.inside.at === undefined ? "" : ` ${v.inside.at}`}`
    : `${v.inside.words}${v.inside.at === undefined ? "" : ` (read attempted ${v.inside.at})`}`;
  return `From AWS: ${v.aws.words}. In-cluster checks: ${inside}.`;
}
