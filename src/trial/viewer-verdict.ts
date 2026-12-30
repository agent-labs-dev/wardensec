import type { CheckCounts, Observation, Receipt, WorkerReport } from "./contract.js";
import { deniedPermissions } from "./operations.js";

type Item = Pick<Observation, "subject" | "attention" | "detailKind">;

/** The parts of a report a verdict rests on: the terminal and the saved snapshot type a check's fact differently. */
interface Report {
  readonly command: WorkerReport<string>["command"];
  readonly checks: readonly {
    readonly id: string;
    readonly status: WorkerReport<string>["checks"][number]["status"];
    readonly counts?: Pick<CheckCounts, "listed" | "denied"> | undefined;
    readonly reason?: string;
    readonly gap?: string;
    readonly items?: readonly Item[] | undefined;
  }[];
  readonly receipts: readonly Pick<Receipt, "operation" | "completed" | "outcome">[];
  readonly localRefusals: readonly unknown[];
}

/** Reads that failed, were refused or stopped at a limit leave a report with less than the whole answer. */
export function isPartial({ checks, receipts, localRefusals }: Report): boolean {
  return (
    checks.some(({ status }) => status === "gap" || status === "partial") ||
    localRefusals.length > 0 ||
    receipts.some(({ outcome }) => outcome !== "complete")
  );
}

/** The IAM actions to ask for when AWS denied a read. Empty when it denied none. */
export function missingPermissions({ checks, receipts }: Report): string[] {
  const said = (reason = "") => reason.split(", ").includes("denied");
  return deniedPermissions([
    ...checks.filter((row) => row.counts?.denied || said(row.reason) || said(row.gap)).map(({ id }) => id),
    ...receipts.filter(({ outcome }) => outcome === "denied").map(({ operation }) => operation),
  ]);
}

/** Whether AWS refused a read for the session behind it: expired, revoked, or signed by a clock that is wrong. */
const signInRejected = ({ checks, receipts }: Report): boolean =>
  receipts.some(({ outcome }) => outcome === "expired") ||
  checks.some(({ reason = "", gap = "" }) => `${reason}, ${gap}`.split(", ").includes("expired"));

/** What stands in the way of the next look: an open report, and one kept on disk until it is cleared or expires. */
export const beforeRerun = (retained: boolean): string =>
  retained
    ? "Before you run it again, finish this report, then run warden try --clear. The saved report blocks a new look until you clear it or it expires."
    : "Finish this report before you run it again.";

const lookCommand = ({ command }: Report) => (command === "try" ? "warden try" : "warden post-quantum --local");

/**
 * What to do about reads AWS denied, a sign-in it rejected, or a look that read nothing. The page and the terminal
 * both say it, since closing the report can delete the page. `elsewhere` is the command for a look made with the wrong
 * sign-in or Region.
 */
export function recovery(report: Report) {
  const permissions = missingPermissions(report);
  const unread = quietVerdict(report).kind === "unread";
  const rejected = signInRejected(report);
  if (!permissions.length && !rejected && !unread) return undefined;
  const command = lookCommand(report);
  const renew = "Sign in again and check this machine's clock";
  const denied = rejected
    ? `AWS denied some reads and rejected this sign-in for others. ${renew}.`
    : `AWS denied ${unread ? "access" : "some reads"}.`;
  return {
    advice: permissions.length
      ? `${denied} Ask your AWS admin to allow these read-only actions, then run`
      : rejected
        ? `AWS rejected this sign-in. ${renew}, then run`
        : "Check your AWS sign-in and this machine's network access to AWS, then run",
    command,
    permissions,
    elsewhere: unread ? `${command.replace("warden", "warden --profile=<name>")} --region <region>` : undefined,
  };
}

const isEdge = (id: string) => id.startsWith("pq.cloudfront.");

export const offersCloudFront = ({ checks }: Report): boolean =>
  !checks.some(({ id, status }) => isEdge(id) && status === "out-of-scope");

const undecided: ReadonlySet<Observation["detailKind"]> = new Set(["unknown", "classic", "viewerUnknown"]);

/** The observations that need review, and those Warden could not judge either way. */
export function sortFindings({ checks }: Report) {
  const found = checks.flatMap(({ id, items = [] }) => items.map((item) => ({ ...item, edge: isEdge(id) })));
  const review = found.filter(({ attention }) => attention === "review");
  // One distribution can have two observations. A listener has one, though it shares its load balancer's name.
  const reviewed = new Set(review.flatMap(({ edge, subject }) => (edge ? [subject] : [])));
  const unjudged = found.filter(
    ({ edge, subject, detailKind }) => undecided.has(detailKind) && !(edge && reviewed.has(subject)),
  );
  return { found, review, unjudged };
}

/** "2 listeners and 1 CloudFront distribution": the kinds of thing a person would open to fix them. */
export function countThings(rows: readonly { readonly edge: boolean }[]): string {
  const edges = rows.filter(({ edge }) => edge).length;
  const listeners = rows.length - edges;
  return [
    ...(listeners ? [`${listeners} ${listeners === 1 ? "listener" : "listeners"}`] : []),
    ...(edges ? [`${edges} CloudFront ${edges === 1 ? "distribution" : "distributions"}`] : []),
  ].join(" and ");
}

/** Load balancers read in full that left no observation. Unfinished reads prove nothing about the rest. */
function uncovered(report: Report): number {
  if (isPartial(report)) return 0;
  const listed = (id: string) => report.checks.find((row) => row.id === id)?.counts?.listed ?? 0;
  const observed = (id: string) =>
    new Set(report.checks.find((row) => row.id === id)?.items?.map(({ subject }) => subject)).size;
  return (
    Math.max(0, listed("pq.elbv2.load-balancers") - observed("pq.elbv2.listeners")) +
    Math.max(0, listed("pq.classic.load-balancers") - observed("pq.classic.load-balancers"))
  );
}

/** What was read but not assessed. The page and the terminal add these sentences to any verdict. */
export function caveats(report: Report): string[] {
  const { unjudged } = sortFindings(report);
  const count = uncovered(report);
  return [
    ...(unjudged.length ? [`${countThings(unjudged)} could not be judged.`] : []),
    ...(count
      ? [
          `${count} ${count === 1 ? "load balancer has" : "load balancers have"} no listener this look covers. It covers HTTP, HTTPS and TLS on Application and Network Load Balancers, and HTTPS and SSL on Classic Load Balancers.`,
        ]
      : []),
  ];
}

/**
 * What a report without a finding can say. The page and the terminal both take it from here, so one never reports a
 * clean result where the other reports none. "Nothing needs attention" takes at least one resource that was judged,
 * and "Nothing to check" takes complete reads that saw no load balancer and no distribution.
 */
export function quietVerdict(report: Report): {
  kind: "clear" | "empty" | "unassessed" | "unknown" | "unread";
  headline: string;
  detail?: string;
  command?: string;
} {
  const { found, unjudged } = sortFindings(report);
  if (found.length > unjudged.length)
    return { kind: "clear", headline: "Nothing needs attention in the resources read" };
  const cloudFront = offersCloudFront(report);
  const inventoryRead = report.receipts.some(
    ({ operation, completed }) => operation !== "sts.identity" && completed > 0,
  );
  if (isPartial(report) || !inventoryRead)
    return {
      kind: inventoryRead ? "unknown" : "unread",
      headline: "No result yet",
      detail: inventoryRead
        ? "Some reads did not finish, and Warden found nothing it can assess in the others."
        : `No load balancer${cloudFront ? " or CloudFront" : ""} read finished.`,
    };
  if (found.length || uncovered(report))
    return { kind: "unassessed", headline: "Warden could not assess what it found here" };
  return {
    kind: "empty",
    headline: "Nothing to check in this account and Region",
    detail: `Warden found no load balancer in this Region${cloudFront ? " and no CloudFront distribution in this account" : ""}. Try the Region your sites run in:`,
    command: `${lookCommand(report)} --region <region>`,
  };
}
