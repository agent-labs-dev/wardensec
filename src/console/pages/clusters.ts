import type { CheckAnswer } from "../../checks/catalogue.js";
import {
  accessStepFor,
  type ClusterView,
  clusterOfArn,
  clusterViews,
  clusterWatch,
  unreadClusters,
  unreadSentence,
  type WatchState,
} from "../../cluster/view.js";
import type { StepsView } from "../../gate/journal.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { type ClusterRatios, clusterRatioLine, fmtInt } from "../../render/layouts.js";
import { type AuditSetting, auditLogsOf, auditLogWords } from "../model/audit-log.js";
import { commandBlock, terminalCommand } from "../terminal-command.js";
import { PARAMS_WORDS } from "../words/params.js";
import { WATCHING_WORDS as W } from "../words/settings.js";
import { EKS_READER_WORDS } from "../words/status.js";
import { dateTimeWords } from "../words/when.js";
import { isOpen } from "./findings.js";

// A finding is the cluster's when it names the cluster, or, naming none, when its resource is the cluster itself (an
// EKS cluster ARN ending in /<name>).
function inCluster(
  f: { cluster?: string | undefined; resources: readonly { name?: string | undefined }[] },
  name: string,
): boolean {
  if (f.cluster !== undefined) return f.cluster === name;
  return f.resources.some((r) => /^arn:aws[a-z-]*:eks:[^:]*:[0-9]{12}:cluster\/(.+)$/.exec(r.name ?? "")?.[1] === name);
}

// Settings › Watching › Clusters (4.4 and 5.2; multi-cluster).

// The estate's own names reach this part.
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/;
export function whenUtc(at: string): string {
  return UTC_TIME.test(at) ? dateTimeWords(Date.parse(at)) : at;
}

/** What the part knows beyond the board: the signed scope, Warden's own cluster, the gate's steps, a check. */
export interface ClustersWatch {
  readonly scope?: unknown;
  /** Warden's own cluster ARN (genesis's hub facts), or null when the ledger does not name it. */
  readonly ownCluster?: string | null;
  /** The install's own AWS account, when known; clusters in other accounts are never enrolled by Watch setup. */
  readonly hubAccount?: string | null;
  /** The newest reconcile's guided steps, or null when the gate has written nothing (or was not read). */
  readonly steps?: StepsView | null;
  readonly check?: CheckAnswer | null;
  /** The cluster's logging setting as How this install is set up has it; absent when that was not read at all. */
  readonly auditSetting?: AuditSetting | undefined;
  /** "ecs" when Warden runs as ECS tasks, so in none of the clusters. */
  readonly hosting?: "ecs" | undefined;
}

function ratiosOf(c: DashboardInput["coverage"]): ClusterRatios | null {
  const fromAws = c.clusters_from_aws;
  if (fromAws === undefined) return null;
  return { fromAws, fromInside: c.clusters };
}

function awsCell(v: ClusterView, setting?: AuditSetting): string {
  // The audit log is two facts: its records (read here) and the cluster's logging setting (read elsewhere).
  const audit = `<div class="muted" data-audit-log>${escHtml(auditLogWords(auditLogsOf(v), setting))}</div>`;
  return `<span class="${v.aws.ok ? "ok" : "warn"}">${escHtml(v.aws.words)}</span>${audit}`;
}

function insideCell(v: ClusterView): string {
  const head = v.inside.ok
    ? `<span class="ok">${escHtml(
        v.inside.words === EKS_READER_WORDS.enrolledReading
          ? v.inside.at === undefined
            ? v.inside.words
            : `${v.inside.words} · ${whenUtc(v.inside.at)}`
          : v.inside.at === undefined
            ? "ran"
            : `ran ${whenUtc(v.inside.at)}`,
      )}</span>`
    : `<span class="warn">${escHtml(v.inside.words)}</span>`;
  const date = !v.inside.ok && v.inside.at !== undefined ? `Read attempted ${whenUtc(v.inside.at)}` : undefined;
  const detail = [date, v.inside.detail].filter((line) => line !== undefined).join(" · ");
  return detail === "" ? head : `${head}<div class="muted">${escHtml(detail)}</div>`;
}

function watchCell(state: WatchState): string {
  const words = state === "fixed" ? W.fixed_cluster : state === "skipped" ? W.skipped : W.watched;
  return `<span class="${state === "skipped" ? "muted" : "ok"}">${escHtml(words)}</span>`;
}

const consoleLink = (region: string): string =>
  `https://${encodeURIComponent(region)}.console.aws.amazon.com/eks/home?region=${encodeURIComponent(region)}#/clusters`;

// No mode reported for a cluster: said with the actual in-cluster read outcome, never a bare "Not known" or a false
// claim about a missing access entry.
const unreported = (v: ClusterView): string => {
  const words = v.inside.ok
    ? W.mode_unreported_inside
    : v.inside.cause === undefined
      ? W.mode_unreported_no_reason
      : W.mode_unreported_by_cause[v.inside.cause];
  return `<span class="muted">${escHtml(words)}</span>`;
};

// The access-entry step: the check's answer when a keeper just ran it, else what the gate's newest run reported. No
// journal at all is said as such, never as "no step".
function accessCell(v: ClusterView, watch: ClustersWatch): string {
  const subject = `${v.account}/${v.region}/${v.name}`;
  const item = watch.check?.items.find((i) => i.subject === subject);
  if (item !== undefined && (watch.check?.at == null || Date.parse(watch.check.at) >= (watch.steps?.at_ms ?? 0))) {
    const mode = item.detail === "API" || item.detail === "API_AND_CONFIG_MAP" ? `<code>${item.detail}</code> · ` : "";
    return item.status === "done"
      ? `${mode}<span class="ok">${escHtml(W.mode_ok)}</span>`
      : item.status === "needed"
        ? `<span class="warn">${escHtml(item.reason === "mode_config_map" ? W.step_reason.mode_config_map : W.mode_needed)}</span> <a href="${escHtml(consoleLink(v.region))}">${escHtml(W.step_open)}</a>`
        : unreported(v);
  }
  const steps = watch.steps ?? null;
  if (steps === null) return `<span class="muted">${escHtml(W.gate_unread)}</span>`;
  const reason = accessStepFor(v, steps.steps);
  if (reason === null) return unreported(v);
  const words = Object.hasOwn(W.step_reason, reason)
    ? W.step_reason[reason as keyof typeof W.step_reason]
    : W.mode_needed;
  return `<span class="warn">${escHtml(words)}</span> <a href="${escHtml(consoleLink(v.region))}">${escHtml(W.step_open)}</a> <span class="muted">${escHtml(W.step_at(dateTimeWords(steps.at_ms)))}</span>`;
}

function terminalFold(views: readonly ClusterView[], how = "", ecs = false): string {
  const lines = views
    .flatMap((v) => {
      if (!/^[a-zA-Z0-9][\w-]{0,99}$/.test(v.name) || !/^\d{12}$/.test(v.account) || !/^[a-z0-9-]+$/.test(v.region))
        return [];
      const session = PARAMS_WORDS.cluster_reader(v.account, v.region);
      const check = ecs
        ? ""
        : terminalCommand(["cluster", "preflight", v.name, "--account", v.account, "--region", v.region], session);
      const next = v.next.command === undefined ? "" : commandBlock(v.next.command, session);
      return check || next ? [`<li>${untrustedHtml(v.name)} ${next}${check}</li>`] : [];
    })
    .join("");
  return how || lines
    ? `<details class="fold"><summary>${escHtml(W.terminal)}</summary>${how}${lines ? `<ul>${lines}</ul>` : ""}</details>`
    : "";
}

function table(
  views: readonly ClusterView[],
  board: DashboardInput,
  watch: ClustersWatch,
  aliases: Map<string, string | undefined>,
): string {
  const rows = views
    .map((v) => {
      // Account AND name.
      const open = board.findings.filter((f) => isOpen(f) && f.account.id === v.account && inCluster(f, v.name)).length;
      const state = clusterWatch(v, watch.scope, watch.ownCluster ?? null);
      return `<tr data-cluster="${escHtml(v.name)}"><td>${untrustedHtml(v.name)}</td><td>${accountCell({ id: v.account, alias: aliases.get(v.account) })}</td><td>${escHtml(v.region)}</td><td>${watchCell(state)}</td><td>${awsCell(v, watch.auditSetting)}</td><td>${insideCell(v)}</td><td>${accessCell(v, watch)}</td><td>${fmtInt(open)}</td></tr>`;
    })
    .join("\n");
  const head = [W.cluster, W.account, W.region, W.watch, W.seen_aws, W.inside, W.access, W.open_findings]
    .map((h) => `<th>${escHtml(h)}</th>`)
    .join("");
  return `<div class="scroll"><table class="clusters"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
}

/** Settings › Watching › Clusters, from the newest board; before any board, it says nothing has looked yet. */
export function clustersPart(board: DashboardInput | null, watch: ClustersWatch = {}, notice = true): string {
  if (board === null) return `${notice ? `<p>${escHtml(W.no_board)}</p>` : ""}${terminalFold([])}`;
  const c = board.coverage;
  const rows = c.cluster_rows ?? [];
  const hubAccount =
    watch.hubAccount !== undefined
      ? watch.hubAccount
      : ((watch.ownCluster != null ? clusterOfArn(watch.ownCluster)?.account : undefined) ??
        /wardensec-state-([0-9]{12})-[a-z2-7]{8}/.exec(board.links.bundle_url)?.[1] ??
        null);
  const views = clusterViews({
    clusters: rows,
    receipts: c.receipts,
    run_id: board.run.run_id,
    ownNetwork: watch.hosting === "ecs",
    hubAccount,
  });
  const aliases = new Map(board.accounts.map((a): [string, string | undefined] => [a.id, a.alias]));
  const ratios = ratiosOf(c);
  // The count comes from the ratio the digest computed, never from counting these rows: one number, one computation.
  const unread = c.clusters[1] - c.clusters[0];
  const awsWatched = c.clusters_from_aws?.[0];
  const sentence = unreadSentence(unread, c.clusters[1], awsWatched);
  const unreadAwsScopes =
    awsWatched === 0 && c.clusters[1] > 0
      ? c.receipts
          .filter((r) => (r.collector === "eks" || r.collector === "eks-audit") && r.status !== "OK")
          .map(
            (r) =>
              `<li>${escHtml(r.account)}${r.region === undefined ? "" : `/${escHtml(r.region)}`}${r.cluster === undefined ? "" : `/${untrustedHtml(r.cluster)}`}: ${escHtml(r.collector)} ${escHtml(r.status)}${r.reason === undefined ? "" : ` (${escHtml(r.reason)})`}</li>`,
          )
      : [];
  const unreadScopesHtml =
    unreadAwsScopes.length === 0 ? "" : `<ul class="list" data-unread-cluster-scopes>${unreadAwsScopes.join("")}</ul>`;
  const counted = unreadClusters(views);
  const disagrees =
    rows.length > 0 && (counted !== unread || rows.length !== c.clusters[1])
      ? `This board disagrees with itself: its ratio says Warden's in-cluster checks ran in ${fmtInt(c.clusters[0])} of ${fmtInt(c.clusters[1])} clusters, and its ${fmtInt(rows.length)} per-cluster rows say ${fmtInt(rows.length - counted)}. The rows below are shown as written; trust neither number until a run reconciles them.`
      : undefined;
  const parts = [
    ratios === null
      ? `<p class="warn">${escHtml(`Only one of the two cluster counts was reported. Warden's in-cluster checks ran in ${fmtInt(c.clusters[0])} of ${fmtInt(c.clusters[1])} clusters.`)}</p>`
      : `<p><b>${escHtml(clusterRatioLine(ratios))}</b></p>`,
    sentence === undefined ? "" : `<p class="warn">${escHtml(sentence)}</p>`,
    unreadScopesHtml,
    disagrees === undefined ? "" : `<p class="warn">${escHtml(disagrees)}</p>`,
    rows.length === 0 ? `<p class="warn">${escHtml(W.no_rows)}</p>` : table(views, board, watch, aliases),
    terminalFold(
      views,
      awsWatched === 0
        ? ""
        : `<p>${escHtml(watch.hosting === "ecs" ? (rows.some((row) => row.inside_attempted_at !== undefined) ? EKS_READER_WORDS.embedded : W.ecs_from_aws) : W.from_aws)}</p>`,
      watch.hosting === "ecs",
    ),
  ];
  return parts.filter((p) => p !== "").join("\n");
}
