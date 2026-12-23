import { awsReceiptClean, type ClusterFacts, clusterViews } from "../cluster/view.js";
import { hubAccountOf, type LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type ClusterRef, type Coverage, clusterObservation } from "../model/manifest.js";
import { logId } from "../obs/fields.js";
import { untrusted } from "../obs/untrusted.js";
import { BundleReader } from "../state/show.js";
import { VERSION } from "../version.js";
import { type BundleDeps, openStore, SEP } from "./bundle.js";
import type { CommandHandler } from "./types.js";

// `warden cluster preflight <name>` (multi-cluster, U5): the /clusters row for one cluster, from a terminal, before
// anyone has a console.

export type GateStatus = "PASS" | "FAIL" | "SKIP";

export interface Gate {
  id: string;
  check: string;
  status: GateStatus;
  detail: string;
}

export interface ClusterPreflightReport {
  cluster: string;
  run_id: string | null;
  started: string;
  gates: readonly Gate[];
  next: { words: string; command?: string } | null;
  gaps: number;
  exit_code: number;
}

export interface ClusterPreflightInput {
  cluster: string;
  account?: string | undefined;
  region?: string | undefined;
  config: LoadedConfig;
  // The latest run's coverage, and the id of the run that wrote it. Both null when no run has left a manifest.
  coverage: Coverage | null;
  run_id: string | null;
  now: Date;
}

function factsOf(c: ClusterRef): ClusterFacts {
  return {
    account: c.account,
    region: c.region,
    name: c.name,
    observation: clusterObservation(c),
    observed_from_aws: c.observed_from_aws === true,
    inside_read_at: c.inside_read_at,
    inside_attempted_at: c.inside_attempted_at,
    inside_reason: c.inside_reason,
  };
}

function registerGate(input: ClusterPreflightInput, matched: ClusterRef | undefined): Gate {
  const entries = input.config.config.kubernetes.clusters;
  const named = entries.filter(
    (e) =>
      e.name === input.cluster &&
      (input.account === undefined || e.account === input.account) &&
      (input.region === undefined || e.region === input.region),
  );
  const entry = named[0];
  if (entry === undefined) {
    return {
      id: "G1",
      check: "register entry",
      status: "PASS",
      detail:
        "no entry: a cluster the register does not name is watched from AWS (`aws` mode), which is the honest default. It is counted either way; the register can change a mode and can never remove a cluster from the count",
    };
  }
  // A register entry for a cluster the last run's discovery did not return is drift worth naming: either the cluster is
  // gone, or this install cannot see the account it lives in.
  if (matched === undefined && input.coverage !== null) {
    return {
      id: "G1",
      check: "register entry",
      status: "FAIL",
      detail: `the register names ${entry.account}/${entry.region}/${entry.name} in mode ${entry.mode} and the last run's discovery did not return it: either it no longer exists, or this install cannot read that account`,
    };
  }
  const reason = entry.mode === "excluded" ? `, reason ${entry.reason ?? "none"}` : "";
  return {
    id: "G1",
    check: "register entry",
    status: "PASS",
    detail: `${entry.account}/${entry.region}/${entry.name} in mode ${entry.mode}${reason}`,
  };
}

function names(coverage: Coverage): string {
  const all = coverage.clusters.map((c) => `${c.account}/${c.region}/${c.name}`);
  return all.length === 0 ? "none" : all.slice(0, 20).join(", ") + (all.length > 20 ? ", …" : "");
}

export function clusterPreflight(input: ClusterPreflightInput): ClusterPreflightReport {
  const started = input.now.toISOString();
  const cov = input.coverage;
  const matches =
    cov === null
      ? []
      : cov.clusters.filter(
          (c) =>
            c.name === input.cluster &&
            (input.account === undefined || c.account === input.account) &&
            (input.region === undefined || c.region === input.region),
        );
  const matched = matches[0];
  const gates: Gate[] = [];
  const fail = (id: string, check: string, detail: string): ClusterPreflightReport => {
    gates.push({ id, check, status: "FAIL", detail });
    return {
      cluster: input.cluster,
      run_id: input.run_id,
      started,
      gates,
      next: null,
      gaps: gates.filter((g) => g.status === "FAIL").length,
      exit_code: ExitCode.FAILED,
    };
  };

  gates.push(registerGate(input, matched));

  if (cov === null) {
    return fail(
      "G2",
      "in the environment the last run read",
      "no run has left a manifest in the state bucket, so nothing is known about any cluster yet. This is not a clean environment; it is an environment nobody has read",
    );
  }
  if (matches.length > 1) {
    return fail(
      "G2",
      "in the environment the last run read",
      `${matches.length} clusters match that name: ${matches.map((c) => `${c.account}/${c.region}/${c.name}`).join(", ")}. Name one with --account and --region`,
    );
  }
  if (matched === undefined) {
    return fail(
      "G2",
      "in the environment the last run read",
      `not among the clusters the last run's discovery returned (${names(cov)}). A cluster this install cannot see is not a cluster that is clean`,
    );
  }
  gates.push({
    id: "G2",
    check: "in the environment the last run read",
    status: "PASS",
    detail: `${matched.account}/${matched.region}/${matched.name}, discovered by eks:ListClusters and counted in both ratios`,
  });

  const facts = factsOf(matched);
  const view = clusterViews({
    clusters: [facts],
    receipts: cov.receipts,
    reads: cov.cluster_reads,
    ownNetwork: input.config.hosting === "ecs",
    hubAccount: hubAccountOf(input.config.config.state.bucket),
    ...(input.run_id === null ? {} : { run_id: input.run_id }),
  })[0];
  if (view === undefined) throw new Error("cluster view missing for a matched cluster");

  gates.push({
    id: "G3",
    check: "AWS-side read",
    status: view.aws.ok ? "PASS" : "FAIL",
    detail: view.aws.words,
  });
  gates.push({
    id: "G4",
    check: "in-cluster checks",
    status: view.inside.ok ? "PASS" : "FAIL",
    detail: [view.inside.ok ? `ran ${view.inside.at ?? ""}`.trim() : view.inside.words, view.inside.detail]
      .filter((s): s is string => s !== undefined && s !== "")
      .join(SEP),
  });
  // The cluster's own eks-audit receipt: the control-plane streams read from CloudWatch Logs.
  const audit = view.aws.receipts.find((r) => r.collector === "eks-audit");
  const auditClean = audit !== undefined && awsReceiptClean(audit);
  gates.push({
    id: "G5",
    check: "control-plane audit stream",
    status: auditClean ? "PASS" : "FAIL",
    detail:
      audit === undefined
        ? "no eks-audit receipt answers for this cluster: its control-plane streams were not read this run"
        : `${audit.status}${audit.reason === undefined ? "" : ` (${audit.reason})`} — the audit and authenticator streams of /aws/eks/<cluster>/cluster, read by the eks-audit collector`,
  });

  const gaps = gates.filter((g) => g.status === "FAIL").length;
  return {
    cluster: input.cluster,
    run_id: input.run_id,
    started,
    gates,
    next: view.next,
    gaps,
    exit_code: gaps > 0 ? ExitCode.PARTIAL : ExitCode.OK,
  };
}

function table(rows: readonly (readonly string[])[]): string {
  const widths: number[] = [];
  for (const row of rows) {
    row.forEach((cell, i) => {
      widths[i] = Math.max(widths[i] ?? 0, cell.length);
    });
  }
  return rows
    .map((row) =>
      row
        .map((cell, i) => (i === row.length - 1 ? cell : cell.padEnd(widths[i] ?? cell.length)))
        .join("  ")
        .trimEnd(),
    )
    .join("\n");
}

export function renderClusterPreflight(r: ClusterPreflightReport): string {
  const header = `WARDEN CLUSTER PREFLIGHT${SEP}${r.cluster}${SEP}${r.started}${SEP}warden ${VERSION}${SEP}run ${r.run_id ?? "none"}`;
  const body = table([["ID", "GATE", "RESULT", "DETAIL"], ...r.gates.map((g) => [g.id, g.check, g.status, g.detail])]);
  const failed = r.gates.filter((g) => g.status === "FAIL").map((g) => g.id);
  const result =
    r.exit_code === ExitCode.FAILED
      ? `result: FAILED${SEP}${failed.join(", ")}${SEP}exit ${r.exit_code}`
      : r.gaps === 0
        ? `result: COMPLETE${SEP}no gaps${SEP}exit ${r.exit_code}`
        : `result: PARTIAL${SEP}${r.gaps} gap(s): ${failed.join(", ")}${SEP}exit ${r.exit_code}`;
  const next =
    r.next === null ? "" : `next: ${r.next.words}\n${r.next.command === undefined ? "" : `  ${r.next.command}\n`}`;
  return `${header}\n${body}\n${next}${result}\n`;
}

export interface ClusterDeps extends BundleDeps {
  now?: () => Date;
}

export function makeClusterCommand(deps: ClusterDeps = {}): CommandHandler {
  return async (ctx) => {
    if (ctx.command.name !== "cluster") throw new UsageError("cluster handler invoked for another command");
    if (ctx.config === undefined) throw new UsageError("cluster needs a loaded configuration");
    const command = ctx.command;
    const stdout = ctx.stdout ?? ((text: string) => void process.stdout.write(text));
    const handle = openStore(ctx.config, ctx.env ?? process.env, ctx.log, deps);
    try {
      const reader = new BundleReader(handle.store);
      const runId = await reader.latestRunId();
      const manifest = runId === null ? null : await handle.store.getManifest(runId);
      const report = clusterPreflight({
        cluster: command.cluster,
        ...(command.account === undefined ? {} : { account: command.account }),
        ...(command.region === undefined ? {} : { region: command.region }),
        config: ctx.config,
        coverage: manifest?.coverage ?? null,
        run_id: manifest === null ? null : runId,
        now: deps.now?.() ?? new Date(),
      });
      stdout(renderClusterPreflight(report));
      ctx.log.info("cluster.preflight", {
        cluster: untrusted(report.cluster),
        gaps: report.gaps,
        exit_code: report.exit_code,
        run_id: report.run_id === null ? null : logId("run_id", report.run_id),
      });
      return { kind: "exit", code: report.exit_code };
    } finally {
      handle.close();
    }
  };
}

export const clusterCommand: CommandHandler = makeClusterCommand();
