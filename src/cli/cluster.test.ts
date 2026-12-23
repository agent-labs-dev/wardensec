import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { ACCOUNT, CLUSTER, manifest, OTHER_ACCOUNT, receipt } from "../model/__fixtures__/samples.js";
import { ExitCode } from "../model/exit.js";
import type { ClusterRef, SnapshotManifest } from "../model/manifest.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { BUCKET, fakeBucket, INSTANCE, manifestFor, RUN_A, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { makeClusterCommand } from "./cluster.js";
import type { CommandContext } from "./types.js";

// `warden cluster preflight <name>` (multi-cluster): the console's /clusters row for one cluster, from a terminal.
// What this file holds: the gates are named so a reply can say "gate"; a cluster nobody reads is a gap and exits
// PARTIAL rather than silently 0; a cluster the estate does not have is a FAILURE and never a shrug; and the words are
// the console's own, not a second vocabulary.

const NOW = new Date("2026-09-12T06:30:00Z");
const DARK = "web";

function dark(name = DARK, over: Partial<ClusterRef> = {}): ClusterRef {
  return {
    account: ACCOUNT,
    region: "us-west-2",
    name,
    resident: false,
    observation: "aws",
    observed_from_aws: true,
    inside_reason: "NoInClusterReader",
    ...over,
  };
}

function rec(over: Partial<CollectorReceipt>): CollectorReceipt {
  return { ...receipt(), region: undefined, cluster: undefined, ...over } as CollectorReceipt;
}

function manifestWith(clusters: readonly ClusterRef[], extra: Partial<CollectorReceipt>[] = []): SnapshotManifest {
  const base = manifest();
  return manifestFor(RUN_A, {
    coverage: {
      ...base.coverage,
      clusters: [...base.coverage.clusters, ...clusters],
      receipts: [
        ...base.coverage.receipts,
        rec({ collector: "eks", account: ACCOUNT, region: "us-west-2" }),
        rec({ collector: "eks-audit", account: ACCOUNT, cluster: CLUSTER }),
        ...extra.map((o) => rec(o)),
      ],
      cluster_reads: {
        ...base.coverage.cluster_reads,
        ...Object.fromEntries(clusters.map((c) => [`${c.account}/${c.region}/${c.name}`, { via: "none" as const }])),
      },
    },
  });
}

async function harness(m: SnapshotManifest | null) {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  if (m !== null) await store.putManifest(m);
  const paths = makeEstate();
  const config = loadConfig({ paths, env: {}, needs: { policy: true } });
  const out: string[] = [];
  const command = makeClusterCommand({ store: () => store, now: () => NOW });
  const run = (cluster: string, over: { account?: string; region?: string } = {}) =>
    command({
      command: { name: "cluster", action: "preflight", cluster, ...over },
      config,
      log: createObsLogger({ level: "silent" }),
      paths,
      env: {},
      stdout: (s) => void out.push(s),
    } satisfies CommandContext);
  return { run, text: () => out.join("") };
}

describe("warden cluster preflight", () => {
  it("passes every install service for the cluster Warden runs in, and says what it still does not read there", async () => {
    const h = await harness(manifestWith([]));
    const result = await h.run(CLUSTER);
    expect(result).toEqual({ kind: "exit", code: ExitCode.OK });
    const text = h.text();
    expect(text).toContain("WARDEN CLUSTER PREFLIGHT");
    expect(text).toMatch(/G2 +in the environment the last run read +PASS/);
    expect(text).toMatch(/G3 +AWS-side read +PASS +read — EKS complete/);
    expect(text).toMatch(/G4 +in-cluster checks +PASS/);
    expect(text).toContain("ran 2026-09-08T06:10:00Z");
    expect(text).toContain("read in process");
    // Bundle ingest is a SKIP row with a sentence, never an absent row; the audit stream is a real gate.
    expect(text).not.toContain("bundle");
    expect(text).toMatch(/G5 +control-plane audit stream +PASS +OK — the audit and authenticator streams/);
    expect(text).not.toContain("the eks-audit collector is not in this build");
    expect(text).toContain("result: COMPLETE");
    expect(text).toContain("exit 0");
  });

  it("a cluster nobody reads is a gap with a named gate, a next step and a read-only command", async () => {
    const h = await harness(manifestWith([dark()], [{ collector: "eks-audit", account: ACCOUNT, cluster: DARK }]));
    const result = await h.run(DARK);
    expect(result).toEqual({ kind: "exit", code: ExitCode.PARTIAL });
    const text = h.text();
    expect(text).toContain("none — Warden does not run inside this cluster; it is watched from AWS");
    expect(text).toContain("result: PARTIAL");
    expect(text).toContain("1 gap(s): G4");
    expect(text).toContain(
      "next: Nothing is broken: Warden runs inside its home cluster and watches every other cluster from AWS",
    );
    expect(text).toContain(`aws eks describe-cluster --name ${DARK} --region us-west-2 --query cluster.logging`);
    // Read-only, always: a printed command that changes anything is a command someone pastes into production.
    expect(text).not.toMatch(/aws [a-z0-9-]+ (update|put|create|delete|attach|modify|associate)-/);
  });

  // This verb exists so the answer to "it doesn't work" is a gate and a command. Printing its own invocation under
  // "next:" is a dead end — the operator is already holding the output. Where the answer is a receipt, the command
  // that shows the receipt is the one worth pasting.
  it("never tells the reader to run the report they are reading", async () => {
    const home = dark(DARK, { resident: true, observation: "resident", inside_reason: "AccessDenied" });
    const h = await harness(manifestWith([home]));
    expect(await h.run(DARK)).toEqual({ kind: "exit", code: ExitCode.PARTIAL });
    const text = h.text();
    expect(text).toContain("none — the in-cluster read was denied");
    expect(text).not.toContain("warden cluster preflight");
    expect(text).toContain(`warden show ${RUN_A}`);
  });

  // The resident cluster is the one Warden DOES run in, and its reason is the k8s receipt's own token.
  it("names a denied in-cluster read, and does not tell the home cluster it is unreachable", async () => {
    const home = dark(DARK, { resident: true, observation: "resident", inside_reason: "AccessDenied" });
    const h = await harness(manifestWith([home]));
    expect(await h.run(DARK)).toEqual({ kind: "exit", code: ExitCode.PARTIAL });
    const text = h.text();
    expect(text).toContain("none — the in-cluster read was denied");
    expect(text).not.toContain("no receipt named a reason");
    expect(text).toContain("clusterrole wardensec-reader");
  });

  it("a cluster whose AWS-side read did not come back clean fails G3 and names the receipt", async () => {
    const m = manifestWith(
      [dark(DARK, { observed_from_aws: false })],
      [
        { collector: "eks", account: ACCOUNT, region: "us-west-2", status: "FAILED", reason: "AccessDenied" },
        { collector: "eks-audit", account: ACCOUNT, cluster: DARK },
      ],
    );
    const h = await harness(m);
    expect(await h.run(DARK)).toEqual({ kind: "exit", code: ExitCode.PARTIAL });
    const text = h.text();
    expect(text).toContain("not confirmed — EKS failed");
    expect(text).toContain("2 gap(s): G3, G4");
    expect(text).toContain(`aws eks describe-cluster --name ${DARK} --region us-west-2`);
  });

  it("a cluster the last run never discovered fails, names the ones it did, and never reads as clean", async () => {
    const h = await harness(manifestWith([]));
    expect(await h.run("not-in-the-estate")).toEqual({ kind: "exit", code: ExitCode.FAILED });
    const text = h.text();
    expect(text).toContain("not among the clusters the last run's discovery returned");
    expect(text).toContain(CLUSTER);
    expect(text).toContain("A cluster this install cannot see is not a cluster that is clean");
    expect(text).toContain("result: FAILED");
  });

  it("two clusters of one name need --account and --region, and says so rather than picking one", async () => {
    const h = await harness(manifestWith([dark(), dark(DARK, { account: OTHER_ACCOUNT, region: "us-east-1" })]));
    expect(await h.run(DARK)).toEqual({ kind: "exit", code: ExitCode.FAILED });
    expect(h.text()).toContain("Name one with --account and --region");
    const one = await harness(manifestWith([dark(), dark(DARK, { account: OTHER_ACCOUNT, region: "us-east-1" })]));
    expect(await one.run(DARK, { account: OTHER_ACCOUNT, region: "us-east-1" })).toEqual({
      kind: "exit",
      code: ExitCode.PARTIAL,
    });
    expect(one.text()).toContain(`${OTHER_ACCOUNT}/us-east-1/${DARK}`);
  });

  it("before any run has left a manifest, says nobody has read the environment — not that it is clean", async () => {
    const h = await harness(null);
    expect(await h.run(CLUSTER)).toEqual({ kind: "exit", code: ExitCode.FAILED });
    const text = h.text();
    expect(text).toContain("no run has left a manifest in the state bucket");
    expect(text).toContain("This is not a clean environment; it is an environment nobody has read");
    expect(text).toContain("run none");
  });
});
