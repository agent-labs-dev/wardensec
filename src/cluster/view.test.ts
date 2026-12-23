import { describe, expect, it } from "vitest";
import { ClusterObservation } from "../model/manifest.js";
import {
  accessStepFor,
  awsReceiptClean,
  type ClusterFacts,
  clusterOfArn,
  clusterViews,
  clusterWatch,
  INSIDE_READ,
  NOT_READ_HERE,
  scopeWatch,
  seenWords,
  unreadClusters,
  unreadSentence,
  WATCH_WORDS,
} from "./view.js";

// The one computation every cluster surface renders (multi-cluster). What is locked here is the difference between a
// product that says "cluster: ok" and one that says what was read, by what, when, and what that leaves unread.

const ACCT = "123456789012";

function facts(over: Partial<ClusterFacts> = {}): ClusterFacts {
  return {
    account: ACCT,
    region: "us-west-2",
    name: "web",
    observation: "aws",
    observed_from_aws: true,
    inside_reason: "NoInClusterReader",
    ...over,
  };
}

const EKS_OK = { collector: "eks", account: ACCT, region: "us-west-2", status: "OK" };

describe("the cluster view", () => {
  it("keeps every cluster it is given, in order, whatever their mode", () => {
    const clusters = [
      facts({ name: "a" }),
      facts({ name: "b", observation: "excluded", inside_reason: "ByPolicy" }),
      facts({ name: "c", observation: "something-newer" }),
    ];
    const views = clusterViews({ clusters, receipts: [EKS_OK] });
    expect(views.map((v) => v.name)).toEqual(["a", "b", "c"]);
    // An unknown mode renders as itself. A default here would claim a mode the run never recorded.
    expect(views[2]?.observation).toBe("something-newer");
  });

  it("a cluster with no AWS-side receipt is not confirmed, never green", () => {
    const [v] = clusterViews({ clusters: [facts({ observed_from_aws: false })], receipts: [] });
    expect(v?.aws.ok).toBe(false);
    expect(v?.aws.words).toContain("no AWS-side receipt answers for this cluster");
    expect(v?.next.command).toBe("aws eks describe-cluster --name web --region us-west-2");
  });

  it("names the receipts that answer for a cluster, region-scoped or cluster-scoped", () => {
    const receipts = [
      EKS_OK,
      { collector: "eks", account: ACCT, cluster: "web", status: "PARTIAL", reason: "Throttled" },
      { collector: "eks", account: "999999999999", region: "us-west-2", status: "OK" },
      { collector: "iam", account: ACCT, region: "global", status: "OK" },
    ];
    const [v] = clusterViews({ clusters: [facts({ observed_from_aws: false })], receipts });
    expect(v?.aws.receipts.map((r) => r.status)).toEqual(["OK", "PARTIAL"]);
    expect(v?.aws.words).toBe("not confirmed — EKS partly read");
  });

  it("the home cluster carries when its read landed and how, and a cluster Warden does not run inside says what that costs", () => {
    const read = facts({
      name: "ops-main",
      region: "eu-west-1",
      observation: "resident",
      inside_read_at: "2026-09-12T06:00:00.000Z",
      inside_reason: undefined,
    });
    const [home, dark] = clusterViews({
      clusters: [read, facts()],
      receipts: [EKS_OK, { collector: "eks", account: ACCT, region: "eu-west-1", status: "OK" }],
      reads: { [`${ACCT}/eu-west-1/ops-main`]: { via: "in_process", items: 812 } },
    });
    expect(home?.inside.ok).toBe(true);
    expect(home?.inside.at).toBe("2026-09-12T06:00:00.000Z");
    expect(home?.inside.detail).toBe("read in process · 812 items");
    expect(home?.unread).toBe(false);
    expect(home?.next.command).toBeUndefined();
    expect(dark?.unread).toBe(true);
    expect(dark?.inside.words).toBe("none — Warden does not run inside this cluster; it is watched from AWS");
    // Honest next step: nothing is broken, what the AWS-side watch still covers, and the one check that is missing.
    expect(dark?.next.words).toContain("Nothing is broken");
    expect(dark?.next.words).toContain("settings, access and control-plane logs");
    expect(dark?.next.words).toContain("the hard-coded credentials check (V-001) does not cover it");
    expect(dark?.next.words).toContain("Nothing to do unless");
    expect(home?.inside.words).toBe("Warden runs inside this cluster");
    expect(dark?.notRead.join(" ")).toContain("no AWS API returns them");
    expect(dark?.notRead.join(" ")).not.toContain("eks-audit");
  });

  // The control-plane streams are read per cluster by the eks-audit collector, so its receipt answers for the
  // cluster beside the region-scoped eks read, and a cluster whose streams did not read is not confirmed.
  it("counts the cluster's eks-audit receipt as an AWS-side read, and a silent stream as not confirmed", () => {
    const audit = { collector: "eks-audit", account: ACCT, cluster: "web", status: "OK" };
    const [ok] = clusterViews({ clusters: [facts()], receipts: [EKS_OK, audit] });
    expect(ok?.aws.words).toBe("read — EKS complete, EKS audit log complete");
    const [silent] = clusterViews({
      clusters: [facts({ observed_from_aws: false })],
      receipts: [EKS_OK, { ...audit, status: "SUSPECT_ZERO", reason: "StreamSilent" }],
    });
    expect(silent?.aws.words).toBe("not confirmed — EKS audit log read nothing where something was expected");
    // A budget-narrowed read is a read of a shorter window: it counts, and the row names the cap.
    const capped = { ...audit, status: "PARTIAL", reason: "HighVolumeSkipped" };
    expect(awsReceiptClean(capped)).toBe(true);
    expect(awsReceiptClean({ status: "PARTIAL", reason: "Throttled" })).toBe(false);
    expect(awsReceiptClean({ status: "SUSPECT_ZERO", reason: "StreamSilent" })).toBe(false);
    const [narrowed] = clusterViews({ clusters: [facts()], receipts: [EKS_OK, capped] });
    expect(narrowed?.aws.words).toBe("read — EKS complete, EKS audit log partly read");
    // A collector cut off by its byte cap is a truncated inventory, not a chosen window.
    expect(awsReceiptClean({ status: "PARTIAL", reason: "ByteBudget" })).toBe(false);
  });

  // `inside_reason` is the k8s receipt's own reason verbatim, so the collector failure tokens land here too — and
  // the likeliest one, AccessDenied after an upgrade broke RBAC, must not render as "no receipt named a reason" on
  // all three surfaces at once. The cause a run wrote is never lost between the manifest and the row.
  it("names the common failure reasons in words rather than swallowing them", () => {
    const [v, other] = clusterViews({
      clusters: [
        facts({ inside_reason: "AccessDenied", observation: "resident" }),
        facts({ name: "web", observation: "aws", inside_reason: "NoInClusterReader" }),
      ],
      receipts: [EKS_OK],
    });
    expect(v?.inside.words).toBe("none — the in-cluster read was denied");
    expect(v?.inside.cause).toBe("resident_access_denied");
    expect(v?.unread).toBe(true);
    expect(v?.next.words).toContain("ClusterRole");
    expect(v?.next.words).toContain("wardensec-reader");
    expect(v?.next.words).toContain("warden setup eks-access");
    expect(v?.next.words).not.toMatch(/overlay|kustomize/i);
    expect(v?.next.words).not.toContain("access entry");
    // The resident cluster is the one Warden DOES run inside, so it is never told the opposite.
    expect(v?.notRead.join(" ")).not.toContain("Warden does not run inside this cluster");
    expect(NOT_READ_HERE.inside).toContain("Warden does not run inside this cluster");
    // A non-resident cluster on embedded EKS is AWS-only by design, never "not_enrolled".
    expect(other?.inside.cause).toBe("aws_only_non_resident");
    expect(other?.next.words).not.toMatch(/select it when setting up Watch/i);
  });

  // A manifest written by an older or newer build may carry a token this one has no entry for. The token is printed,
  // never replaced by "no receipt named a reason" — which says the opposite of what the manifest holds.
  it("a reason this build has no words for is said as one, not dropped", () => {
    const [v] = clusterViews({ clusters: [facts({ inside_reason: "SomeFutureReason" })], receipts: [EKS_OK] });
    expect(v?.inside.words).toContain("SomeFutureReason");
    expect(v?.inside.words).toContain("no plain-words entry");
    expect(v?.unread).toBe(true);
    expect(v?.next.words).toContain("SomeFutureReason");
  });

  // The words table is an object literal, so it inherits Object.prototype. A reason of `toString` must not resolve to
  // an inherited function — truthy, so the `??` fallback would be skipped — and every word on the row would come out
  // `undefined`, which the console then handed to escHtml and 500'd on. `inside_reason` is a free string by the time
  // it reaches here, so the prototype's own names are just more unknown tokens.
  it("treats an inherited Object.prototype name as an unknown reason, not as an entry", () => {
    for (const reason of ["toString", "constructor", "valueOf", "hasOwnProperty", "__proto__"]) {
      const [v] = clusterViews({ clusters: [facts({ inside_reason: reason })], receipts: [EKS_OK] });
      expect(typeof v?.inside.words, reason).toBe("string");
      expect(typeof v?.next.words, reason).toBe("string");
      expect(v?.inside.words, reason).toContain("no plain-words entry");
      expect(v?.inside.words, reason).toContain(reason);
      expect(v?.unread, reason).toBe(true);
    }
  });

  it("reports no cause on every unread path when the receipt named none", () => {
    const at = "2026-09-12T06:00:00.000Z";
    for (const observation of [...ClusterObservation.options, "newer-mode"]) {
      for (const inside_reason of [undefined, ""]) {
        for (const ownNetwork of [false, true]) {
          for (const inside_attempted_at of [undefined, at]) {
            for (const hubAccount of [null, ACCT, "2".repeat(12)]) {
              for (const observed_from_aws of [false, true]) {
                const [v] = clusterViews({
                  clusters: [facts({ observation, observed_from_aws, inside_reason, inside_attempted_at })],
                  receipts: [EKS_OK],
                  ownNetwork,
                  hubAccount,
                });
                const path = JSON.stringify({
                  observation,
                  ownNetwork,
                  inside_attempted_at,
                  hubAccount,
                  observed_from_aws,
                });
                expect(v?.inside, path).not.toHaveProperty("cause");
                expect(v?.inside.words, path).toBe("none — no receipt named a reason");
                if (v === undefined) throw new Error("Missing cluster view");
                expect(seenWords(v), path).toContain("no receipt named a reason");
                expect(v.notRead, path).not.toContain(NOT_READ_HERE.inside);
                if (observed_from_aws) expect(v?.next.words, path).toContain("The run did not record why");
              }
            }
          }
        }
      }
    }
  });

  // The command under "next:" is printed by `warden cluster preflight` itself, so it may never be that same command:
  // an operator asking "it doesn't work" told to run the report they are already holding has a dead end, not a step.
  it("never offers the report's own command as the next step", () => {
    const [withRun] = clusterViews({
      clusters: [facts({ inside_reason: "CollectorSilent", observation: "collector" })],
      receipts: [EKS_OK],
      run_id: "01K4RUN000000000000000",
    });
    expect(withRun?.next.command).toBe("warden show 01K4RUN000000000000000");
    const [withoutRun] = clusterViews({
      clusters: [facts({ inside_reason: "CollectorSilent", observation: "collector" })],
      receipts: [EKS_OK],
    });
    expect(withoutRun?.next.command).toBeUndefined();
  });

  it("counts the unread, and says nothing when none is unread", () => {
    const views = clusterViews({
      clusters: [facts({ name: "a" }), facts({ name: "b", inside_read_at: "2026-09-12T06:00:00.000Z" })],
      receipts: [EKS_OK],
    });
    expect(unreadClusters(views)).toBe(1);
    expect(unreadSentence(0, 4)).toBeUndefined();
    expect(unreadSentence(3, 4)).toBe(
      "Warden runs inside 1 of the 4 clusters in your accounts. The other 3 are watched from AWS only, so silence about their workloads is not evidence they are clean.",
    );
    expect(unreadSentence(1, 4)).toBe(
      "Warden runs inside 3 of the 4 clusters in your accounts. The other 1 is watched from AWS only, so silence about its workloads is not evidence it is clean.",
    );
    // The home cluster's own read failed: Warden does run inside it, so the sentence does not say otherwise.
    expect(unreadSentence(1, 1)).toBe(
      "Warden's checks did not run inside the 1 cluster in your accounts this run. It was watched from AWS only, so silence about its workloads is not evidence it is clean.",
    );
    expect(unreadSentence(4, 4)).toContain(
      "ran inside none of the 4 clusters in your accounts this run. They were watched",
    );
  });

  it("every word it can print about an unread cluster says it was not read", () => {
    for (const [reason, words] of Object.entries(INSIDE_READ)) {
      if (words === undefined) continue;
      expect(words.words, reason).toMatch(/^(none|stale|refused|partial)\b/);
      expect(words.next.length, reason).toBeGreaterThan(20);
    }
  });

  it("never offers a command that changes anything", () => {
    const reasons = [...Object.keys(INSIDE_READ), "Throttled", undefined];
    const commands = reasons.flatMap((reason) =>
      [true, false].flatMap((observed_from_aws) =>
        clusterViews({
          clusters: [facts({ inside_reason: reason, observed_from_aws })],
          receipts: [EKS_OK],
        }).map((v) => v.next.command ?? ""),
      ),
    );
    expect(commands.some((c) => c.startsWith("aws eks describe-cluster"))).toBe(true);
    for (const c of commands) {
      expect(c, c).not.toMatch(/\b(update|put|create|delete|attach|detach|modify|associate|set)-/);
    }
  });
});

// Settings › Watching › Clusters reads these. Warden's own cluster is shown fixed, a cluster a narrowed scope
// leaves out reads "Skipped, nothing removed", and the access-entry step is the gate's.
describe("a cluster under the signed scope", () => {
  const OWN = `arn:aws:eks:us-west-2:${ACCT}:cluster/home`;
  const WEB = `arn:aws:eks:us-west-2:${ACCT}:cluster/web`;
  const web = { account: ACCT, region: "us-west-2", name: "web" };
  const home = { ...web, name: "home" };

  it("reads a cluster ARN into its parts, in any partition, and nothing else", () => {
    expect(clusterOfArn(WEB)).toEqual(web);
    expect(clusterOfArn(`arn:aws-us-gov:eks:us-gov-west-1:${ACCT}:cluster/x`)).toEqual({
      account: ACCT,
      region: "us-gov-west-1",
      name: "x",
    });
    for (const bad of [
      "web",
      `arn:aws:eks:us-west-2:${ACCT}:nodegroup/web`,
      `${WEB}/extra`,
      "",
      `arn:aws:eks:us-west-2:12:cluster/web`,
    ]) {
      expect(clusterOfArn(bad), bad).toBeNull();
    }
  });

  it("keeps Warden's own cluster fixed whatever the scope says, and says a left-out cluster was only skipped", () => {
    const only = { mode: "only", clusters: [OWN] };
    expect(clusterWatch(home, only, OWN)).toBe("fixed");
    expect(clusterWatch(home, { mode: "except", clusters: [OWN] }, OWN)).toBe("fixed");
    expect(clusterWatch(web, only, OWN)).toBe("skipped");
    expect(clusterWatch(web, { mode: "only", clusters: [OWN, WEB] }, OWN)).toBe("watched");
    expect(clusterWatch(web, { mode: "except", clusters: [WEB] }, OWN)).toBe("skipped");
    expect(clusterWatch(web, { mode: "all", clusters: [] }, null)).toBe("watched");
    // A name match in another account or Region is another cluster.
    expect(clusterWatch({ ...web, account: "999999999999" }, { mode: "except", clusters: [WEB] }, OWN)).toBe("watched");
    expect(WATCH_WORDS.skipped).toBe("Skipped, nothing removed");
  });

  it("applies the same reading to accounts, with the install's own account fixed", () => {
    const scope = { mode: "only", accounts: ["111111111111"] };
    expect(scopeWatch(scope, "accounts", (a) => a === ACCT, true)).toBe("fixed");
    expect(scopeWatch(scope, "accounts", (a) => a === "111111111111", false)).toBe("watched");
    expect(scopeWatch(scope, "accounts", (a) => a === "222222222222", false)).toBe("skipped");
    // A value the console cannot read as a scope claims nothing about it: the release's default watches everything.
    expect(scopeWatch(null, "accounts", () => false, false)).toBe("watched");
  });

  it("finds the gate's access-entry step for a cluster by its ARN's parts", () => {
    const steps = [
      { check: "eks_access_entries", subject: WEB, reason: "mode_config_map" },
      { check: "eks_access_entries", subject: `arn:aws:eks:eu-west-1:${ACCT}:cluster/web`, reason: "cluster_unread" },
    ] as const;
    expect(accessStepFor(web, steps)).toBe("mode_config_map");
    expect(accessStepFor({ ...web, region: "eu-west-1" }, steps)).toBe("cluster_unread");
    expect(accessStepFor(home, steps)).toBeNull();
    expect(accessStepFor(web, null)).toBeNull();
  });

  it("says what the last run read about a cluster, from AWS and inside, in one line", () => {
    const [aws, blind] = clusterViews({
      clusters: [facts(), facts({ name: "dark", observed_from_aws: false })],
      receipts: [EKS_OK],
    });
    expect(seenWords(aws as never)).toBe(
      "From AWS: read — EKS complete. In-cluster checks: none — Warden does not run inside this cluster; it is watched from AWS.",
    );
    expect(seenWords(blind as never)).toContain("From AWS: not confirmed");
  });
});

it("reports AWS-side coverage for unenrolled hub clusters, cross-account AWS-only clusters, and dated endpoint gaps", () => {
  const at = "2026-11-27T12:15:00.000Z";
  const OTHER = "2".repeat(12);
  const views = clusterViews({
    ownNetwork: true,
    hubAccount: ACCT,
    clusters: [
      facts({ name: "unenrolled" }),
      facts({ name: "unreachable", inside_attempted_at: at, inside_reason: "EksEndpointUnreachable" }),
      facts({ name: "reachable", inside_attempted_at: at, inside_read_at: at, inside_reason: undefined }),
      facts({ name: "changed", inside_attempted_at: at, inside_reason: "AccessDenied" }),
      facts({ name: "other-acct", account: OTHER, inside_reason: "NoInClusterReader" }),
      facts({ name: "other-acct-zero", account: OTHER, inside_reason: "ByPolicy" }),
    ],
    receipts: [EKS_OK, { collector: "eks", account: OTHER, region: "us-west-2", status: "OK" }],
  });
  expect(views[0]?.inside).toMatchObject({ ok: false, words: "Not enrolled · AWS-side only", cause: "not_enrolled" });
  expect(views[0]?.next.words).toContain("no active Kubernetes API reader");
  expect(views[1]?.inside).toMatchObject({
    ok: false,
    words: "Enrolled · endpoint unreachable",
    at,
    cause: "endpoint_unreachable",
  });
  expect(views[1]?.next.words).toContain("could not reach the endpoint");
  expect(views[3]?.inside).toMatchObject({
    ok: false,
    words: "Enrolled · Kubernetes read incomplete",
    at,
    cause: "access_denied",
  });
  expect(views[2]?.inside).toMatchObject({ ok: true, words: "Enrolled and reading", at });
  for (const cross of [views[4], views[5]]) {
    expect(cross?.inside).toMatchObject({
      ok: false,
      words: "AWS-side only · another watched account",
      cause: "aws_only_other_account",
    });
    expect(cross?.next.words).toContain("read from AWS only");
    expect(cross?.next.words).not.toMatch(/select it when setting up Watch/i);
  }
});

it("names an unenrolled ECS cluster as not enrolled, never excluded, when the AWS-side read is incomplete", () => {
  const OTHER = "2".repeat(12);
  const views = clusterViews({
    ownNetwork: true,
    hubAccount: ACCT,
    clusters: [
      facts({ name: "hub-dark", observed_from_aws: false, inside_reason: "ByPolicy" }),
      facts({ name: "hub-dark-reader", observed_from_aws: false, inside_reason: "NoInClusterReader" }),
      facts({ name: "other-dark", account: OTHER, observed_from_aws: false, inside_reason: "ByPolicy" }),
    ],
    receipts: [],
  });
  for (const hub of [views[0], views[1]]) {
    expect(hub?.inside).toMatchObject({ ok: false, words: "Not enrolled · AWS-side only", cause: "not_enrolled" });
    expect(hub?.inside.words).not.toMatch(/excluded|does not run inside/i);
  }
  expect(views[2]?.inside).toMatchObject({
    ok: false,
    words: "AWS-side only · another watched account",
    cause: "aws_only_other_account",
  });
  for (const v of views) expect(v.next.words).toContain("the gap to close first");
});
