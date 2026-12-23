import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { pinned } from "../../../tools/pinned.js";
import { releaseCommand } from "../../release/command.js";
import {
  awsError,
  type EstateOptions,
  edgeOutputs,
  estate,
  estateRoutes,
  SIGNER_ALIAS,
  shapeIssues,
  TG_CONSOLE,
  TG_SIGNER,
} from "../__fixtures__/estate.js";
import { BundleError } from "../bundle.js";
import type { ChartRelease } from "../context.js";
import {
  type ControllersRead,
  type ControllersRecord,
  ESO_DESCRIBE_COMMAND,
  ESO_PODS_COMMAND,
  esoNotReadySentence,
  esoNotReconcilingSentence,
  LBC_PODS_COMMAND,
  lbcNotReconcilingSentence,
} from "../kube/controllers.js";
import type { ImagesPolicyRead } from "../kube/images-policy.js";
import type { WorkloadsRead } from "../kube/workloads.js";
import { runCheck } from "./index.js";
import { ipv4InCidr, r11Deploy } from "./r11-deploy.js";

async function r11(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r11Deploy(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

type Target = { Target: { Id: string; Port?: number }; TargetHealth: Record<string, string> };
const targets = (consoleTargets: Target[], signerTargets: Target[] = [healthy(SIGNER_ALIAS)]) => ({
  "elasticloadbalancing:DescribeTargetHealth": (input: Readonly<Record<string, unknown>>) => ({
    TargetHealthDescriptions:
      input.TargetGroupArn === TG_CONSOLE ? consoleTargets : input.TargetGroupArn === TG_SIGNER ? signerTargets : [],
  }),
});
function healthy(ip: string): Target {
  return { Target: { Id: ip, Port: 8080 }, TargetHealth: { State: "healthy" } };
}

describe("R11 Connect and deploy", () => {
  // the signer is a function; its target group holds the live alias, which the edge stack registers.
  it("is done when the console has its two healthy pods inside the VPC and the signer its one healthy function", async () => {
    const { result } = await r11();
    expect(result.status).toBe("done");
    expect(result.evidence).toEqual([
      { label: "Console target group", value: "2 healthy of 2 desired at 10.0.40.12, 10.0.40.13" },
      { label: "Signer target group", value: "1 healthy target, the signer function's live alias" },
    ]);
  });

  // An empty console target group has several causes; the row says the one the gate measured when it last applied
  // the chart (its record in gate/cluster.json), "nothing applied yet" only for objects that do not exist, and "not
  // read" otherwise. It never states a cause it did not measure.
  describe("with the console target group empty", () => {
    const AT = "2026-10-29T10:00:00.000Z";
    const reading = (state: string, object: string | null = null, reason: string | null = null) =>
      ({ state, object, reason }) as ControllersRecord["eso"];
    const record = (eso: ControllersRecord["eso"], lbc: ControllersRecord["lbc"]): ControllersRead => ({
      read: true,
      record: { kube_plan_sha256: "a".repeat(64), measured_at: AT, waited_s: 60, eso, lbc },
    });
    const empty = (controllers?: ControllersRead) =>
      r11({
        routes: targets([]),
        ...(controllers === undefined ? {} : { controllers: () => Promise.resolve(controllers) }),
      });
    const NO_GUESS = /cannot tell which of two causes|CRDs installed but no/;

    it("with no read of the record (the hosted page) says not read, and asks for Connect with ValuesForRender", async () => {
      const { result } = await empty();
      expect(result.status).toBe("needs_you");
      expect(result.summary).toBe(
        "Console target group: 0 of 0 targets. Whether the rendered overlay was applied, and whether the cluster controllers act on it, was not read: this page holds no read of the install service's cluster record, which warden --root-sha256=<root-sha256> setup plan --to <release> reads on the workstation.",
      );
      expect(result.summary).not.toMatch(NO_GUESS);
      expect(result.fix?.copy).toBe(edgeOutputs().ValuesForRender);
      expect(result.fix?.link).toBe("https://github.com/example-org/warden/actions/workflows/connect-console.yml");
    });

    it("says not read, and why, when the record could not be read, holds no measurement, or the install service's read was refused", async () => {
      const cases: [ControllersRead, string][] = [
        [{ read: false, why: "s3:GetObject failed with AccessDenied" }, "s3:GetObject failed with AccessDenied"],
        [
          { read: true, record: null },
          "the install service's cluster record holds no measurement, so the install service has not applied the chart here",
        ],
        [
          record(reading("unread", "SecretStore wardensec-sm"), reading("settled")),
          "the cluster refused the install service's read of the controllers' status when it applied the chart (29 Oct 10:00 UTC)",
        ],
      ];
      for (const [read, why] of cases) {
        const { result } = await empty(read);
        expect(result.status, why).toBe("needs_you");
        expect(result.summary).toContain(`was not read: ${why}.`);
        expect(result.summary).not.toMatch(NO_GUESS);
      }
    });

    it("says nothing is applied yet only when the install service found none of the objects", async () => {
      const { result } = await empty(
        record(
          reading("absent", "SecretStore wardensec-sm"),
          reading("absent", "TargetGroupBinding wardensec-console"),
        ),
      );
      expect(result.status).toBe("needs_you");
      expect(result.summary).toBe(
        "Console target group: 0 of 0 targets. Nothing has applied the rendered overlay yet: when the install service last applied the chart (29 Oct 10:00 UTC) the cluster did not hold Warden's SecretStore wardensec-sm or TargetGroupBinding wardensec-console.",
      );
      expect(result.fix?.copy).toBe(edgeOutputs().ValuesForRender);
      const one = await empty(record(reading("settled"), reading("absent")));
      expect(one.result.summary).toContain("the cluster did not hold Warden's TargetGroupBinding.");
    });

    it("says the controller's sentence and command only on the install service's measurement", async () => {
      const cases: [ControllersRead, string, string][] = [
        [
          record(reading("not_ready", "SecretStore wardensec-sm", "ValidationFailed"), reading("settled")),
          esoNotReadySentence("SecretStore wardensec-sm", "ValidationFailed"),
          ESO_DESCRIBE_COMMAND,
        ],
        [
          record(reading("not_reconciling", "SecretStore wardensec-sm"), reading("settled")),
          esoNotReconcilingSentence("SecretStore wardensec-sm", 60),
          ESO_PODS_COMMAND,
        ],
        [
          record(reading("settled"), reading("not_reconciling", "TargetGroupBinding wardensec-console")),
          lbcNotReconcilingSentence("TargetGroupBinding wardensec-console", 60),
          LBC_PODS_COMMAND,
        ],
      ];
      for (const [read, sentence, command] of cases) {
        const { result } = await empty(read);
        expect(result.status, sentence).toBe("problem");
        expect(result.summary).toBe(
          `Console target group: 0 of 0 targets. ${sentence} Measured when the install service applied the chart (29 Oct 10:00 UTC).`,
        );
        expect(result.fix?.copy).toBe(command);
        expect(result.fix?.text).toContain("run A11 again");
      }
    });

    it("says which controller was not measured, and its command, when the last apply left its objects as they were", async () => {
      const { result } = await empty(record(reading("settled"), reading("unmeasured")));
      expect(result.status).toBe("needs_you");
      expect(result.summary).toBe(
        "Console target group: 0 of 0 targets. Whether the AWS Load Balancer Controller acts on Warden's objects was not measured: the install service's last apply of the chart (29 Oct 10:00 UTC) left them as they were, so their status is from an earlier apply. No console pod address is registered yet.",
      );
      expect(result.fix?.copy).toBe(LBC_PODS_COMMAND);
      const both = await empty(record(reading("unmeasured"), reading("unmeasured")));
      expect(both.result.summary).toContain(
        "Whether the External Secrets controller (ESO) and the AWS Load Balancer Controller act on Warden's objects was not measured:",
      );
      expect(both.result.fix?.copy).toBe(LBC_PODS_COMMAND);
      const eso = await empty(record(reading("unmeasured"), reading("settled")));
      expect(eso.result.fix?.copy).toBe(ESO_PODS_COMMAND);
      expect(eso.result.summary).not.toMatch(/answered/);
    });

    it("waits on the console pod when both controllers answered", async () => {
      const { result } = await empty(record(reading("settled"), reading("settled")));
      expect(result.status).toBe("waiting");
      expect(result.summary).toBe(
        "Console target group: 0 of 0 targets. Both cluster controllers answered when the install service applied the chart (29 Oct 10:00 UTC): ESO marked Warden's secrets Ready and the binding is reconciled. No console pod address is registered yet.",
      );
      expect(result.fix?.copy).toBe("kubectl -n wardensec get deployment wardensec-console");
    });
  });

  it("names an unhealthy signer function, and something other than the console answering its health check", async () => {
    const { result } = await r11({
      routes: targets(
        [healthy("10.0.40.12")],
        [{ Target: { Id: SIGNER_ALIAS }, TargetHealth: { State: "unhealthy", Reason: "Target.FailedHealthChecks" } }],
      ),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe("Signer target group: 1 unhealthy target (Target.FailedHealthChecks).");
    expect(result.fix?.text).toContain("/aws/lambda/wardensec-signer");
    const mismatch = await r11({
      routes: targets([
        {
          Target: { Id: "10.0.40.12", Port: 8080 },
          TargetHealth: {
            State: "unhealthy",
            Reason: "Target.ResponseCodeMismatch",
            Description: "Health checks failed with these codes: [200]",
          },
        },
      ]),
    });
    expect(mismatch.result.summary).toBe(
      "Console target group: 1 unhealthy target (Target.ResponseCodeMismatch: 200). Something other than the Warden console answers on that IP. Check the TargetGroupBinding in the wardensec namespace.",
    );
    const timeout = await r11({
      routes: targets([
        { Target: { Id: "10.0.40.12" }, TargetHealth: { State: "unhealthy", Reason: "Target.Timeout" } },
      ]),
    });
    expect(timeout.result.summary).toBe("Console target group: 1 unhealthy target (Target.Timeout).");
  });

  it("refuses a registered address outside the VPC", async () => {
    const { result } = await r11({ routes: targets([healthy("192.0.2.10")]) });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "Console target group has a target at 192.0.2.10, outside vpc-0123456789abcdef0's addresses. Only Warden's own pod may be registered there.",
    );
  });

  it("refuses a signer target group holding anything but the signer function's live alias, or nothing", async () => {
    for (const id of [
      "10.0.41.7",
      SIGNER_ALIAS.replace(":live", ":7"),
      SIGNER_ALIAS.replace("wardensec-signer", "wardensec-signer-evil"),
    ]) {
      const { result } = await r11({ routes: targets([healthy("10.0.40.12")], [healthy(id)]) });
      expect(result.status, id).toBe("problem");
      expect(result.summary).toBe(
        `Signer target group holds ${id}, which is not the signer function's live alias. Only the console endpoint stack's own function may be registered there.`,
      );
    }
    const empty = await r11({ routes: targets([healthy("10.0.40.12")], []) });
    expect(empty.result.summary).toBe("Signer target group holds no function, so the signing page answers nothing.");
    const both = await r11({ routes: targets([healthy("10.0.40.12")], [healthy(SIGNER_ALIAS), healthy("10.0.41.7")]) });
    expect(both.result.status).toBe("problem");
  });

  it("waits while a target registers or a pod rolls", async () => {
    const registering = await r11({
      routes: targets([{ Target: { Id: "10.0.40.12" }, TargetHealth: { State: "initial" } }]),
    });
    expect(registering.result.status).toBe("waiting");
    expect(registering.result.summary).toBe("Console target group: 1 target is registering or draining.");
  });

  // the chart runs two console replicas at standard size and one at small (wardensec-cluster FootprintSize).
  describe("against the console's replicas for the install's size", () => {
    const draining = (ip: string): Target => ({ Target: { Id: ip }, TargetHealth: { State: "draining" } });
    const small = { cluster: { outputs: { FootprintSize: "small" } } } as const;

    it("is done with two healthy of two desired at standard size", async () => {
      const { result } = await r11({ cluster: {}, routes: targets([healthy("10.0.40.12"), healthy("10.0.40.13")]) });
      expect(result.status).toBe("done");
      expect(result.evidence[0]?.value).toBe("2 healthy of 2 desired at 10.0.40.12, 10.0.40.13");
    });

    it("waits on one healthy of two, naming the shortfall, not a roll", async () => {
      const { result } = await r11({ routes: targets([healthy("10.0.40.12")]) });
      expect(result.status).toBe("waiting");
      expect(result.summary).toBe(
        "Console target group has 1 healthy of the 2 the console runs at this size, and nothing registering.",
      );
    });

    it("says a pod rolls with three targets and one draining", async () => {
      const { result } = await r11({
        routes: targets([healthy("10.0.40.12"), healthy("10.0.40.13"), draining("10.0.40.14")]),
      });
      expect(result.status).toBe("waiting");
      expect(result.summary).toBe("Console target group has 2 healthy of 2 desired while a pod rolls.");
    });

    it("says a pod rolls with more healthy than desired", async () => {
      const { result } = await r11({ ...small, routes: targets([healthy("10.0.40.12"), healthy("10.0.40.13")]) });
      expect(result.summary).toBe("Console target group has 2 healthy of 1 desired while a pod rolls.");
    });

    it("is done with one healthy of one desired at small size", async () => {
      const { result } = await r11({ ...small, routes: targets([healthy("10.0.40.12")]) });
      expect(result.status).toBe("done");
      expect(result.evidence[0]?.value).toBe("1 healthy of 1 desired at 10.0.40.12");
    });

    it("waits, claiming nothing, when wardensec-cluster cannot be read", async () => {
      const read = estateRoutes()["cloudformation:DescribeStacks"];
      const { result } = await r11({
        routes: {
          "cloudformation:DescribeStacks": (input, region) => {
            if (input.StackName === "wardensec-cluster")
              throw awsError("cloudformation", "DescribeStacks", "AccessDenied");
            return read?.(input, region);
          },
        },
      });
      expect(result.status).toBe("waiting");
      expect(result.summary).toContain("wardensec-cluster was not read (cloudformation:DescribeStacks AccessDenied)");
    });

    it("refuses a size this release does not run", async () => {
      const { result } = await r11({ cluster: { outputs: { FootprintSize: "tiny" } } });
      expect(result.status).toBe("problem");
      expect(result.summary).toContain('FootprintSize output is "tiny"');
    });
  });

  it("refuses a stack whose outputs are missing or whose ValuesForRender does not validate", async () => {
    expect((await r11({ edge: { outputs: { SignerTargetGroupArn: undefined } } })).result.summary).toBe(
      "wardensec-edge has no SignerTargetGroupArn output, so the deploy cannot be checked.",
    );
    const invalid = await r11({ edge: { outputs: { ValuesForRender: "{}" } } });
    expect(invalid.result.status).toBe("problem");
    expect(invalid.result.summary).toMatch(/^The console endpoint stack's ValuesForRender output does not validate: /);
  });

  // R11 reads the pinned Public Suffix List — parseValuesForRender needs it — and caught it nowhere. A list that
  // would not load therefore left the row through the checklist runner's last clause as "the check stopped on an
  // answer it did not expect", with "Reload this page" under it, over a deploy that was Synced and Healthy. A row
  // that could not read a file it needs and a row that broke are different states, and this is the one that tells
  // them apart: the file is named, and so is what to do about it.
  it("names the data file it could not read instead of reporting a crash", async () => {
    const e = estate({
      bundle: {
        psl: () => {
          throw new BundleError(
            "public-suffix-list.dat is not at /src/setup/public-suffix-list.dat",
            "Use the repo copy.",
          );
        },
      },
    });
    const result = await runCheck(r11Deploy(e.deps), e.ctx, e.deps);
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "Could not check the deploy: public-suffix-list.dat is not at /src/setup/public-suffix-list.dat.",
    );
    expect(result.fix?.text).toBe("Use the repo copy.");
    expect(result.summary).not.toContain("did not expect");
    expect(result.fix?.text).not.toContain("Reload");
  });

  it("still reports a genuine crash as a crash, which is a different state", async () => {
    const e = estate({
      bundle: {
        psl: () => {
          throw new Error("something else entirely");
        },
      },
    });
    const result = await runCheck(r11Deploy(e.deps), e.ctx, e.deps);
    expect(result.summary).toBe("Could not check the deploy: the check stopped on an answer it did not expect.");
  });

  // before the first signature A11 is done only on this release's images.
  describe("against this release's images", () => {
    const OLD = `sha256:1b66ae9d${"0".repeat(56)}`;
    const NEW = `sha256:5cded922${"1".repeat(56)}`;
    const ARM = `sha256:${"2".repeat(64)}`;
    const CFG = `sha256:${"3".repeat(64)}`;
    const release = { name: "0.0.0-beta.45", index: NEW, platforms: [ARM], configs: [CFG] };
    const pods = (...ids: string[]): WorkloadsRead => ({
      read: true,
      lane: "ready",
      scan: "none",
      laneStalled: null,
      faults: [],
      images: ids.map((id, i) => ({ app: i === 0 ? "wardensec-lane" : "wardensec-console", imageId: id })),
    });
    // The live images policy, narrowed to the release given: what A11's last pass writes.
    const narrowed = (index = NEW, repo = "repo"): ImagesPolicyRead => ({
      read: true,
      policy: "present",
      lists: ["wardensec", "wardensec-console", "wardensec-egress"].map((service_account) => ({
        service_account,
        refs: [`${repo}@${index}`],
      })),
    });
    const run = (
      read: WorkloadsRead,
      chartRelease: ChartRelease | null | { unread: string } = release,
      policy: ImagesPolicyRead | null = narrowed(),
    ) =>
      r11({
        workloads: () => Promise.resolve(read),
        chartRelease: () => Promise.resolve(chartRelease),
        ...(policy === null ? {} : { imagesPolicy: () => Promise.resolve(policy) }),
      });

    it("waits, naming both digests, while healthy pods run another release's image", async () => {
      const { result } = await run(pods(`repo@${NEW}`, `123.dkr.ecr/x@${OLD}`));
      expect(result.status).toBe("waiting");
      expect(result.summary).toBe(
        "The cluster runs image 1b66ae9d; this release, 0.0.0-beta.45, is 5cded922. A11 applies this release's chart.",
      );
    });

    it("is done when every pod runs this release's index or platform manifest", async () => {
      const { result } = await run(pods(`repo@${NEW}`, `repo@${ARM}`, CFG, ""));
      expect(result.status).toBe("done");
      expect(result.evidence).toContainEqual({
        label: "Images",
        value: "The console, egress and live-events workloads run 0.0.0-beta.45's image.",
      });
    });

    it("waits, never done, when whether the window is open was not read", async () => {
      const { result } = await run(pods(`repo@${OLD}`), { unread: "the ledger" });
      expect(result.status).toBe("waiting");
      expect(result.summary).toMatch(/^Whether this release's chart runs is unknown: .*\(the ledger\)/);
    });

    it("skips the release comparison when none is given", async () => {
      const { result } = await run(pods(`repo@${OLD}`), null);
      expect(result.status).toBe("done");
    });

    // after the first signature, the image compare holds too, and says whether this release is adopted.
    it("after genesis waits while pods run another image, naming whether this release is adopted", async () => {
      const stale = pods(`repo@${OLD}`);
      const notAdopted = await run(stale, { ...release, adopted: false });
      expect(notAdopted.result.status).toBe("waiting");
      expect(notAdopted.result.summary).toBe(
        "The cluster runs image 1b66ae9d; this release, 0.0.0-beta.45, is 5cded922 and is not adopted yet.",
      );
      expect(notAdopted.result.fix?.text).toContain("Install › Version");
      const adopted = await run(stale, { ...release, adopted: true });
      expect(adopted.result.summary).toBe("The cluster runs image 1b66ae9d; this release, 0.0.0-beta.45, is 5cded922.");
      expect(adopted.result.fix?.text).toMatch(pinned("upgrade"));
      expect(adopted.result.fix?.text).not.toContain("bootstrap");
      expect(adopted.result.fix?.copy).toMatch(pinned("upgrade"));
      expect((await run(pods(`repo@${NEW}`), { ...release, adopted: true })).result.status).toBe("done");
    });

    it("requires ready containers from the install repository for every long-running workload", async () => {
      const imageRef = `111122223333.dkr.ecr.us-east-1.amazonaws.com/wardensec/abcd2345/wardensec@${NEW}`;
      const started = ["wardensec-console", "wardensec-egress", "wardensec-lane"].map((app) => ({
        app,
        imageId: ARM,
        imageRef,
        ready: true,
      }));
      const target = { ...release, imageRef };
      const world = {
        ...pods(),
        read: true as const,
        lane: "ready" as const,
        scan: "none" as const,
        laneStalled: null,
        faults: [],
      };
      expect((await run({ ...world, images: [] }, target)).result.status).toBe("waiting");
      expect((await run({ ...world, images: started.slice(0, 2) }, target)).result.status).toBe("waiting");
      expect(
        (await run({ ...world, images: started.map((x) => ({ ...x, imageRef: `legacy-cache@${NEW}` })) }, target))
          .result.status,
      ).toBe("waiting");
      const owned = narrowed(NEW, imageRef.slice(0, imageRef.indexOf("@")));
      expect((await run({ ...world, images: started }, target, owned)).result.status).toBe("done");
    });

    // the console up on this release's image is not A11 done. Its last pass narrows the images policy so that
    // only this release's image is admitted; a stop in that pass left both admitted, and the plan read A11 done.
    describe("A11's last pass, the narrow, seen in the live images policy", () => {
      const both = (): ImagesPolicyRead => ({
        read: true,
        policy: "present",
        lists: ["wardensec", "wardensec-console", "wardensec-egress"].map((service_account) => ({
          service_account,
          refs: [`repo@${NEW}`, `repo@${OLD}`],
        })),
      });
      const up = pods(`repo@${NEW}`, `repo@${ARM}`);

      it("is not done while the policy still admits another image, and says so and what to run", async () => {
        const { result } = await run(up, release, both());
        expect(result.status).toBe("waiting");
        expect(result.summary).toBe(
          "A11 is not finished: the images policy still admits sha256:1b66ae9d for the wardensec service account besides this release's image. Its last pass narrows the images policy to this release's image once the pods are proved, and that has not taken effect.",
        );
        expect(result.fix?.text).toBe(
          "Run A11 again: it applies this release's objects again, proves the pods and narrows the images policy. Setup keeps the bootstrap window open until then.",
        );
        expect(result.fix?.copy).toBeUndefined();
      });

      it("checks the policy after the window closes before the first signature, even without pod access", async () => {
        const target = { ...release, bootstrapClosed: true } as const;
        const unread: WorkloadsRead = { read: false, why: "pod access was removed" };
        const { result } = await run(unread, target, both());
        expect(result.status).toBe("problem");
        expect(result.summary).toContain("The bootstrap window is closed and the images policy still admits");
        expect(result.fix?.text).toBe(
          "Setup cannot narrow the images policy after the bootstrap window closes. Before the first signature, have the account administrator run warden uninstall and start again from A02.",
        );
        expect((await run(unread, target, null)).result.status).toBe("problem");
        expect((await run(unread, target)).result.status).toBe("done");
      });

      it("is done once a rerun's narrow is in effect, and says what it read", async () => {
        expect((await run(up, release, both())).result.status).toBe("waiting");
        const { result } = await run(up, release, narrowed());
        expect(result.status).toBe("done");
        expect(result.evidence).toContainEqual({
          label: "Images policy",
          value: "The images policy admits 0.0.0-beta.45's image and no other.",
        });
      });

      it("is never done when the narrow was not seen: unread, not readable here, absent or not the install service's", async () => {
        const unread = await run(up, release, { read: false, why: "the install service could not read it" });
        expect(unread.result.status).toBe("waiting");
        expect(unread.result.summary).toBe(
          "Whether A11 finished is unknown: the images policy was not read: the install service could not read it. A11 is done only once the images policy admits this release's image alone, which its last pass writes.",
        );
        const nowhere = await run(up, release, null);
        expect(nowhere.result.status).toBe("waiting");
        expect(nowhere.result.summary).toContain("this session has no way to the install service");
        expect((await run(up, release, { read: true, policy: "absent" })).result.summary).toContain(
          "the cluster holds no images policy (wardensec-images)",
        );
        expect((await run(up, release, { read: true, policy: "foreign" })).result.summary).toContain(
          "is not one the install service writes",
        );
        const short: ImagesPolicyRead = {
          read: true,
          policy: "present",
          lists: [{ service_account: "wardensec", refs: [`repo@${NEW}`] }],
        };
        expect((await run(up, release, short)).result.summary).toContain(
          "holds no list for the wardensec-console service account",
        );
      });

      it("holds an install-owned repository to its full reference, never the digest alone", async () => {
        const imageRef = `111122223333.dkr.ecr.us-east-1.amazonaws.com/wardensec/abcd2345/wardensec@${NEW}`;
        const started = ["wardensec-console", "wardensec-egress", "wardensec-lane"].map((app) => ({
          app,
          imageId: ARM,
          imageRef,
          ready: true,
        }));
        const world: WorkloadsRead = {
          read: true,
          lane: "ready",
          scan: "none",
          laneStalled: null,
          faults: [],
          images: started,
        };
        const target = { ...release, imageRef };
        const repo = "111122223333.dkr.ecr.us-east-1.amazonaws.com/wardensec/abcd2345/wardensec";
        expect((await run(world, target, narrowed(NEW, repo))).result.status).toBe("done");
        const elsewhere = await run(world, target, narrowed(NEW, "legacy-cache"));
        expect(elsewhere.result.status).toBe("waiting");
        expect(elsewhere.result.summary).toContain("still admits sha256:5cded922");
      });

      // The upgrade (adoption) path holds to the same proof: an adoption narrows the same policy.
      it("after the first signature holds the adopted release to the same proof, through warden upgrade", async () => {
        const adopted = { ...release, adopted: true };
        const { result } = await run(up, adopted, both());
        expect(result.status).toBe("waiting");
        expect(result.summary).toBe(
          "The images policy is not narrowed to the adopted release: the images policy still admits sha256:1b66ae9d for the wardensec service account besides this release's image. The adoption's last pass narrows it once the pods are proved.",
        );
        expect(result.fix?.copy).toMatch(pinned("upgrade"));
        expect((await run(up, adopted, narrowed())).result.status).toBe("done");
        expect((await run(up, adopted, null)).result.status).toBe("waiting");
      });
    });

    it("waits, and says why, when the pods were not read", async () => {
      const { result } = await run({ read: false, why: "no EKS token" });
      expect(result.status).toBe("waiting");
      expect(result.summary).toMatch(/^The pods' images were not read \(no EKS token\)/);
    });
  });

  // A06b moved the setup code after A11 rendered the console, so the console would seal the old commitment.
  describe("the setup code the console would seal", () => {
    const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
    const X = "934a72e7".padEnd(64, "0");
    const Y = "29559275".padEnd(64, "0");
    const sealing = (consoleSeal: string | null): WorkloadsRead => ({
      read: true,
      lane: "ready",
      scan: "none",
      laneStalled: null,
      faults: [],
      consoleSeal,
    });
    const hubAt = (commitment: string) => {
      const read = estateRoutes()["cloudformation:DescribeStacks"];
      return {
        "cloudformation:DescribeStacks": (input: Readonly<Record<string, unknown>>, region?: string) =>
          input.StackName === "wardensec-hub"
            ? {
                Stacks: [
                  {
                    StackId: "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-hub/1",
                    StackName: "wardensec-hub",
                    StackStatus: "UPDATE_COMPLETE",
                    CreationTime: new Date(0),
                    Parameters: [{ ParameterKey: "GenesisCommitment", ParameterValue: commitment }],
                  },
                ],
              }
            : read?.(input, region),
      };
    };
    const run = (consoleSeal: string | null, hub: string, genesis?: boolean | null) =>
      r11({
        workloads: () => Promise.resolve(sealing(consoleSeal)),
        routes: hubAt(hub),
        ...(genesis === undefined ? {} : { genesis: () => Promise.resolve(genesis) }),
      });

    it("asks for A11 again when the console's sealed commitment is not the hub's", async () => {
      const { result } = await run(sha(X), Y);
      expect(result.status).toBe("needs_you");
      expect(result.summary).toContain("Re-run setup A11");
      expect(result.fix?.copy).toBe(releaseCommand("setup", "show", ["--step", "A11"]));
    });

    it("is done when the console seals the hub's own commitment, and claims nothing it did not read", async () => {
      const { result } = await run(sha(Y), Y);
      expect(result.status).toBe("done");
      expect(result.evidence).toContainEqual({ label: "Setup code the console seals", value: "the hub's own" });
      expect((await run(null, Y)).result.status).toBe("done");
    });

    it("asks nothing once a genesis is present, since A11 cannot be re-run after the first signature", async () => {
      expect((await run(sha(X), Y, true)).result.status).toBe("done");
      expect((await run(sha(X), Y, false)).result.status).toBe("needs_you");
      expect((await run(sha(X), Y, null)).result.status).toBe("needs_you");
    });
  });

  it("places IPv4 addresses in CIDR blocks exactly", () => {
    expect(ipv4InCidr("10.0.40.12", "10.0.0.0/16")).toBe(true);
    expect(ipv4InCidr("10.1.0.1", "10.0.0.0/16")).toBe(false);
    expect(ipv4InCidr("255.255.255.255", "0.0.0.0/0")).toBe(true);
    expect(ipv4InCidr("10.0.192.63", "10.0.192.0/26")).toBe(true);
    expect(ipv4InCidr("10.0.192.64", "10.0.192.0/26")).toBe(false);
    expect(ipv4InCidr("10.0.0.300", "10.0.0.0/16")).toBe(false);
    expect(ipv4InCidr("fd00::1", "10.0.0.0/16")).toBe(false);
  });
});
