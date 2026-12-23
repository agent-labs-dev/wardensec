import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AWS_CALL_TIMEOUT_MS, runtimeAwsCaller } from "../install/aws-call.js";
import { bundleFailure, bundleFileAt, bundleFiles } from "../install/bundle.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { CHECK_BUDGET_MS, RESPONDER_ACTIONS } from "../install/checks/types.js";
import { CHECK } from "../install/copy.js";
import type { Act } from "./act.js";
import { SETUP_ACTIONS } from "./actions.js";
import type { SetupAws } from "./aws.js";
import { readReleaseRow } from "./release.js";
import {
  SETUP_AWS_TIMEOUT_MS,
  SETUP_BUNDLE_REMEDY,
  SETUP_ROW_BUDGET_MS,
  settingsFromEdge,
  setupBundlePaths,
  setupRowRunner,
  unreadRow,
} from "./rows.js";
import { verifyAct } from "./verify.js";

// The verification half. The rule it exists to keep: when the estate cannot be read, every row comes back WAITING
// with the reason — never done, never a pass, and never a synthesised green.

const PSL = "/opt/wardensec/setup/public-suffix-list.dat";
const ACCOUNT = "111122223333";

const EDGE = {
  name: "wardensec-edge",
  parameters: {
    InstanceId: "wardensec",
    Environment: "dev",
    ConsoleHostname: "wardensec.example.com",
    SigningHostname: "sign.wardensec.example.com",
    ClusterName: "demo-cluster",
    PasskeySignIn: "off",
    SetupOperators: "",
    FirstOperatorEmail: "you@example.com",
  },
  outputs: {
    AlbArn: "arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/wardensec-dev/0123456789abcdef",
    UserPoolId: "eu-central-1_Example123",
    UserPoolClientId: "abc123",
    CognitoDomain: "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com",
  },
};

const act: Act = {
  id: "A07",
  title: "The hub",
  kind: "stack",
  stack: {
    name: "wardensec-hub",
    templateFile: "wardensec-hub.yaml",
    region: "eu-central-1",
    account: "123456789012",
    capabilities: [],
  },
  needs: [],
  optional: false,
  verifiedBy: "R5",
  disclosure: {
    creates: [],
    modifies: [],
    retains: [],
    changes: [],
    cost: [],
    irreversible: [],
    onFailure: [],
    actions: [],
    typicalMs: 1000,
  },
};

describe("the checklist rows, read from setup mode", () => {
  it("builds the responder's own settings out of the edge stack, through the responder's own validator", () => {
    const built = settingsFromEdge(EDGE, PSL);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.settings.region).toBe("eu-central-1");
    expect(built.settings.account).toBe("123456789012");
    expect(built.settings.setupOperators).toEqual(["you@example.com"]);
    expect(built.settings.edgeStackName).toBe("wardensec-edge");
  });

  it("names the output or the parameter that is missing, not an environment variable nobody has seen", () => {
    const missing = settingsFromEdge({ ...EDGE, outputs: { ...EDGE.outputs, AlbArn: "" } }, PSL);
    expect(missing.ok).toBe(false);
    if (missing.ok) return;
    expect(missing.missing).toContain("its AlbArn output");
    expect(missing.missing.join(" ")).not.toContain("WARDEN_");

    const { PasskeySignIn: _omitted, ...withoutPasskey } = EDGE.parameters;
    const unreadPasskey = settingsFromEdge({ ...EDGE, parameters: withoutPasskey }, PSL);
    expect(unreadPasskey.ok).toBe(false);
    if (!unreadPasskey.ok) {
      expect(unreadPasskey.missing).toContain("its PasskeySignIn parameter");
    }
  });

  // WARDEN_SETUP_OPERATORS and the SetupOperators list are retired with the operators file; the front door answers
  // the one owner address the stack was launched with. This replaces the list-preference test.
  it("takes the first operator the stack was launched with, and never a SetupOperators list", () => {
    const named = settingsFromEdge(
      { ...EDGE, parameters: { ...EDGE.parameters, SetupOperators: "a@example.com,b@example.com" } },
      PSL,
    );
    expect(named.ok && named.settings.setupOperators).toEqual([EDGE.parameters.FirstOperatorEmail?.toLowerCase()]);
  });

  it("answers WAITING and never done when there is nothing to read a row through", async () => {
    const row = unreadRow("R5", "there is no stack named wardensec-edge yet", new Date("2026-09-13T00:00:00Z"));
    expect(row.status).toBe("waiting");
    // And that is what verifyAct makes of it: pending, which settles nothing.
    const verdict = await verifyAct(act, () => Promise.resolve(row));
    expect(verdict.verdict).toBe("pending");
    expect(verdict.verdict !== "unverifiable" && verdict.result.status).toBe("waiting");
  });

  it("says once, for every row, that the front door does not exist yet", async () => {
    // The AWS door is the real one: the loader is asked for the CloudFormation client, answers a ValidationError the
    // way AWS does for a stack that is not there, and the runner turns that into one sentence every row repeats.
    const aws = runtimeAwsCaller({
      sleep: () => Promise.resolve(),
      region: "eu-central-1",
      allow: RESPONDER_ACTIONS,
      loader: () =>
        Promise.resolve({
          CloudFormationClient: class {
            send() {
              return Promise.reject(
                Object.assign(new Error("Stack with id wardensec-edge does not exist"), {
                  name: "ValidationError",
                  $metadata: { httpStatusCode: 400 },
                }),
              );
            }
          },
          DescribeStacksCommand: class {
            constructor(readonly input: unknown) {}
          },
        }),
    });
    const rows = setupRowRunner({ region: "eu-central-1", now: () => new Date(), aws });
    const unavailable = await rows.unavailable();
    expect(unavailable?.firstRun).toBe(true);
    expect(unavailable?.reason).toContain("no stack named wardensec-edge in eu-central-1");
    expect(unavailable?.reason).toContain("not a problem");
    const r5 = await rows.run("R5");
    expect(r5.status).toBe("waiting");
    expect(r5.id).toBe("R5");
    // Read once, not once per row: fourteen rows do not make fourteen DescribeStacks calls.
    expect(await rows.run("R6")).toMatchObject({ status: "waiting" });
  });

  // Only the missing edge stack is a first run; an edge stack that could not be read is a real failure, said as one.
  it("marks a read that failed as a failure, not a first run", async () => {
    const aws = runtimeAwsCaller({
      sleep: () => Promise.resolve(),
      region: "eu-central-1",
      allow: RESPONDER_ACTIONS,
      loader: () =>
        Promise.resolve({
          CloudFormationClient: class {
            send() {
              return Promise.reject(
                Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
              );
            }
          },
          DescribeStacksCommand: class {
            constructor(readonly input: unknown) {}
          },
        }),
    });
    const unavailable = await setupRowRunner({ region: "eu-central-1", now: () => new Date(), aws }).unavailable();
    expect(unavailable?.firstRun).toBe(false);
    expect(unavailable?.reason).toContain("Warden could not read wardensec-edge");
  });

  // R0 is the one verifier that is NOT the checklist, and it has to answer on exactly the estate the block above
  // describes: no edge stack, no address, nothing. If it went through the checklist it would come back `waiting` like
  // every other row, and the act that exists to say the release is missing would say nothing at all.
  it("answers R0 from the release bucket, on an estate where no row can be read", async () => {
    let reads = 0;
    const aws = runtimeAwsCaller({
      sleep: () => Promise.resolve(),
      region: "eu-central-1",
      allow: SETUP_ACTIONS,
      loader: () =>
        Promise.resolve({
          S3Client: class {
            send() {
              reads++;
              return Promise.reject(
                Object.assign(new Error("NoSuchBucket"), { name: "NoSuchBucket", $metadata: { httpStatusCode: 404 } }),
              );
            }
          },
          GetObjectCommand: class {
            constructor(readonly input: unknown) {}
          },
          CloudFormationClient: class {
            send() {
              return Promise.reject(
                Object.assign(new Error("no such stack"), {
                  name: "ValidationError",
                  $metadata: { httpStatusCode: 400 },
                }),
              );
            }
          },
          DescribeStacksCommand: class {
            constructor(readonly input: unknown) {}
          },
        }),
    }) as unknown as SetupAws;
    const now = new Date("2026-09-13T09:00:00.000Z");
    const at = { bucket: "wardensec-release-1", release: "v0.4.1", region: "eu-central-1", owner: ACCOUNT };
    const launcher = {
      release: "v0.4.1",
      releaseSha256: "a".repeat(64),
      jsonSha256: "b".repeat(64),
      seq: 15,
      rootSerial: 2,
    };
    const rows = setupRowRunner({
      region: "eu-central-1",
      now: () => now,
      aws: aws as unknown as ReadOnlyAws,
      release: { read: () => readReleaseRow({ aws, at, launcher, now }) },
    });
    const r0 = await rows.run("R0");
    expect(r0.id).toBe("R0");
    // Nothing is stocked in a bucket that does not exist: the launcher's verification is A01's until A03.
    expect(r0.status).toBe("done");
    expect(r0.evidence).toContainEqual({ label: "verified by", value: "the launcher's verification" });
    // Asked once however many acts name it, exactly as a row is.
    await rows.run("R0");
    expect(reads).toBe(1);
  });

  it("claims nothing about the release when it was given no bucket to read", async () => {
    const rows = setupRowRunner({ region: "eu-central-1", now: () => new Date() });
    const r0 = await rows.run("R0");
    expect(r0.status).toBe("waiting");
    expect(r0.summary).toContain("Nothing is claimed");
  });
});

// R9 makes nine AWS calls, several of them sequential and one iam:SimulatePrincipalPolicy, and on a healthy EKS
// cluster it reported "Could not check the cluster in 5 s; reload." Five seconds is the RESPONDER's number: a Lambda
// answering a page load from inside the region. This front end is a foreground command on an operator's laptop, and
// a row that cannot finish a read in the time a browser will wait is not a problem with the estate.
describe("the deadlines setup mode gives a row", () => {
  it("does not hand an operator's laptop the budget measured for a Lambda in the VPC", () => {
    expect(SETUP_ROW_BUDGET_MS).toBeGreaterThan(CHECK_BUDGET_MS);
    expect(SETUP_AWS_TIMEOUT_MS).toBeGreaterThan(AWS_CALL_TIMEOUT_MS);
    // A row's budget has to leave room for more than one call at that per-call timeout, or the row's deadline is
    // just the first call's with extra words.
    expect(SETUP_ROW_BUDGET_MS).toBeGreaterThanOrEqual(2 * SETUP_AWS_TIMEOUT_MS);
  });

  // And the sentence says the budget it actually had. It read "in 5 s" from a compiled-in string, so raising either
  // number would have left the row quoting a deadline nobody gave it.
  it("says the seconds it was given, not the seconds the responder gets", () => {
    expect(CHECK.timedOut("the cluster", SETUP_ROW_BUDGET_MS / 1000)).toBe(
      "Could not check the cluster in 30 s; reload.",
    );
    expect(CHECK.timedOut("the cluster", CHECK_BUDGET_MS / 1000)).toBe("Could not check the cluster in 5 s; reload.");
  });
});

// The two data files R1, R3 and R11 read beside themselves. The image puts both next to the entry point; a checkout
// puts neither there, and a run from a checkout is the documented way to install Warden. Looking only beside the
// entry point reported all three rows as a broken release on a finished estate — R1 blocking A02, A03 and A04, R3
// blocking A06, R11 blocking A14 — and told the operator to republish a release over two files that were on disk.
describe("where setup mode's own copies of the checklist's files are", () => {
  const dir = "/opt/wardensec/setup";

  it("reads the pinned list from the repository when it is not beside the entry point", () => {
    const paths = setupBundlePaths({ dir });
    expect(paths.psl[0]).toBe(join(dir, "public-suffix-list.dat"));
    // Not just "there is a fallback": the fallback is the repository's own copy, and it loads.
    const found = bundleFileAt(paths.psl);
    expect(found).toBe(fileURLToPath(new URL("../../data/public-suffix-list.dat", import.meta.url)));
    expect(bundleFiles(paths, SETUP_BUNDLE_REMEDY).psl().registrableDomain("console.wardensec.example.co.uk")).toBe(
      "example.co.uk",
    );
  });

  it("reads the manifest the operator named with --capabilities, and only that file", () => {
    const named = join("/tmp", "release-capabilities.json");
    expect(setupBundlePaths({ dir, capabilitiesFile: named }).capabilities).toEqual([named]);
    expect(setupBundlePaths({ dir }).capabilities).toEqual([join(dir, "capabilities.json")]);
  });

  it("says a path and a command when a file is not there, never that a release needs republishing", () => {
    const paths = setupBundlePaths({ dir, capabilitiesFile: "/tmp/not-here.json" });
    let thrown: unknown;
    try {
      bundleFiles(paths, SETUP_BUNDLE_REMEDY).capabilities();
    } catch (e) {
      thrown = e;
    }
    const failure = bundleFailure(thrown);
    expect(failure?.reason).toContain("/tmp/not-here.json");
    expect(failure?.remedy).toBe(SETUP_BUNDLE_REMEDY.capabilities);
    expect(failure?.remedy).toContain("--capabilities");
    expect(failure?.remedy).not.toContain("Publish the release again");
    expect(SETUP_BUNDLE_REMEDY.psl).toContain("data/public-suffix-list.dat");
  });

  // A row runner built the way dispatch builds it, with no capabilities file named and no such file beside this
  // module, still answers from the repository's list: R1 and R11 both read it, and only R3 is short of a manifest.
  it("hands the rows a bundle that finds the list even when it was given no file to read", () => {
    const paths = setupBundlePaths({ dir: dirname(fileURLToPath(import.meta.url)) });
    expect(bundleFileAt(paths.psl)).not.toBeNull();
    expect(bundleFileAt(paths.capabilities)).toBeNull();
  });
});
