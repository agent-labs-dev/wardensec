import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ALB_ARN, ALB_SUB, albKeys, albToken } from "../console/__fixtures__/alb.js";
import { obsLine } from "../obs/line.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  awsError,
  CONSOLE,
  daysBefore,
  type EstateOptions,
  estate,
  MANIFEST,
  NOW,
  OPERATOR,
  responderEnv,
} from "./__fixtures__/estate.js";
import { albEvent } from "./__fixtures__/events.js";
import { AwsCallError } from "./aws-call.js";
import {
  BundleError,
  bundleDirectory,
  bundleFailure,
  bundleFiles,
  CAPABILITIES_FILE,
  responderBundlePaths,
} from "./bundle.js";
import { LIMITS, runCheck, runChecklist, setupOpenDays, showsOnlyFinish, withholdSecrets } from "./checks/index.js";
import { r13FirstRun } from "./checks/r13-first-run.js";
import { CHECK_BUDGET_MS, type CheckResult, type InstallCheck } from "./checks/types.js";
import { CONSOLE_CHECKS_SIGNING } from "./context.js";
import { INSTALL_ROWS } from "./contract.js";
import { RESPONSES } from "./copy.js";
import { ESTATE_BUDGET_MS, TIMED_OUT } from "./estate.js";
import { createHandler, handler, INSTALL_PATHS, type ResponderDeps } from "./handler.js";

const NONCE = "bm9uY2Vub25jZW5vbmNlMTIzNA==";
const PSL = fileURLToPath(new URL("../../data/public-suffix-list.dat", import.meta.url));
// This block is not the responder, so it says its own words rather than borrowing RESPONDER_BUNDLE_REMEDY: what is
// under test is that the bundle hands back whatever remedy it was built with.
const REMEDY = { capabilities: "publish the release again", psl: "ship the list" };

function handlerFor(opts: { estate?: EstateOptions; env?: Readonly<Record<string, string | undefined>> } = {}) {
  const e = estate(opts.estate);
  const keys = albKeys();
  // Each written line, without the time, which moves.
  const lines: Record<string, unknown>[] = [];
  const raw: string[] = [];
  const regions: string[] = [];
  const deps: ResponderDeps = {
    env: responderEnv(opts.env),
    now: () => NOW,
    keys: () => keys,
    aws: (region) => {
      regions.push(region);
      return e.aws;
    },
    dns: e.dns,
    probe: () => e.probe,
    bundle: e.deps.bundle,
    signing: e.deps.signing,
    log: obsLine({
      component: "responder",
      write: (line) => {
        raw.push(line);
        const { time: _time, service: _service, component: _component, ...rest } = JSON.parse(line);
        lines.push(rest);
      },
    }),
    nonce: () => NONCE,
  };
  return { run: createHandler(deps), keys, lines, raw, regions, aws: e.aws };
}

function rowsOf(body: string): string[] {
  return [...body.matchAll(/<section class="row s-[a-z_]+" id="([a-z-]+)">/g)].map((m) => m[1] ?? "");
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the setup responder: requests", () => {
  it("serves the checklist on GET /install and /install/ as an ALB Lambda result", async () => {
    for (const path of ["/install", "/install/"]) {
      const h = handlerFor();
      const res = await h.run(albEvent({ path }));
      expect(res.statusCode, path).toBe(200);
      expect(res.statusDescription).toBe("200 OK");
      expect(res.isBase64Encoded).toBe(false);
      expect(res.multiValueHeaders).toBeUndefined();
      expect(res.headers["content-type"]).toBe("text/html; charset=utf-8");
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.headers["content-security-policy"]).toBe(
        `default-src 'none'; style-src 'nonce-${NONCE}'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      );
      expect(rowsOf(res.body)).toEqual(INSTALL_ROWS.map((row) => row.slug));
      // This line's subject changed: R8 checks per target now, and the responder holds no fold to name the signed
      // target OUs, so on a complete estate R8 waits on them rather than answering for them.
      expect(res.body).toContain("Warden setup · console.wardensec.example.com · account 111111111111 · 11 of 12 done");
    }
    expect([...INSTALL_PATHS]).toEqual(["/install", "/install/"]);
  });

  it("answers 405 to any other method before it verifies or reads anything", async () => {
    for (const method of ["POST", "HEAD", "PUT", "DELETE", "OPTIONS"]) {
      const h = handlerFor();
      const res = await h.run(albEvent({ method }));
      expect(res.statusCode, method).toBe(405);
      expect(res.headers.allow).toBe("GET");
      expect(res.body).toContain(RESPONSES.methodNotAllowed);
      expect(h.keys.calls).toEqual([]);
      expect(h.regions).toEqual([]);
    }
  });

  it("answers 404 to any other path under the rule, after sign-in and before any AWS read", async () => {
    for (const path of ["/install/rows", "/installer", "/install//", "/"]) {
      const h = handlerFor();
      const res = await h.run(albEvent({ path }));
      expect(res.statusCode, path).toBe(404);
      expect(h.regions).toEqual([]);
      expect(h.lines).toEqual([{ level: "warn", msg: "install.request.refused", status: 404, reason: "path" }]);
    }
  });

  it("never reads the query string", async () => {
    const h = handlerFor();
    const res = await h.run({ ...albEvent(), queryStringParameters: { next: "<script>x</script>" } });
    expect(res.statusCode).toBe(200);
    expect(res.body).not.toContain("script>x");
  });
});

describe("the setup responder: who may see it", () => {
  it("answers 401 with one sentence when the claims header is missing, and reads nothing", async () => {
    const h = handlerFor();
    const res = await h.run(albEvent({ token: null }));
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain(RESPONSES.unauthenticated);
    expect(h.regions).toEqual([]);
    expect(h.lines).toEqual([{ level: "warn", msg: "install.request.refused", status: 401, reason: "missing" }]);
  });

  it("answers 401 to multi-value headers, in the shape such a target group expects back", async () => {
    const h = handlerFor();
    const res = await h.run(albEvent({ multiValue: true }));
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain("lambda.multi_value_headers.enabled");
    expect(res.multiValueHeaders?.["content-type"]).toEqual(["text/html; charset=utf-8"]);
    expect(h.keys.calls).toEqual([]);
  });

  it("answers 401 to a token for another load balancer without fetching a key: no fallback to the rule", async () => {
    const h = handlerFor();
    const res = await h.run(
      albEvent({ token: albToken({ header: { signer: ALB_ARN.replace("0123456789abcdef", "fedcba9876543210") } }) }),
    );
    expect(res.statusCode).toBe(401);
    expect(h.keys.calls).toEqual([]);
    expect(h.regions).toEqual([]);
  });

  it("answers 403 to a verified e-mail that SetupOperators does not list", async () => {
    const h = handlerFor();
    const res = await h.run(albEvent({ token: albToken({ claims: { email: "stranger@example.com" } }) }));
    expect(res.statusCode).toBe(403);
    expect(res.body).toContain("SetupOperators");
    expect(h.regions).toEqual([]);
    expect(h.lines).toEqual([{ level: "warn", msg: "install.request.refused", status: 403, reason: "not_listed" }]);
    // Who asked is the load balancer's to record: the responder holds no fingerprint key, so not even a hash.
    expect(h.raw.join("")).not.toContain(ALB_SUB);
  });

  it("answers 500 naming the variables, never their values, when its environment is not whole", async () => {
    const h = handlerFor({ env: { WARDEN_ALB_ARN: undefined, WARDEN_FOUNDER_EMAIL: " , " } });
    const res = await h.run(albEvent());
    expect(res.statusCode).toBe(500);
    expect(res.body).toContain("WARDEN_ALB_ARN");
    expect(res.body).toContain("WARDEN_FOUNDER_EMAIL");
    expect(res.body).not.toContain("wardensec-edge-abcdefgh");
    expect(h.keys.calls).toEqual([]);
  });
});

describe("the setup responder: the console endpoint stack and the 14-day limit", () => {
  it("renders every row on day 13", async () => {
    const h = handlerFor({ estate: { bootstrapCreated: daysBefore(13) } });
    const res = await h.run(albEvent());
    expect(rowsOf(res.body)).toHaveLength(INSTALL_ROWS.length);
    expect(res.body).toContain("Setup has been open 13 days.");
  });

  // Finish (R14) is retired with the setup plane, and no template deploys this page any more; past the limit it runs no
  // row at all rather than offering a Finish that has nothing to close.
  it("renders no row on day 15, running none", async () => {
    const h = handlerFor({ estate: { bootstrapCreated: new Date(daysBefore(15).getTime() - 3600_000) } });
    const res = await h.run(albEvent());
    expect(res.statusCode).toBe(200);
    expect(rowsOf(res.body)).toEqual([]);
    expect(h.aws.calls.map((c) => `${c.service}:${c.action}`)).toEqual([
      "cloudformation:DescribeStacks",
      "secretsmanager:DescribeSecret",
    ]);
  });

  it("measures from the console endpoint stack's creation when the one-time code's secret cannot be described", async () => {
    const h = handlerFor({ estate: { bootstrapCreated: null, edge: { createdAt: daysBefore(20) } } });
    expect(rowsOf((await h.run(albEvent())).body)).toEqual([]);
  });

  it("answers 503 naming the action when the console endpoint stack cannot be read, and when it does not exist", async () => {
    const denied = handlerFor({
      estate: {
        routes: {
          "cloudformation:DescribeStacks": () => {
            throw awsError("cloudformation", "DescribeStacks", "AccessDenied", 403);
          },
        },
      },
    });
    const res = await denied.run(albEvent());
    expect(res.statusCode).toBe(503);
    expect(res.body).toContain("cloudformation:DescribeStacks answered AccessDenied");
    const missing = handlerFor({ env: { WARDEN_EDGE_STACK_NAME: "wardensec-edge-prod" } });
    const gone = await missing.run(albEvent());
    expect(gone.statusCode).toBe(503);
    expect(gone.body).toContain("wardensec-edge-prod was not found");
  });

  it("logs the status and row ids, and no sub, e-mail, token or header", async () => {
    const token = albToken();
    const h = handlerFor();
    await h.run(albEvent({ token }));
    expect(h.lines).toEqual([
      {
        level: "info",
        msg: "install.request.served",
        status: 200,
        rows: INSTALL_ROWS.map((row) => row.id),
        // R8 waits on the target OUs the responder cannot name (see the checklist test above).
        open: ["R8"],
      },
    ]);
    const text = h.raw.join("");
    for (const banned of [OPERATOR, "@", token, "x-amzn", "203.0.113.7", ALB_SUB]) expect(text).not.toContain(banned);
  });

  it("exports the Lambda entry point", () => {
    expect(typeof handler).toBe("function");
  });
});

// The estate screen shares the responder's 10-second Lambda with every row on the page. Before these bounds, a single
// AWS call that never answered — a throttle, a slow region — took /install down entirely rather than costing one line,
// during the one phase of the product where /install is the only surface the operator has.
describe("the environment screen cannot hold the page open", () => {
  it("serves the page when a call only the environment makes never answers, and says the environment could not be read", async () => {
    vi.useFakeTimers({ now: NOW });
    const h = handlerFor({
      estate: {
        routes: {
          // Read by the estate's cost block and by no row, so what this proves is about the estate alone.
          "cloudtrail:DescribeTrails": () => new Promise(() => undefined),
        },
      },
    });
    const pending = h.run(albEvent({ path: "/install" }));
    await vi.advanceTimersByTimeAsync(ESTATE_BUDGET_MS + 1000);
    const res = await pending;
    expect(res.statusCode).toBe(200);
    expect(rowsOf(res.body)).toEqual(INSTALL_ROWS.map((row) => row.slug));
    // One read timed out, so its own lines say so — and the rest of the estate still rendered.
    expect(res.body).toContain(TIMED_OUT);
    expect(res.body).toContain("What Warden found in your environment");
  });

  it("still answers when every environment read hangs at once", async () => {
    vi.useFakeTimers({ now: NOW });
    const h = handlerFor({
      estate: {
        // The whole screen at once. Each read is bounded on its own, and the handler's backstop bounds the assembly,
        // so the page answers either way — what must never happen is that it does not.
        routes: {
          "eks:ListClusters": () => new Promise(() => undefined),
          "organizations:ListAccounts": () => new Promise(() => undefined),
          "organizations:DescribeOrganization": () => new Promise(() => undefined),
          "ec2:DescribeVpcEndpoints": () => new Promise(() => undefined),
          "iam:GetAccountSummary": () => new Promise(() => undefined),
          "accessanalyzer:ListAnalyzers": () => new Promise(() => undefined),
          "cloudtrail:DescribeTrails": () => new Promise(() => undefined),
        },
      },
    });
    const pending = h.run(albEvent({ path: "/install" }));
    await vi.advanceTimersByTimeAsync(ESTATE_BUDGET_MS + 5000);
    const res = await pending;
    expect(res.statusCode).toBe(200);
    expect(rowsOf(res.body)).toEqual(INSTALL_ROWS.map((row) => row.slug));
  });
});

describe("the checklist runner", () => {
  it("renders a check whose AWS calls exceed 5 s as a problem saying it timed out, never done", async () => {
    vi.useFakeTimers({ now: NOW });
    const e = estate({
      routes: {
        "cloudwatch:GetMetricData": () =>
          new Promise((resolve) => {
            setTimeout(() => resolve({ MetricDataResults: [] }), CHECK_BUDGET_MS + 1000);
          }),
      },
    });
    const pending = runCheck(r13FirstRun(e.deps), e.ctx, e.deps);
    await vi.advanceTimersByTimeAsync(CHECK_BUDGET_MS);
    const result = await pending;
    expect(result.status).toBe("problem");
    expect(result.summary).toBe("Could not check the first run in 5 s; reload.");
    expect(result.fix?.text).toMatch(/timed out/);
  });

  it("renders an AWS call that timed out the same way", async () => {
    const e = estate({
      routes: {
        "cloudwatch:GetMetricData": () => {
          throw new AwsCallError("cloudwatch", "GetMetricData", "Timeout", null);
        },
      },
    });
    expect((await runCheck(r13FirstRun(e.deps), e.ctx, e.deps)).summary).toBe(
      "Could not check the first run in 5 s; reload.",
    );
  });

  it("renders AccessDenied as a problem naming the action, with the role to fix", async () => {
    const e = estate({
      routes: {
        "cloudwatch:GetMetricData": () => {
          throw awsError("cloudwatch", "GetMetricData", "AccessDeniedException", 400);
        },
      },
    });
    const result = await runCheck(r13FirstRun(e.deps), e.ctx, e.deps);
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "Could not check the first run: this page's role may not call cloudwatch:GetMetricData (AccessDeniedException).",
    );
    expect(result.fix).toEqual({
      text: "Allow cloudwatch:GetMetricData for wardensec-install. Updating the console endpoint stack to this release's template restores the role's read list.",
      link: "https://console.aws.amazon.com/iam/home#/roles/details/wardensec-install",
    });
  });

  it("renders any other failure as a problem that could not check", async () => {
    const throttled = estate({
      routes: {
        "cloudwatch:GetMetricData": () => {
          throw awsError("cloudwatch", "GetMetricData", "Throttling", 400);
        },
      },
    });
    expect((await runCheck(r13FirstRun(throttled.deps), throttled.ctx, throttled.deps)).summary).toBe(
      "Could not check the first run: cloudwatch:GetMetricData answered Throttling.",
    );
    const e = estate();
    const broken: InstallCheck = { id: "R5", needs: [], phase: 1, run: () => Promise.reject(new Error("boom")) };
    const result = await runCheck(broken, e.ctx, e.deps);
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "Could not check the network endpoints: the check stopped on an answer it did not expect.",
    );
  });

  it("tidies whatever a row returns: a fix on every problem, bounded sizes, secrets withheld", async () => {
    const e = estate();
    const returning = (result: Partial<CheckResult>): InstallCheck => ({
      id: "R7",
      needs: [],
      phase: 1,
      run: () =>
        Promise.resolve({
          id: "R7",
          status: "done",
          summary: "s",
          evidence: [],
          observedAt: NOW.toISOString(),
          ...result,
        }),
    });
    expect((await runCheck(returning({ status: "problem" }), e.ctx, e.deps)).fix).toEqual({
      text: "Reload this page.",
    });
    expect((await runCheck(returning({ id: "R8" }), e.ctx, e.deps)).status).toBe("problem");
    const long = await runCheck(returning({ status: "problem", fix: { text: "x".repeat(1000) } }), e.ctx, e.deps);
    expect(long.fix?.text).toHaveLength(LIMITS.fix);
    const secret = await runCheck(
      returning({
        evidence: [{ label: "Account", value: "xoxb-1111-2222-abcd" }],
        summary: "key AKIAIOSFODNN7EXAMPLE",
      }),
      e.ctx,
      e.deps,
    );
    expect(secret.evidence[0]?.value).toBe("(withheld: it looks like a secret)");
    expect(secret.summary).toBe("(withheld: it looks like a secret)");
    expect((await runCheck(returning({ status: "waiting" }), e.ctx, e.deps)).retryAfterSec).toBe(15);
    expect((await runCheck(returning({ retryAfterSec: 15 }), e.ctx, e.deps)).retryAfterSec).toBeUndefined();
    expect(withholdSecrets("sk-or-v1-0123")).toBe("(withheld: it looks like a secret)");
    expect(withholdSecrets("wardensec/wardensec/sink")).toBe("wardensec/wardensec/sink");
  });

  it("counts setup days from when it opened and switches to Finish only after 14 full days", () => {
    const opened = daysBefore(14);
    expect(setupOpenDays(opened, NOW)).toBe(14);
    expect(showsOnlyFinish(opened, NOW)).toBe(false);
    expect(showsOnlyFinish(new Date(opened.getTime() - 1), NOW)).toBe(true);
    expect(setupOpenDays(NOW, NOW)).toBe(0);
  });

  // R14 (Finish setup) is retired with the setup plane: the checklist is the rows, each answered once. R10 measures
  // nothing about Slack and settles as not_needed; every other row is done.
  it("runs every row, and no Finish row", async () => {
    const e = estate();
    const results = await runChecklist(e.deps, e.ctx, { onlyFinish: false, openDays: 1 });
    expect(results.map((r) => `${r.id}:${r.status}`)).toEqual(
      INSTALL_ROWS.map((row) => `${row.id}:${row.id === "R10" ? "not_needed" : "done"}`),
    );
  });

  // The signing source production actually has: the operators file is unreachable from the responder, so R12's git
  // half is checked by the console. Finish must still be offered, or the setup plane never closes (invariant I11).
  it("offers Finish on the production signing source, which can never see a passkey", async () => {
    const e = estate();
    const deps = { ...e.deps, signing: CONSOLE_CHECKS_SIGNING };
    const results = await runChecklist(deps, e.ctx, { onlyFinish: false, openDays: 1 });
    const people = results.find((r) => r.id === "R12") as CheckResult;
    expect(people.status).toBe("not_needed");
    expect(people.evidence.map((ev) => ev.value)).toContain(`Checked by the console at https://${CONSOLE}/setup`);
    expect(people.fix?.link).toBe(`https://${CONSOLE}/passkeys`);
  });
});

describe("the bundle beside index.js", () => {
  it("finds its directory from Lambda's task root, or from WARDEN_PSL_PATH", () => {
    expect(bundleDirectory({ LAMBDA_TASK_ROOT: "/var/task" })).toBe("/var/task");
    expect(bundleDirectory({ WARDEN_PSL_PATH: "/opt/bundle/public-suffix-list.dat" })).toBe("/opt/bundle");
    expect(bundleDirectory({})).toBeNull();
  });

  // One candidate for each file and no search: the zip has one copy of each, and a second candidate would let a
  // stray file on the task root answer for the release's.
  it("names one place for each of its two files, from the task root and WARDEN_PSL_PATH", () => {
    expect(responderBundlePaths({ LAMBDA_TASK_ROOT: "/var/task" })).toEqual({
      capabilities: [join("/var/task", CAPABILITIES_FILE)],
      psl: [join("/var/task", "public-suffix-list.dat")],
    });
    expect(responderBundlePaths({ LAMBDA_TASK_ROOT: "/var/task", WARDEN_PSL_PATH: "/opt/psl.dat" }).psl).toEqual([
      "/opt/psl.dat",
    ]);
    expect(responderBundlePaths({})).toEqual({ capabilities: [], psl: [] });
  });

  it("reads capabilities.json once and refuses a missing file or one whose hash does not match", () => {
    const dir = makeTempDir("warden-bundle-");
    try {
      const paths = { capabilities: [join(dir, CAPABILITIES_FILE)], psl: [PSL] };
      const files = bundleFiles(paths, REMEDY);
      expect(() => files.capabilities()).toThrow(BundleError);
      writeFileSync(join(dir, CAPABILITIES_FILE), JSON.stringify({ ...MANIFEST, release: "r2" }));
      expect(() => files.capabilities()).toThrow(/sha256 matches its content/);
      writeFileSync(join(dir, CAPABILITIES_FILE), JSON.stringify(MANIFEST));
      expect(files.capabilities().sha256).toBe(MANIFEST.sha256);
      expect(files.psl().registrableDomain("console.wardensec.example.co.uk")).toBe("example.co.uk");
      // A list that will not load comes back as a BundleError carrying this front end's remedy, not as a
      // PublicSuffixListError that the checklist runner reports as a crash.
      const broken = bundleFiles({ capabilities: paths.capabilities, psl: [join(dir, "absent.dat")] }, REMEDY);
      expect(() => broken.psl()).toThrow(BundleError);
      expect(() => bundleFiles({ capabilities: [], psl: [] }, REMEDY).capabilities()).toThrow(BundleError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // A missing file names every path it was looked for at, and the remedy is whatever the front end that built the
  // bundle says. "beside the setup page's code" was true of the responder's zip and of nowhere else.
  it("says where it looked, and hands back the remedy of whoever built it", () => {
    const paths = { capabilities: ["/a/capabilities.json", "/b/capabilities.json"], psl: ["/a/psl.dat"] };
    let thrown: unknown;
    try {
      bundleFiles(paths, REMEDY).capabilities();
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(BundleError);
    expect((thrown as BundleError).message).toBe(
      "capabilities.json is not at /a/capabilities.json or /b/capabilities.json",
    );
    expect(bundleFailure(thrown)).toEqual({
      reason: "capabilities.json is not at /a/capabilities.json or /b/capabilities.json",
      remedy: REMEDY.capabilities,
    });
    expect(bundleFailure(new Error("something else"))).toBeNull();
  });
});
