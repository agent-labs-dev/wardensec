// biome-ignore lint/style/noRestrictedImports: fixtures open a local TLS server and start the viewer entry.
import { execFileSync, fork, spawnSync } from "node:child_process";
import { once } from "node:events";
import { chmod, lstat, readdir, readFile, symlink, writeFile } from "node:fs/promises";
import { type IncomingHttpHeaders, request } from "node:http";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it, vi } from "vitest";
import { sha256Hex } from "../model/primitives.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { fixture, manifest, paged, refused, release, scope, timestamp } from "./__fixtures__/snapshot.js";
import { ACTIONS, action, balancersAnswer, defaultAnswer, denied, Harness, NAMES } from "./__fixtures__/wire.js";
import type { WorkerReport } from "./contract.js";
import { clearTrialSnapshot, holdTrialSession, publishTrialSnapshot } from "./files.js";
import { summarizeLedger } from "./receipts.js";
import { openTrialViewer, type TrialViewer } from "./serve.js";
import { coveragePage, launchPage } from "./viewer-page.js";
import { readWorkerReport } from "./worker-schema.js";

const viewers: TrialViewer[] = [];
afterEach(async () => {
  for (const viewer of viewers.splice(0)) await viewer.close();
});

async function published(retain = false) {
  const directory = makeTempDir("trial-viewer-");
  const { report, evidence } = fixture();
  const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, {
    now: timestamp,
    retain,
  });
  return { directory, file, report };
}

async function open(directory: string, now = () => timestamp) {
  const result = await openTrialViewer({ directory, release, manifest, now });
  if (result.kind === "open") viewers.push(result);
  return result;
}

function send(url: URL, options: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new Promise<{ status: number; text: string; headers: IncomingHttpHeaders }>((resolve, reject) => {
    const outgoing = request(url, { method: options.method, headers: options.headers, agent: false }, (incoming) => {
      let text = "";
      incoming.setEncoding("utf8");
      incoming.on("data", (chunk: string) => {
        text += chunk;
      });
      incoming.on("end", () => resolve({ status: incoming.statusCode ?? 0, text, headers: incoming.headers }));
      incoming.on("error", reject);
    });
    outgoing.on("error", reject);
    outgoing.end(options.body);
  });
}

function routes(viewer: TrialViewer) {
  const shell = new URL(viewer.url);
  const exchange = new URL("exchange", shell);
  const coverage = new URL("coverage", shell);
  const body = shell.hash.slice(1);
  shell.hash = "";
  const redeem = (headers: Record<string, string> = {}) =>
    send(exchange, {
      body,
      method: "POST",
      headers: {
        Origin: shell.origin,
        "Content-Type": "text/plain",
        "Content-Length": String(body.length),
        ...headers,
      },
    });
  return { shell, exchange, coverage, redeem, body };
}

it("refuses to open while the live session marker exists, then opens after release", async () => {
  const { directory } = await published();
  const releaseSession = await holdTrialSession(directory);
  expect(await open(directory)).toMatchObject({ kind: "refused", reason: "active" });
  await releaseSession();
  expect(await open(directory)).toMatchObject({ kind: "open" });
});

it.each(["digest", "payload"])(
  "refuses a changed snapshot byte in the %s before it starts a listener",
  async (part) => {
    const { directory, file } = await published();
    const bytes = await readFile(file);
    const position = bytes.indexOf(Buffer.from(String(timestamp)));
    expect(position).toBeGreaterThan(65);
    if (part === "digest") bytes[0] = (bytes[0] ?? 0) ^ 128;
    else bytes[position + 1] = (bytes[position + 1] ?? 0) ^ 1;
    await writeFile(file, bytes);
    expect(await open(directory)).toMatchObject({ kind: "refused", reason: "invalid" });
  },
);

it.each(["unknown report field", "moved broker attempt"])("refuses a resealed payload with a %s", async (change) => {
  const { directory, file, report } = await published();
  const local = JSON.parse((await readFile(file, "utf8")).slice(65));
  const altered =
    change === "unknown report field"
      ? { ...report, extra: true }
      : {
          ...report,
          attempts: report.attempts.map((attempt) => ({ ...attempt, outcome: "complete" })),
        };
  local.report = Buffer.from(JSON.stringify(altered)).toString("base64");
  const payload = JSON.stringify(local);
  await writeFile(file, `${sha256Hex(payload)}\n${payload}`);
  expect(await open(directory)).toMatchObject({ kind: "refused", reason: "invalid" });
});

function receiptOperations(html: string) {
  return [...html.matchAll(/<th scope="row" title="([^"]+)">[^<]+<\/th>/g)].map((row) => row[1]);
}

it("prints all recorded operations, every attempted page and each gap", async () => {
  const { directory, file, report } = await published();
  const viewer = await open(directory);
  if (viewer.kind !== "open") throw Error(viewer.message);
  const { shell, coverage, redeem } = routes(viewer);
  const blank = await send(shell);
  expect(blank).toMatchObject({ status: 200 });
  expect(blank.text).not.toContain(scope.account);
  expect(await send(coverage)).toMatchObject({ status: 403 });
  const exchanged = await redeem();
  const cookie = exchanged.headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
  const page = await send(coverage, { headers: { Cookie: cookie } });
  expect(page.status).toBe(200);
  const rows = receiptOperations(page.text);
  expect(rows).toEqual(report.receipts.map(({ operation }) => operation));
  expect(page.text).toContain("Page 1: Completed");
  expect(page.text).toContain("Page 2: Denied");
  expect(page.text).toContain("Read limit reached");
  // One line about the report's life, below the result, with the time this page really ends.
  expect(page.text.replace(/<[^>]*>/g, "")).toContain(
    "This report is only on this machine. It is deleted when you finish, or by 00:15 UTC.",
  );
  expect(page.text.indexOf('<footer class="foot">')).toBeGreaterThan(page.text.indexOf("How this was read"));
  expect(page.text).toContain(report.release.manifestSha256);
  expect(page.text).toContain("second page denied");
  expect(page.text).toContain("Needs attention<strong>Unknown");
  expect(page.text).toContain("Partial coverage");
  expect(page.text).toContain("Page attempts 2 · Pages completed 1");
  expect(page.text).not.toContain(file);
  expect(page.text).not.toContain(directory);
  // Closing deletes this report, so the page names no command that would find nothing.
  expect(page.text).not.toContain("--clear");
  expect(page.text).toContain("No findings or inventory are sent to us.");
  expect(page.text).not.toContain("<img");
});

it("labels check outcomes and displays escaped summaries as prose while marking resource names", async () => {
  const { report, evidence } = fixture();
  const listener = `arn:aws:elasticloadbalancing:us-east-1:${scope.account}:listener/app/public/0123456789abcdef/fedcba9876543210`;
  const checks = [
    {
      id: paged,
      status: "partial",
      fact: "2 load balancers seen.",
      gap: "denied, refused: budget",
      items: [
        { subject: listener, attention: "info", detailKind: "unknown" },
        { subject: "<img src=x>&\u202e", policy: "https://example.test/", attention: "info", detailKind: "unknown" },
      ],
    },
    { id: refused, status: "gap", reason: "throttled, unavailable" },
    { id: "other", status: "not-applicable", reason: "No matching input was returned." },
    { id: "summary", status: "complete", fact: "One <sample> & two." },
  ];
  const parsed = readWorkerReport(Buffer.from(JSON.stringify({ ...report, checks })), evidence);
  const html = coveragePage("test", {
    file: "snapshot.json",
    stat: await lstat(import.meta.filename),
    retained: false,
    expiresAt: timestamp,
    report: parsed,
  });
  expect(html).toContain("<p>2 load balancers seen.</p>");
  expect(html).toContain("<p>Denied, Read limit reached</p>");
  expect(html).toContain("<p>Throttled, Service unavailable</p>");
  expect(html).toContain("<p>No matching input was returned.</p>");
  expect(html).toContain("<p>One &lt;sample&gt; &amp; two.</p>");
  expect(html).toContain(`<bdi class="untrusted"><code class="estate-name" translate="no">${listener}</code></bdi>`);
  expect(html).not.toContain(`‹${listener}›`);
  expect(html).toContain("&lt;img src=x&gt;&amp;⟦bidi⟧</code></bdi>");
  expect(html).not.toContain("<img");
  expect(html).toContain("name withheld: looks like a link");
  expect(html).not.toContain("https://example.test/");
  // Neither resource could be judged, so the page does not count them as needing no attention.
  expect(html).toContain("Needs attention<strong>Unknown</strong>");
  expect(html).toContain("2 listeners could not be judged.");
  expect(html).not.toContain(".metrics div:first-child strong");
  expect(html).not.toContain("refused: budget");
});

it.each([204, 403, 500, "offline", "no token"])(
  "explains a failed viewer exchange and navigates only on success (%s)",
  async (status) => {
    const html = launchPage("test", false);
    const script = /<script nonce="test">([\s\S]*?)<\/script>/.exec(html)?.[1];
    if (!script) throw new Error("missing launch script");
    expect(html.replace(/<[^>]+>/g, "")).toContain("This link has expired. Run warden try again.");
    expect(html).toContain('href="coverage"');
    const feedback = { hidden: true };
    const replace = vi.fn();
    const replaceState = vi.fn();
    const send = vi.fn(() =>
      status === "offline" ? Promise.reject(new Error("offline")) : Promise.resolve({ status }),
    );
    new Function("window", "document", "fetch", script)(
      {
        location: { pathname: "/run/", hash: status === "no token" ? "" : "#one-time", replace },
        history: { replaceState },
      },
      { getElementById: (id: string) => (id === "link-error" ? feedback : null) },
      send,
    );
    await Promise.resolve();
    await Promise.resolve();
    expect(replaceState).toHaveBeenCalledWith(null, "", "/run/");
    expect(send).toHaveBeenCalledTimes(status === "no token" ? 0 : 1);
    expect(feedback.hidden).toBe(status === 204);
    if (status === 204) expect(replace).toHaveBeenCalledWith("coverage");
    else expect(replace).not.toHaveBeenCalled();
  },
);

it.each([true, false])("says what blocks a new look when a used link is opened again (kept %s)", async (kept) => {
  const viewer = await open((await published(kept)).directory);
  if (viewer.kind !== "open") throw Error(viewer.message);
  const { shell, coverage, redeem } = routes(viewer);
  expect((await redeem()).status).toBe(204);
  for (const { text } of [await send(shell), await redeem(), await send(coverage)]) {
    expect(text).toContain("This link has expired.");
    expect(text.includes("finish this report, then run <code>warden try --clear</code>")).toBe(kept);
    expect(text.includes("Finish this report before you run it again.")).toBe(!kept);
  }
});

it("finishes repeated and oversized exchanges without issuing another cookie", async () => {
  const viewer = await open((await published()).directory);
  if (viewer.kind !== "open") throw Error(viewer.message);
  const { redeem, shell, exchange } = routes(viewer);
  expect((await redeem()).status).toBe(204);
  const reused = await redeem();
  expect(reused.status).toBe(403);
  expect(reused.headers["set-cookie"]).toBeUndefined();
  const oversized = await send(exchange, {
    method: "POST",
    body: "z".repeat(1024),
    headers: { Origin: shell.origin, "Content-Type": "text/plain", "Content-Length": "1024", Connection: "keep-alive" },
  });
  expect(oversized.status).toBe(403);
  expect(oversized.headers.connection).toBe("close");
  expect(oversized.headers["set-cookie"]).toBeUndefined();
});

it("removes an expired retained snapshot and reports that expiry", async () => {
  const { directory, file } = await published(true);
  expect(await open(directory, () => timestamp + 24 * 60 * 60 * 1000)).toMatchObject({
    kind: "refused",
    reason: "expired",
    message: expect.stringMatching(/expired.*removed/i),
  });
  await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
});

it("exchanges once with the exact loopback origin and isolates each viewer path", async () => {
  const first = await open((await published()).directory);
  const second = await open((await published()).directory);
  if (first.kind !== "open" || second.kind !== "open") throw Error("viewer closed");
  const a = routes(first);
  const b = routes(second);
  expect(a.shell.hostname).toBe("127.0.0.1");
  expect(a.body).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(await send(a.shell, { headers: { Host: "example.test" } })).toMatchObject({ status: 403 });
  const remapped = await send(a.shell, { headers: { Host: "127.0.0.1:1" } });
  expect(remapped.status).toBe(403);
  expect(remapped.text).toContain("same local and remote port");
  expect(remapped.text).not.toContain(a.body);
  expect(await send(a.shell, { headers: { Origin: b.shell.origin } })).toMatchObject({ status: 403 });
  expect(await a.redeem({ Origin: b.shell.origin })).toMatchObject({ status: 403 });
  expect(await a.redeem({ "Sec-Fetch-Site": "cross-site" })).toMatchObject({ status: 403 });
  const results = await Promise.all([a.redeem(), a.redeem()]);
  expect(results.map(({ status }) => status).sort()).toEqual([204, 403]);
  const cookie = results.find(({ status }) => status === 204)?.headers["set-cookie"]?.[0] ?? "";
  expect(cookie).toContain(`Path=${a.shell.pathname}; HttpOnly; SameSite=Strict`);
  expect(cookie).not.toMatch(/Domain=/i);
  expect(await send(b.coverage, { headers: { Cookie: cookie.split(";")[0] ?? "" } })).toMatchObject({ status: 403 });
  expect(
    await send(a.coverage, { headers: { Cookie: cookie.split(";")[0] ?? "", "Sec-Fetch-Site": "none" } }),
  ).toMatchObject({ status: 403 });
});

it("refuses unsafe storage and removes only owned artifacts on clear", async () => {
  const { directory, file } = await published(true);
  const external = join(makeTempDir("trial-outside-"), "outside.json");
  await writeFile(external, "keep", { mode: 0o600 });
  await chmod(file, 0o644);
  expect(await open(directory)).toMatchObject({ kind: "refused", reason: "invalid" });
  await chmod(file, 0o600);
  const viewer = await open(directory);
  if (viewer.kind !== "open") throw Error(viewer.message);
  await symlink(external, join(directory, "unrelated"));
  await viewer.clear();
  await expect(send(new URL(viewer.url))).rejects.toMatchObject({ code: "ECONNREFUSED" });
  await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readFile(external, "utf8")).toBe("keep");
  expect((await lstat(join(directory, "unrelated"))).isSymbolicLink()).toBe(true);
  expect(await clearTrialSnapshot(directory)).toBe(false);
});

it("expires both an unused exchange and an idle browser session", async () => {
  const unused = await published();
  const idle = await published();
  let time = timestamp;
  const first = await open(unused.directory, () => time);
  const second = await open(idle.directory, () => time);
  if (first.kind !== "open" || second.kind !== "open") throw Error("viewer closed");
  const a = routes(first);
  const b = routes(second);
  const cookie = (await b.redeem()).headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
  expect(cookie).not.toBe("");
  time += 2 * 60_000;
  expect(await a.redeem()).toMatchObject({ status: 403 });
  expect(await send(b.coverage, { headers: { Cookie: cookie } })).toMatchObject({ status: 200 });
  time += 15 * 60_000;
  expect(await send(b.coverage, { headers: { Cookie: cookie } })).toMatchObject({ status: 403 });
  await Promise.all([first.close(), second.close()]);
  await expect(lstat(unused.file)).rejects.toMatchObject({ code: "ENOENT" });
  await expect(lstat(idle.file)).rejects.toMatchObject({ code: "ENOENT" });
});

it("reopens a retained snapshot with fresh browser authorization", async () => {
  const { directory, file } = await published(true);
  const first = await open(directory);
  if (first.kind !== "open") throw Error(first.message);
  const old = routes(first);
  const cookie = (await old.redeem()).headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
  await first.close();
  expect((await lstat(file)).isFile()).toBe(true);
  const reopened = await open(directory);
  if (reopened.kind !== "open") throw Error(reopened.message);
  const fresh = routes(reopened);
  expect(fresh.body).not.toBe(old.body);
  expect(fresh.shell.pathname).not.toBe(old.shell.pathname);
  expect(await send(fresh.coverage, { headers: { Cookie: cookie } })).toMatchObject({ status: 403 });
  expect(await fresh.redeem()).toMatchObject({ status: 204 });
});

it("matches the live fixture broker's receipt record across teardown and rendering", async () => {
  const tls = makeTempDir("trial-viewer-tls-");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-subj",
      "/CN=fixture",
      "-days",
      "1",
      "-addext",
      `subjectAltName=${NAMES.map((host) => `DNS:${host}`).join(",")}`,
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd: tls, stdio: "ignore" },
  );
  const harness = new Harness(
    {
      key: await readFile(join(tls, "key.pem"), "utf8"),
      cert: await readFile(join(tls, "cert.pem"), "utf8"),
    },
    { command: "try", manifest },
  );
  const directory = makeTempDir("trial-viewer-broker-");
  const finishSession = await holdTrialSession(directory);
  let report: WorkerReport<unknown>;
  try {
    await harness.start();
    harness.respond = (query) => {
      if (action(query) !== ACTIONS.balancers) return defaultAnswer(query);
      return new URLSearchParams(query.body).has("Marker")
        ? denied
        : balancersAnswer(scope.region, ["fixture"], "next");
    };
    const first = await harness.worker.read(paged, scope.region, {}, null);
    if (first.kind !== "completed" || first.next === null) throw Error("fixture did not return a continuation");
    const second = await harness.worker.read(paged, scope.region, {}, first.next);
    expect(second.kind).toBe("failed");
    const refusedReply = await harness.worker.read(refused, scope.region, {}, null);
    expect(harness.workerTranscript.digest()).toBe(harness.brokerTranscript.digest());
    expect(refusedReply.kind).toBe("refused");
    report = {
      version: 1,
      command: "try",
      release,
      scope,
      observedAt: new Date(timestamp).toISOString(),
      receipts: harness.broker.receipts(),
      attempts: harness.broker.records,
      localRefusals: harness.broker.refusals,
      checks: [],
    };
    expect(await open(directory)).toMatchObject({ kind: "refused", reason: "active" });
  } finally {
    await harness.close();
    await finishSession();
  }
  await publishTrialSnapshot(
    directory,
    Buffer.from(JSON.stringify(report)),
    {
      release,
      manifest,
      manifestSha256: release.manifestSha256,
      admittedScopes: [scope],
      ledger: summarizeLedger(report.attempts, report.localRefusals),
    },
    { now: timestamp },
  );
  const viewer = await open(directory);
  if (viewer.kind !== "open") throw Error(viewer.message);
  const { coverage, redeem } = routes(viewer);
  const cookie = (await redeem()).headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
  const page = await send(coverage, { headers: { Cookie: cookie } });
  const rows = receiptOperations(page.text);
  expect(rows).toEqual(report.receipts.map(({ operation }) => operation));
  expect(rows).toHaveLength(3);
  expect(page.text).toContain("Page 1: Completed");
  expect(page.text).toContain("Page 2: Denied");
  expect(page.text).toContain("Read input was invalid");
});

it.each(["clear", "interrupted"])("runs a separate viewer process through %s", async (outcome) => {
  const directory = makeTempDir("trial-viewer-process-");
  const { report, evidence } = fixture();
  const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain: true });
  const child = fork(new URL("./viewer-process.ts", import.meta.url), {
    execArgv: ["--import", "tsx"],
    env: {},
    stdio: ["ignore", "ignore", "inherit", "ipc"],
  });
  const exited = once(child, "exit");
  try {
    const started = once(child, "message");
    child.send({ directory, release, manifest });
    const [ready] = await Promise.race([started, exited]);
    expect(ready).toMatchObject({ kind: "open" });
    const url = new URL(ready.url);
    expect(await send(url)).toMatchObject({ status: 200 });
    if (outcome === "clear") {
      const finished = once(child, "message");
      child.send("clear");
      expect((await finished)[0]).toEqual({ kind: "cleared" });
      expect(await exited).toEqual([0, null]);
    } else {
      child.kill("SIGKILL");
      expect(await exited).toEqual([null, "SIGKILL"]);
      const reopened = await open(directory, Date.now);
      if (reopened.kind !== "open") throw Error(reopened.message);
      await reopened.clear();
    }
    await expect(send(url)).rejects.toMatchObject({ code: "ECONNREFUSED" });
    await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    if (child.connected) child.disconnect();
    await exited;
  }
});

const entry = new URL("./viewer-process.ts", import.meta.url);

it.each([
  ["SIGTERM", "SIGTERM"],
  ["SIGINT", "SIGINT"],
] as const)("closes the viewer and removes an ephemeral snapshot on %s", async (_name, signal) => {
  const directory = makeTempDir("trial-viewer-signal-");
  const { report, evidence } = fixture();
  const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence);
  const child = fork(entry, { execArgv: ["--import", "tsx"], env: {}, stdio: ["ignore", "ignore", "inherit", "ipc"] });
  const exited = once(child, "exit");
  try {
    const started = once(child, "message");
    child.send({ directory, release, manifest });
    const [ready] = await Promise.race([started, exited]);
    expect(ready).toMatchObject({ kind: "open" });
    const url = new URL(ready.url);
    const finished = once(child, "message");
    child.kill(signal);
    expect((await finished)[0]).toEqual({ kind: "closed" });
    expect(await exited).toEqual([0, null]);
    await expect(send(url)).rejects.toMatchObject({ code: "ECONNREFUSED" });
    await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    if (child.connected) child.disconnect();
    await exited;
  }
});

it.each([
  ["an AWS key in its environment", { AWS_ACCESS_KEY_ID: "AKIAFIXTUREFIXTURE00" }],
  ["any variable in its environment", { HOME: "/nonexistent.invalid" }],
])("exits non-zero with %s and opens no listener", async (_name, env) => {
  const directory = makeTempDir("trial-viewer-env-");
  const { report, evidence } = fixture();
  const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain: true });
  const before = await lstat(file);
  const child = fork(entry, { execArgv: ["--import", "tsx"], env, stdio: ["ignore", "ignore", "inherit", "ipc"] });
  const messages: unknown[] = [];
  child.on("message", (message) => messages.push(message));
  const exited = once(child, "exit");
  if (child.connected) child.send({ directory, release, manifest }, () => undefined);
  expect(await exited).toEqual([1, null]);
  expect(messages).toEqual([]);
  expect((await readdir(directory)).filter((name) => name.endsWith(".active"))).toEqual([]);
  expect(await lstat(file)).toMatchObject({ ino: before.ino, size: before.size, mtimeMs: before.mtimeMs });
});

it("exits non-zero when started without an IPC channel, before it reads any input", () => {
  const result = spawnSync(process.execPath, ["--import", "tsx", fileURLToPath(entry)], {
    env: {},
    input: JSON.stringify({ directory: makeTempDir("trial-viewer-no-ipc-"), release, manifest }),
    encoding: "utf8",
    timeout: 60_000,
  });
  expect(result.status).toBe(1);
  expect(result.stdout).toBe("");
});

it.each([false, true])("says a link nobody opened in its two minutes was unopened (kept %s)", async (retain) => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const { directory, file } = await published(retain);
    const viewer = await open(directory);
    if (viewer.kind !== "open") throw new Error(viewer.reason);
    let ended: string | undefined;
    void viewer.done.then((end) => {
      ended = end;
    });
    await vi.advanceTimersByTimeAsync(2 * 60000 - 1);
    expect(ended).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(await viewer.done).toBe("unopened");
    // The link's end removes a snapshot nobody asked to keep, as any other close does.
    if (retain) expect((await lstat(file)).isFile()).toBe(true);
    else await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    vi.useRealTimers();
  }
});

it("distinguishes the idle timer from an explicit close", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const idle = await open((await published()).directory);
    if (idle.kind !== "open") throw new Error(idle.reason);
    expect((await routes(idle).redeem()).status).toBe(204);
    await vi.advanceTimersByTimeAsync(15 * 60000);
    expect(await idle.done).toBe("idle");
    const asked = await open((await published()).directory);
    if (asked.kind !== "open") throw new Error(asked.reason);
    await asked.close();
    await vi.advanceTimersByTimeAsync(2 * 60000);
    expect(await asked.done).toBe("closed");
  } finally {
    vi.useRealTimers();
  }
});

it("extends the idle deadline on reload but still reports the one-hour viewer limit on a kept file", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const { directory, file } = await published(true);
    let now = timestamp;
    const viewer = await open(directory, () => now);
    if (viewer.kind !== "open") throw new Error(viewer.reason);
    const { redeem, coverage } = routes(viewer);
    const cookie = (await redeem()).headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
    for (let n = 1; n <= 5; n++) {
      now += 10 * 60000;
      await vi.advanceTimersByTimeAsync(10 * 60000);
      const page = await send(coverage, { headers: { Cookie: cookie } });
      expect(page.status).toBe(200);
      // Each load moves the end by 15 minutes, never past the hour. The kept file has its own, later end.
      const ends = ["00:25", "00:35", "00:45", "00:55", "01:00"][n - 1];
      expect(page.text.replace(/<[^>]*>/g, "")).toContain(
        `This page closes when you finish, or by ${ends} UTC. The report stays on this machine until you run warden try --clear, or until the first run after 2 Jan 2026, 00:00 UTC.`,
      );
      expect(page.text).toContain("<code>warden try --clear</code>");
    }
    now += 10 * 60000;
    await vi.advanceTimersByTimeAsync(10 * 60000);
    expect(await viewer.done).toBe("expired");
    expect((await lstat(file)).isFile()).toBe(true);
  } finally {
    vi.useRealTimers();
  }
});

it("only finishes with the live same-origin session on its own path", async () => {
  const { directory, file } = await published();
  let now = timestamp;
  const viewer = await open(directory, () => now);
  if (viewer.kind !== "open") throw new Error(viewer.reason);
  const { shell, redeem } = routes(viewer);
  const finish = new URL("finish", shell);
  const headers = { Origin: shell.origin, "Sec-Fetch-Site": "same-origin", Cookie: "" };
  const post = (change: Record<string, string> = {}) =>
    send(finish, { method: "POST", headers: { ...headers, ...change } });
  expect((await post()).status).toBe(403);
  headers.Cookie = (await redeem()).headers["set-cookie"]?.[0]?.split(";")[0] ?? "";
  for (const [name, value] of Object.entries({
    Host: "example.test",
    Origin: "https://example.test",
    "Sec-Fetch-Site": "cross-site",
    Cookie: "wrong",
  }))
    expect((await post({ [name]: value })).status, name).toBe(403);
  expect((await send(finish, { headers })).status).toBe(403);
  expect(
    (await send(finish, { method: "POST", headers: { Cookie: headers.Cookie, Origin: shell.origin } })).status,
  ).toBe(403);
  now += 15 * 60000;
  expect((await post()).status).toBe(403);
  now = timestamp;
  expect((await post()).status).toBe(204);
  expect(await viewer.done).toBe("closed");
  await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
});
