import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { progressStore } from "../../install/__fixtures__/uninstall-progress-store.js";
import { WRITER_FREEZE_MS } from "../../install/writer-freeze-limit.js";
import { attemptKey, confirmationSummary, freezeAttempts, WRITER_CLASSES } from "./freeze-attempt.js";

function world() {
  const versions: string[] = [];
  const s3 = progressStore(versions);
  const bucket = "wardensec-state-111111111111-abcd2345",
    install = "abcd2345",
    run = "01JA0000000000000000000000",
    ref = "a".repeat(64);
  const clock = { now: 1000 };
  const open = (removal = ref) =>
    freezeAttempts(
      {
        getObject: (_bucket, key) => Promise.resolve(s3.get(key)),
        putUninstallProgress: (_bucket, key, body, condition) =>
          Promise.resolve(s3.put(key, Buffer.from(body).toString("utf8"), condition)),
      },
      bucket,
      install,
      run,
      removal,
      () => clock.now,
      () => undefined,
    );
  const report = () => ({
    writers: Object.fromEntries(WRITER_CLASSES.map((name) => [name, { state: "stopped", at: clock.now }])),
    export: { state: "settled", reportId: "report-1", status: "SUCCEEDED", at: clock.now },
  });
  return { open, clock, report, versions, read: () => s3.get(attemptKey(install, run)).body };
}

it("mints only one capability on concurrent starts and records only its hash", async () => {
  const w = world(),
    api = w.open();
  const starts = await Promise.allSettled([api.start(), w.open().start()]);
  const ok = starts.filter((s) => s.status === "fulfilled");
  expect(ok).toHaveLength(1);
  const first = ok[0];
  if (first?.status !== "fulfilled") throw new Error("no successful start");
  const { id, token, started } = first.value;
  expect(/^[a-f0-9]{64}$/.test(token)).toBe(true);
  expect(id).toMatch(/^[a-f0-9]{32}$/);
  const errors = starts.filter((s) => s.status === "rejected").map((s) => String(s.reason));
  expect(errors).toEqual([expect.stringContaining(new Date(started).toISOString())]);
  const stored = JSON.parse(w.read().toString());
  expect(stored.starts).toEqual([{ id, started }]);
  expect(stored.hash).toBe(createHash("sha256").update(token).digest("hex"));
  await expect(api.require(id)).rejects.toThrow("writer confirmation");
  for (const wrong of ["", randomBytes(32).toString("hex")])
    await expect(api.report(id, wrong, w.report())).rejects.toThrow("live attempt token");
  await expect(api.report("0".repeat(32), token, w.report())).rejects.toThrow("current removal attempt");
  await expect(w.open("b".repeat(64)).report(id, token, w.report())).rejects.toThrow("attempt record");
  await api.report(id, token, w.report());
  await expect(api.report(id, token, w.report())).rejects.toThrow("live attempt token");
  await expect(api.start()).rejects.toMatchObject({ code: "RETIRE_ATTEMPT_LIVE" });
  await api.report(id, token, null);
  await expect(api.require(id)).rejects.toThrow("live removal attempt");
  await expect(api.report(id, token, w.report())).rejects.toThrow();
  expect(confirmationSummary(w.read(), { ref: "a".repeat(64), id })).toContain("Removal attempts: 1.");
  expect(JSON.stringify([w.versions, errors])).not.toContain(token);
});

it("refuses incomplete, unsettled and stale reports; reports the first replacement time even after two more starts", async () => {
  const w = world(),
    api = w.open(),
    a = await api.start();
  const partial = w.report();
  delete partial.writers.scanner;
  await expect(api.report(a.id, a.token, partial)).rejects.toThrow("scanner");
  await expect(
    api.report(a.id, a.token, { ...w.report(), export: { ...w.report().export, status: "IN_PROGRESS" } }),
  ).rejects.toThrow("SBOM");
  w.clock.now += WRITER_FREEZE_MS - 1;
  await expect(api.start()).rejects.toMatchObject({ code: "RETIRE_ATTEMPT_LIVE" });
  w.clock.now++;
  await expect(api.report(a.id, a.token, w.report())).rejects.toThrow("live attempt token");
  const b = await api.start();
  await expect(api.report(b.id, a.token, w.report())).rejects.toThrow("live attempt token");
  const stale = w.report();
  stale.writers.scanner = { state: "stopped", at: a.started };
  await expect(api.report(b.id, b.token, stale)).rejects.toThrow("scanner");
  await api.report(b.id, b.token, null);
  await expect(api.report(b.id, b.token, w.report())).rejects.toThrow();
  w.clock.now++;
  const c = await api.start();
  for (const call of [() => api.require(a.id), () => api.report(a.id, a.token, w.report())])
    await expect(call()).rejects.toMatchObject({
      code: "RETIRE_ATTEMPT_REPLACED",
      message: expect.stringContaining(new Date(b.started).toISOString()),
    });
  await api.report(c.id, c.token, w.report());
  expect(confirmationSummary(w.read(), { ref: "a".repeat(64), id: c.id })).toContain("Removal attempts: 3.");
  for (const secret of [a.token, b.token, c.token]) expect(w.versions.join("\n")).not.toContain(secret);
});

it("checks the attempt at every retirement provider DeleteStack send", () => {
  const root = fileURLToPath(new URL(".", import.meta.url));
  const sends: string[] = [];
  const dispatches: string[] = [];
  for (const file of readdirSync(root).filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts"))) {
    const source = ts.createSourceFile(file, readFileSync(join(root, file), "utf8"), ts.ScriptTarget.Latest, true);
    function visit(node: ts.Node) {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const action = node.arguments[0];
        if (
          node.expression.name.text === "call" &&
          action &&
          ts.isStringLiteral(action) &&
          action.text === "DeleteStack"
        ) {
          sends.push(file);
          expect(source.text.slice(0, node.getStart(source)).trimEnd()).toMatch(/await confirmAttempt\(\);\s*await$/);
        }
        if (node.expression.name.text === "deleteStack") {
          dispatches.push(file);
          expect(node.arguments[3]?.getText(source)).toBe("confirmAttempt");
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  expect(sends).toEqual(["aws.ts"]);
  expect(dispatches).toEqual(["wiring.ts"]);
});
