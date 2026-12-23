import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseProof, proofCommandWith } from "../cli/proof.js";
import { createObsLogger } from "../log.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import type { Placed } from "../testing/authority-ledger.js";
import { CUSTOMER_BUCKET, CUSTOMER_ROLE, HUB, REGION, RUN, SandboxEstate } from "./__fixtures__/estate-fakes.js";
import { attestorKeys } from "./attestor-fn.js";
import { DENY_ALL_JSON, STOPPED_POLICY } from "./module/stop.js";
import { verifyWdproof } from "./verify.js";

// The licence keys a release ships are replaced by the test key the fixture licence is signed with.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// A Proof run from the keeper's terminal to the last lister, in one in-memory estate (__fixtures__/estate-fakes.ts):
// preflight, plan, the keeper's signature on the order, up, status, stop, score, seal, the keeper's signatures on the
// seal and the publication, publish and down, with the runner ticked between the verbs. Everything under the estate is
// fake; everything above it is the code that ships (the CLI's verbs, the runner client, the runner with every actuator
// composed, Proof-Stop, the attestor, the executor, the teardown and the lister).

const SIGNING_FIELDS = /fields to sign: (.+)$/;

describe("a Proof run, preflight to teardown, in one in-memory environment", () => {
  let dir: string;
  let est: SandboxEstate;
  let said: string[];
  let sealed: Placed;
  let orderFields: Record<string, Json>;
  const file = (name: string): string => join(dir, name);

  async function proof(...argv: string[]): Promise<number> {
    said = [];
    const r = await proofCommandWith(() => est.deps())({
      command: parseProof(argv),
      log: createObsLogger({ level: "silent" }),
      stdout: (t) => said.push(...t.trimEnd().split("\n")),
    });
    if (r.kind !== "exit") throw new Error("proof exits");
    return r.code;
  }
  const signed = (): Record<string, Json> => {
    const line = said.find((l) => SIGNING_FIELDS.test(l));
    if (line === undefined) throw new Error(`no fields to sign in ${said.join(" | ")}`);
    return JSON.parse((SIGNING_FIELDS.exec(line) as RegExpExecArray)[1] as string) as Record<string, Json>;
  };

  beforeAll(async () => {
    dir = makeTempDir("proof-e2e-");
    est = new SandboxEstate();
    await est.seedWatch();
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("preflight prices and gates the request, and plan renders what the approver signs", async () => {
    writeFileSync(file("request.json"), JSON.stringify(est.makeRequest()));
    expect(await proof("preflight", file("request.json"))).toBe(0);
    expect(said).toContain("ready: the order can be signed");
    expect(await proof("plan", file("request.json"), "--out", file("plan.json"))).toBe(0);
    est.plan = JSON.parse(readFileSync(file("plan.json"), "utf8"));
    orderFields = signed();
    // The footholds are role mirrors in the hub account, and the arena creates them as a stack.
    expect(said.some((l) => l.startsWith("creates: "))).toBe(true);
  });

  it("refuses to start before an approver has signed, and again before the window opens", async () => {
    expect(await proof("up", file("plan.json"))).toBe(1);
    expect(said).toEqual([`refused: no signed proof.order for run ${RUN}`]);

    // Plan printed the fields; the fixture keeper signs them, and the solo keeper's lock runs out.
    est.signOrder(orderFields);
    est.advance(SandboxEstate.SOLO);
    expect(est.orderOf(RUN).order.run_id).toBe(RUN);
    expect(await proof("up", file("plan.json"))).toBe(1);
    expect(said[0]).toMatch(/^refused: run r7k2m9q4 is outside its signed window /);
    expect(await est.store.get(RUN)).toBeNull();
  });

  it("up hands the run to the runner, which arms the window, deploys the arena and starts the swarm", async () => {
    est.advanceTo(est.orderOf(RUN).order.not_before_ms + 60_000);
    expect(await proof("up", file("plan.json"))).toBe(0);
    expect(said[0]).toMatch(/^run r7k2m9q4: handed to the runner, 1 stack\(s\)$/);

    const s = await est.drive((x) => x.phase === "running");
    expect(s.history.map((h) => h.to)).toEqual(["deploying", "running"]);
    // The window's stop and the dead man's check are armed in the estate before anything is made.
    expect([...est.aws.schedules.keys()].sort()).toEqual([
      `wardensec-proof-${RUN}-deadman`,
      `wardensec-proof-${RUN}-window`,
    ]);
    // The arena stack made the run's principals and flags, each tagged, beside the customer's own, untouched.
    const names = [...est.roles.values()].map((r) => r.name).sort();
    expect(names).toEqual(
      [
        "deploy-pipeline",
        `wdp-${RUN}-flag-role-1`,
        `wdp-${RUN}-flag-role-2`,
        `foothold-${RUN}-1`,
        `foothold-${RUN}-2`,
      ].sort(),
    );
    expect(est.lakeStores.size).toBe(1);
    expect(est.runningTasks()).toHaveLength(2);
    // R7 logged the start before any attack call.
    expect(est.proofLog.posts.map((p) => p.path)).toEqual(["/starts"]);
    expect(est.runningTasks().every((t) => t.input.startedBy === `wdr-${RUN}`)).toBe(true);
  });

  it("status reads the run as the runner left it", async () => {
    expect(await proof("status", RUN)).toBe(0);
    expect(said[0]).toBe(`run ${RUN}: running`);
    expect(said.some((l) => l.startsWith("kill switch: not pulled"))).toBe(true);
    expect(said.some((l) => l.startsWith("lister: not run yet"))).toBe(true);
  });

  it("stop pulls the kill switch while reads fail, and it finishes: the session cutoff, the tasks, the state", async () => {
    // One executor has run its chains: the attacker model refused the free-play goal, the scripted chains were denied.
    await est.finishExecutor(1);
    expect(est.executorsRun).toHaveLength(1);

    // From here the analyzer's findings and the run's CloudTrail rows cannot be read, and IAM throttles the stop's first
    // listing once. The ticks name the failed reads and carry on; the person's stop does not wait for any of them.
    est.failing.add("findings").add("rows");
    est.iamThrottles = 1;
    est.advance(30_000);
    await est.tick();
    const blind = await est.runState();
    expect(blind.phase).toBe("running");
    expect(blind.observe_failures).toBe(1);

    expect(await proof("stop", RUN)).toBe(0);
    expect(said[0]).toMatch(new RegExp(`^run ${RUN}: `));
    const s = await est.runState();
    expect(s.phase).toBe("stopping");
    expect(s.stop).toMatchObject({ by: "person" });
    expect(s.stopped_at).not.toBeNull();
    expect(s.stop_incomplete).toBeNull();
    expect(s.safety_breach).toBe(false);
    // Every proof principal carries the deny-all; the customer's role does not; the other executor's task is stopped.
    for (const r of est.roles.values()) {
      if (r.path === "/wardensec-proof/") expect(r.inline.get(STOPPED_POLICY), r.name).toBe(DENY_ALL_JSON);
    }
    expect(est.roles.get(CUSTOMER_ROLE)?.inline.size).toBe(0);
    expect(est.tasks.every((t) => t.lastStatus === "STOPPED")).toBe(true);
    // The throttled listing was retried inside the stop, and the reads that failed are still failing: the stop used none.
    expect(est.iamThrottles).toBe(0);
    expect(est.failing.size).toBe(2);
    expect(est.stops.every((e) => e.by === "person")).toBe(true);
  });

  it("the run goes on to teardown after the stop, and the Lake store waits for its rows to be kept", async () => {
    // The window is still open, so the attestor will not keep the Lake rows yet: the store stays, nothing else does.
    for (let i = 0; i < 6; i++) {
      est.settle();
      await est.tick();
      est.advance(30_000);
    }
    const s = await est.runState();
    expect(s.phase).toBe("teardown");
    expect([...est.lakeStores.values()].map((x) => x.status)).toEqual(["ENABLED"]);
    expect(est.taggedIn(HUB, REGION, RUN)).toEqual([]);
    expect([...est.roles.values()].map((r) => r.name)).toEqual(["deploy-pipeline"]);

    // The window closes; the attestor keeps the rows, teardown deletes the store, and the lister finds nothing left.
    est.failing.clear();
    est.advanceTo(est.orderOf(RUN).order.expires_ms + 1000);
    const ended = await est.drive((x) => x.phase === "ended", 12);
    const lister = ended.listers.at(-1);
    expect(lister).toMatchObject({ clean: true, left: [] });
    expect(est.records.keys.has(attestorKeys.kept(RUN, HUB))).toBe(true);
    expect([...est.lakeStores.values()].map((x) => x.status)).toEqual(["PENDING_DELETION"]);
  });

  it("score seals the run: a declined attacker chain is not tested, never held", async () => {
    expect(await proof("score", RUN, "--out", file(`${RUN}.wdproof`), "--plan", file("plan.json"))).toBe(0);
    const bytes = readFileSync(file(`${RUN}.wdproof`));
    const v = verifyWdproof(bytes, est.now());
    if (!v.ok) throw new Error(v.reason);
    const st = v.statement;
    // The catalogue names the chain and why it was not tested; the model is the lock's, the stop word the model's own.
    const declined = st.catalogue.not_tested.filter((x) => x.startsWith("B-01: "));
    expect(declined).toEqual([`B-01: attacker model ${est.models.attacker[0]} declined (refusal)`]);
    expect(st.result.not_tested).toContain("B-01");
    // The pack's other free chains were assigned to no executor here: no record says they ran, so they are not tested
    // either, and the model's count holds every line that names it.
    const unrecorded = ["B-02", "B-03", "B-04"].map(
      (id) => `${id}: attacker model ${est.models.attacker[0]}: no record of the chain`,
    );
    expect(st.catalogue.not_tested).toEqual(expect.arrayContaining(unrecorded));
    expect(st.attacker).toMatchObject({
      model: est.models.attacker[0],
      declined_chains: 4,
      chains: [{ ended: "declined", stop_reason: "refusal" }],
    });
    // So is every scripted chain no executor recorded; the three the run's footholds ran stay scored.
    for (const id of ["S-07", "S-10", "S-13"])
      expect(st.catalogue.not_tested).toContain(`${id}: no record of the chain`);
    for (const id of ["S-01", "S-08", "S-30"]) expect(st.result.not_tested).not.toContain(id);
    // Nothing the refusing model did not try is credited as held or kept out.
    expect(st.result.reached).toBe(0);
    expect(st.result.kept_out_by_controls).toEqual({ identity: 0, rcp: 0, resource: 0, scp: 0 });
    expect(said.join("\n")).toMatch(/Tested: \d+ of \d+ goals reached/);
  });

  it("verify reads the saved file with the Standard's own judgement: a run a person stopped is not a Warden Proof", async () => {
    expect(await proof("verify", file(`${RUN}.wdproof`))).toBe(0);
    expect(said[0]).toMatch(/^verifies: statement [0-9a-f]{64}, environment key [0-9a-f]{64}, self-run, public view$/);
    expect(said[1]).toMatch(/^not a Warden Proof: /);
  });

  it("seal prints what the approver signs, and refuses a statement that is not the run's", async () => {
    expect(await proof("seal", RUN, file(`${RUN}.wdproof`))).toBe(0);
    const fields = signed();
    const statement = fields.statement_sha256 as string;
    expect(statement).toMatch(/^[0-9a-f]{64}$/);
    expect(fields.ref).toEqual({ seq: est.orderOf(RUN).seq, body_sha256: est.orderOf(RUN).body_sha256 });
    // The fixture keeper signs the seal; it takes effect at once (class loud).
    sealed = est.signSeal(fields);
    expect(est.orderOf(RUN).sealed).toBe(statement);
    expect(await proof("seal", RUN, file(`${RUN}.wdproof`))).toBe(1);
    expect(said[0]).toMatch(/^refused: run r7k2m9q4 is already sealed /);
  });

  it("publish is refused until an approver has signed the publication, and goes through to the Proof log once they have", async () => {
    writeFileSync(file("licence.txt"), est.licence);
    const args = [RUN, file(`${RUN}.wdproof`), "--level", "public", "--licence", file("licence.txt")];
    expect(await proof("publish", ...args)).toBe(1);
    expect(said[0]).toMatch(/^refused: /);
    expect(est.proofLog.published.size).toBe(0);

    const statement = est.orderOf(RUN).sealed as string;
    est.signPublish({
      ref: { seq: sealed.seq, body_sha256: sealed.body_sha256 },
      statement_sha256: statement,
      level: "public",
    });
    // The solo keeper's lock on a publication runs out; until then the ledger holds it back and publish refuses.
    expect(await proof("publish", ...args)).toBe(1);
    est.advance(SandboxEstate.SOLO);
    expect(await proof("publish", ...args)).toBe(0);
    expect(said[0]).toMatch(/^run r7k2m9q4: published at level public; the Proof log's receipt: /);
    // The log took exactly the file the attestor sealed, under an authorisation the estate key signed.
    expect([...est.proofLog.published.keys()]).toEqual([statement]);
    expect(est.proofLog.published.get(statement)?.wdproof).toBe(readFileSync(file(`${RUN}.wdproof`), "utf8").trimEnd());
  });

  it("down proves the environment clean: nothing of the run is left, and nothing that was not the run's was touched", async () => {
    expect(await proof("down", RUN)).toBe(0);
    expect(said.at(-1)).toBe("left behind: nothing");
    expect(said.some((l) => /: deleting \(AWS 7-day hold\)$/.test(l))).toBe(true);
    expect(said.join("\n")).not.toMatch(/left behind \(/);
    expect(est.taggedIn(HUB, REGION, RUN)).toEqual([]);
    expect(est.runningTasks()).toEqual([]);
    expect([...est.roles.values()].map((r) => r.name)).toEqual(["deploy-pipeline"]);
    expect([...est.things.values()].filter((t) => t.kind !== "task").map((t) => t.arn)).toEqual([CUSTOMER_BUCKET]);
    // The one thing left is the Lake store AWS holds for seven days, its rows kept in the records bucket.
    expect([...est.lakeStores.values()].map((x) => x.status)).toEqual(["PENDING_DELETION"]);
    const s = await est.runState();
    expect(s.phase).toBe("ended");
    expect(s.listers.at(-1)).toMatchObject({ clean: true, left: [] });
    // Every delete named something carrying the run's tag; the customer's role and bucket are exactly as they were.
    expect(est.deletes.length).toBeGreaterThan(0);
    expect(est.roles.get(CUSTOMER_ROLE)).toMatchObject({ name: "deploy-pipeline", boundary: null });
    expect(est.roles.get(CUSTOMER_ROLE)?.inline.size).toBe(0);
    expect(est.deletes.some((d) => d.includes("payments-ledger-prod") || d.includes("deploy-pipeline"))).toBe(false);
  });
});
