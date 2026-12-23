import { MIN } from "../../../testing/authority-ledger.js";
import { boxEnds, cleanup } from "../cleanup.js";
import { measure } from "../measure.js";
import { type DrillMode, preflight } from "../preflight.js";
import { gather, runDrill } from "../run.js";
import { buildStatement } from "../statement.js";
import { DrillAuthority, DrillWorld, healthyFacts, renderFor, type WorldOptions } from "./drill-world.js";

// A whole drill in one account in memory: the signed orders, preflight, the stack, the ten sessions, the watch, the
// records read back, the measurement, the cleanup and its proof, and the statement. The world's Watch and Defend are
// told what to see and what to act on; the drill's code is the real code. A test file that uses these mocks the
// licence keys (the fixture licence is signed with the test key).

export async function drill(o: WorldOptions, mode: DrillMode = "contain", awaitCaller = false) {
  const defendOn = o.defend === "on";
  const a = new DrillAuthority(defendOn);
  if (defendOn) {
    a.signStanding("T1-fresh-key");
    a.signStanding("T2-fresh-identity");
  }
  const r = renderFor(a);
  const order = a.signOrder(r);
  a.waitLock();
  const start = Date.parse(r.order.not_before) + 10 * MIN;
  const w = new DrillWorld(r, o, start);
  const pre = preflight(healthyFacts(a, start, { mode }), r);
  const run = await runDrill(w, {
    rendered: r,
    mode,
    gate: async () => preflight(healthyFacts(a, w.t, { mode }), r),
    live: async () => a.state(w.t).proof_records,
    await_caller: awaitCaller,
  });
  w.advance(w.t + 15 * MIN);
  const records = await gather(w, run, defendOn);
  const m = measure(records, r.names, defendOn);
  const view = a.state(w.t).proof_records.orders.find((x) => x.body_sha256 === order.body_sha256);
  if (view === undefined || !pre.ok) throw new Error("the order did not apply");
  const clean = async () =>
    await cleanup(
      { clock: w.clock, observer: w.observer, stack: w.stack, trail: (f, t) => w.trail(f, t) },
      r.names,
      run,
      boxEnds(m.moves, w.ledger),
    );
  return { a, w, r, run, records, m, pre, view, clean };
}

/** A drill run to a sealed statement: every act undone by its signed undo, then cleanup, its proof and the build. */
export async function sealed(o: WorldOptions, mode: DrillMode = "contain", awaitCaller = false) {
  const d = await drill(o, mode, awaitCaller);
  d.w.undoAll();
  d.w.advance(d.w.t + 20 * MIN);
  const c = await d.clean();
  const st = buildStatement(d.m, c, {
    domain: "example.com",
    release: { version: "0.4.0-alpha.4", release_txt_sha256: "a".repeat(64) },
    hosting: "eks",
    order: d.view,
    defend_orders: d.pre.ok ? d.pre.orders : [],
    coverage: { accounts_watched: 1, accounts_in_org: 1, regions: 1, trail_ok: true },
    open_findings: { critical: 0, high: 1, medium: 3, low: 7 },
    issued_ms: d.w.t,
    authority: d.a.state(d.w.t),
    private_values: ["111122223333", d.r.names.caller_role, "AWSReservedSSO_Admin_0123456789abcdef"],
  });
  return { ...d, c, st };
}
