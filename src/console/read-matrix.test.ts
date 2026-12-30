import { expect, it } from "vitest";
import { newestProgress } from "../footprint/uninstall-progress.js";
import { dashboardInput, dashFid } from "../render/__fixtures__/dashboard.js";
import { escHtml } from "../render/escape.js";
import { captureDiagnostics, samplePathForTemplate } from "./__fixtures__/route-sample.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { noteDisplayReadFailure, takeDisplayReadFailure, withDisplayReads } from "./display-reads.js";
import {
  CONSOLE_READ_GROUPS,
  CONSOLE_READ_REGISTRY,
  type ConsoleReadGroup,
  readFailureSentence,
} from "./model/read-model.js";
import { K1, run, twoKeepers } from "./pages/__fixtures__/authority.js";
import { ROUTES } from "./routes/index.js";
import { vulnDetailReader } from "./vulns-readers.js";
import {
  type DISPLAY_READ_WORDS,
  destinations,
  type ReadCause,
  type ReadDestination,
  readFailures,
  recovery,
} from "./words/read-failures.js";

const board = dashboardInput();
const pages = ROUTES.filter((route) => route.method === "GET" && !route.public).map((route) =>
  samplePathForTemplate(route.template, board.run.run_id, board.findings[0]?.fid ?? dashFid(1)),
);
const faults = [
  ["AccessDenied", "denied"],
  ["ThrottlingException", "throttled"],
  ["TimeoutError", "timed out"],
] as const;
const text = (body: string) =>
  body
    .replace(/<(script|style|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

// Attribute a specialist recovery to the source that can actually take
// that step. Other providers use the classified cause's standard recovery.
const repairFor: Partial<Record<keyof typeof DISPLAY_READ_WORDS, readonly ReadDestination[]>> = {
  "store.dashboard": ["board"],
  // The compatibility decoder reads the same stored board.
  "state.recoverBoard": ["board"],
  license: ["license"],
  "state.listRunRequests": ["requests"],
  "state.getFindings": ["sourceScan"],
  "state.listRuns": ["runList"],
  "state.listRunsPartial": ["runList"],
  "kube.cronJob": ["cronSchedule"],
  "live.snapshot": ["liveRecord"],
  ledger: ["ledgerSchedule"],
  installAlarms: ["alarm"],
  installTopics: ["topics"],
  installDaemonSets: ["nodes"],
  installStackObservation: ["stacks"],
  defendDeployment: ["deployment"],
  defendHolds: ["holds"],
  footprint: ["scanner"],
  advisoryStatus: ["advisory"],
  hubParameterStack: ["window", "installGate", "parameterRead"],
  laneReceipts: ["reader", "readerStatus", "event"],
  laneHealth: ["reader", "readerStatus", "event"],
  laneLastCycle: ["reader", "readerStatus", "event"],
  regionalAudit: ["regional", "forwarding"],
  quickLooks: [],
  gateJournal: ["logGroup"],
  selfVulns: ["advisory"],
  caseNotices: ["notices"],
  bootstrapCloseRefusal: ["closeStatus"],
  vulns: ["software"],
};
function audit(body: string, before: string, cause: ReadCause, issued: Set<string>, id: string, path = "") {
  const label = id + " " + path;
  const why = recovery[cause][0];
  const steps = [
    recovery[cause][1],
    ...(repairFor[id as keyof typeof DISPLAY_READ_WORDS] ?? []).map((step) => destinations[step]),
  ].map(escHtml);
  const after = text(body);
  if (after === before) return;
  let remaining = after;
  for (const words of [...issued].sort((a, b) => b.length - a.length)) {
    if (!words.includes(why) || !remaining.includes(words)) continue;
    const action = words.split(why)[1]?.trimStart() ?? "";
    expect(
      steps.some((step) => action.startsWith(step)),
      label + " " + words,
    ).toBe(true);
    remaining = remaining.replaceAll(words, "");
  }
  expect(
    remaining.split(why).length > before.split(why).length,
    label + " " + remaining.slice(Math.max(0, remaining.indexOf(why) - 88), remaining.indexOf(why) + 140),
  ).toBe(false);
}

async function harness() {
  const h = await consoleHarness();
  const { L } = twoKeepers();
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  h.deps.store.dashboard = () => Promise.resolve(board);
  h.deps.installAlarms = () => Promise.resolve({ at: NOW.toISOString(), alarms: [] });
  h.deps.license = () =>
    Promise.resolve({ status: { state: "unlicensed" }, now: { early: NOW.getTime(), late: NOW.getTime() } });
  h.deps.gateJournal = () => Promise.resolve([]);
  h.deps.kube = { cronJob: () => Promise.resolve(null), activeJobs: () => Promise.resolve([]) };
  h.deps.live = new DemoScenario("quiet", { wall: () => NOW.getTime() });
  h.deps.uninstall = { progress: newestProgress(h.state), defendLive: () => Promise.resolve(0) };
  h.deps.vulnDetail = vulnDetailReader(h.state, () => NOW.getTime());
  return h;
}

const runs = CONSOLE_READ_GROUPS.flatMap((group) => {
  const specs = CONSOLE_READ_REGISTRY.filter((s) => s.group === group);
  const chunks = [];
  for (let i = 0; i < specs.length; i += 5) chunks.push({ group, first: specs[i]?.id, sources: specs.slice(i, i + 5) });
  return chunks;
});
// Every registered port gets its own fault. A getter traces even the optional
// dependencies absent from this fixture. Only replay a page for an input
// that page actually tried to use, so an earlier failure cannot mask it.
for (const [name, cause] of faults)
  it.each(runs)("checks " + name + " in every response for $first", { timeout: 60_000 }, async ({ group, sources }) => {
    const h = await harness();
    const ports: Record<ConsoleReadGroup, object> = {
      "": h.deps,
      "authority.": h.deps.authority ?? {},
      "state.": h.state,
      "store.": h.deps.store,
      "kube.": h.deps.kube ?? {},
      "live.": h.deps.live ?? {},
      "vulnerability.": h.deps.vulnDetail ?? {},
      "uninstall.": h.deps.uninstall ?? {},
    };
    const requested = new Set<string>();
    const injected = new Set<string>();
    const fault = Object.assign(new Error("opaque read failure"), { name });
    const fail = () => Promise.reject(fault);
    let selected = "";
    const special: Record<string, [object, string, (args: unknown[]) => boolean]> = {
      ledger: [ports["authority."], "fold", () => true],
      quickLooks: [h.state, "listKeys", (args) => String(args[0]).endsWith("/obs/quick-looks/")],
      defendHolds: [h.state, "getBytes", (args) => String(args[0]).endsWith("/defend/head.json")],
      "state.recoverBoard": [h.state, "getJson", (args) => String(args[1]).endsWith("/dashboard/current.json")],
    };
    for (const spec of sources) {
      const [port, method, when] = special[spec.id] ?? [ports[group], spec.method, () => true];
      const original = Reflect.get(port, method);
      Object.defineProperty(port, method, {
        configurable: true,
        get() {
          requested.add(spec.id);
          if (spec.id !== selected) return original;
          return function (this: unknown, ...args: unknown[]) {
            if (!when(args)) return Reflect.apply(original, this, args);
            injected.add(spec.id);
            return fail();
          };
        },
      });
      // Exercise even a source behind a prerequisite that is absent in
      // the page fixture. The synthetic observations have no direct port.
      selected = spec.id;
      await withDisplayReads(h.deps, "GET", "/", async (observed) => {
        if (special[spec.id]) {
          noteDisplayReadFailure(spec.id, fault);
        } else {
          const reader =
            group === ""
              ? observed
              : group === "state."
                ? observed.store.state
                : group === "vulnerability."
                  ? observed.vulnDetail
                  : Reflect.get(observed, group.slice(0, -1));
          const op = Reflect.get(reader, method);
          await expect(Reflect.apply(op, reader, [])).rejects.toBe(fault);
        }
        expect(takeDisplayReadFailure(spec.id)).toBe(readFailureSentence(spec.id, cause));
      });
    }
    if (sources.some((s) => s.id === "state.recoverBoard")) {
      const { StateError } = await import("../state/errors.js");
      h.deps.store.dashboard = () => Promise.reject(new StateError("STATE_OBJECT_INVALID", "fixture"));
    }
    const trace = captureDiagnostics();
    try {
      for (const path of pages) {
        selected = "";
        requested.clear();
        const control = await h.get(ALICE, path);
        const baseline = text(control.body);
        for (const id of [...requested]) {
          selected = id;
          trace.issued.clear();
          const res = await h.get(ALICE, path);
          expect(res.body.includes("opaque read failure"), id + " " + path).toBe(false);
          if (res.headers["content-type"]?.startsWith("text/html"))
            audit(res.body, baseline, cause, trace.issued, id, path);
        }
      }
      for (const spec of sources) {
        expect(injected, spec.id).toContain(spec.id);
      }
    } finally {
      trace.restore();
    }
  });

it("rejects a different recovery for the same observed cause in a page, rail or fragment", () => {
  const correct = readFailures.alarm("denied", "now");
  const wrong = readFailures.license("denied");
  const issued = new Set([correct]);
  for (const shell of ["<main></main>", "<aside></aside>", ""]) {
    expect(() => audit(shell + "<p>" + correct + "</p>", shell, "denied", issued, "installAlarms")).not.toThrow();
    expect(() => audit(shell + "<p>" + wrong + "</p>", shell, "denied", issued, "installAlarms")).toThrow();
    expect(() => audit(shell + "<p>" + wrong + "</p>", shell, "denied", new Set([wrong]), "installAlarms")).toThrow();
  }
});
