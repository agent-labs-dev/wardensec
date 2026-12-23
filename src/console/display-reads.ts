import { pending } from "./read-context.js";

export { displayCause } from "./read-context.js";

import { escHtml } from "../render/escape.js";
import { isStateError } from "../state/errors.js";
import { CONSOLE_READ_BY_ID, readCauseOf, readFailureSentence } from "./model/read-model.js";
import type { ConsoleDeps, RequestContext } from "./types.js";
import { readAdvice, readFailures } from "./words/read-failures.js";
import { STATUS_WORDS } from "./words/status.js";

const CHILD_READ_GROUPS: Readonly<Record<string, string>> = {
  store: "store.",
  kube: "kube.",
  live: "live.",
  vulnDetail: "vulnerability.",
  uninstall: "uninstall.",
  authority: "authority.",
};

function labelOfRead(id: string): string | undefined {
  return CONSOLE_READ_BY_ID.get(id)?.label;
}

const displaySources = new WeakMap<object, object>();
const originals = new WeakMap<object, object>();

/** Keep display observations attached to the same install and source across requests. */
export function displayReadOwner<T extends object>(source: T): T {
  return (originals.get(source) as T | undefined) ?? source;
}

function displaySource<T extends object>(target: T, group: string): T {
  const held = displaySources.get(target);
  if (held !== undefined) return held as T;
  const wrapped = new Map<
    string,
    {
      readonly read: (...args: unknown[]) => unknown;
      readonly observe: (...args: unknown[]) => unknown;
    }
  >();

  const proxy: T = new Proxy(target, {
    get(source, key) {
      const value: unknown = Reflect.get(source, key, source);
      if (typeof key !== "string") return value;
      const child =
        group === "" ? CHILD_READ_GROUPS[key] : group === "store." && key === "state" ? "state." : undefined;
      if (child !== undefined && typeof value === "object" && value !== null) return displaySource(value, child);
      const id = group + key;
      const label = labelOfRead(id);
      if (typeof value !== "function" || label === undefined) {
        // Class methods need their own receiver, including methods called from a display handler with no read label.
        if (group === "" || typeof value !== "function") return value;
        return value.bind(source);
      }
      const read = value as (...args: unknown[]) => unknown;
      const saved = wrapped.get(key);
      if (saved?.read === read) return saved.observe;
      const observe = (...args: unknown[]): unknown => {
        const failures = pending.getStore();
        const failed = (error: unknown): never => {
          // The current board decoder can recover this record in its display schema.
          if (id !== "store.dashboard" || !isStateError(error, "STATE_OBJECT_INVALID"))
            failures?.failures.set(id, readCauseOf(error));
          throw error;
        };
        try {
          // A GET renders the board in the page, its checks and the rail. Keep a rejection too,
          // so an immediate retry cannot turn a failed read into a green chip on the same page.
          if (failures && id === "store.dashboard") {
            failures.board ??= Promise.resolve()
              .then(() => Reflect.apply(read, proxy, args))
              .catch(failed);
            return failures.board;
          }
          const result = Reflect.apply(read, group === "store." ? proxy : source, args);
          return result instanceof Promise ? result.catch(failed) : result;
        } catch (error) {
          return failed(error);
        }
      };
      wrapped.set(key, { read, observe });
      return observe;
    },
  });
  displaySources.set(target, proxy);
  originals.set(proxy, target);
  return proxy;
}

/** Observe presentation reads after the viewer door on each request; shell pages render any unshown failures. */
export function withDisplayReads<T>(
  deps: ConsoleDeps,
  method: string,
  _path: string,
  render: (deps: ConsoleDeps) => Promise<T>,
): Promise<T> {
  // Writes share only failure reporting. Never proxy their reads or memoize them.
  return pending.run({ failures: new Map(), shown: new Set() }, () =>
    render(method === "GET" ? displaySource(deps, "") : deps),
  );
}

/** A display observation of the signed ledger. Never proxy or cache the fold that authorizes a write. */
export async function readFold(ctx: RequestContext) {
  const authority = ctx.deps.authority;
  if (authority === undefined) return null;
  try {
    const state = await authority.fold();
    if (state.degraded !== null && ctx.req.method === "POST") return null;
    return state;
  } catch (error) {
    noteDisplayReadFailure("ledger", error);
    return null;
  }
}

export function readerDelayFailure(subject: string) {
  const failures = pending.getStore()?.failures;
  const cause =
    failures?.get("laneLastCycle") ?? failures?.get("laneReceipts") ?? failures?.get("laneHealth") ?? "incomplete";
  return readFailures.readerDelay(cause, subject);
}

/** Record a failed display decode after its compatible record reader has had a chance to recover it. */
export function noteDisplayReadFailure(read: string, error: unknown): void {
  noteDisplayReadCause(read, readCauseOf(error));
}
export function noteDisplayReadCause(read: string, cause: import("./words/read-failures.js").ReadCause) {
  if (labelOfRead(read) !== undefined) pending.getStore()?.failures.set(read, cause);
}

export function takeDisplayReadFailure(
  read: string,
  detail?: (cause: import("./words/read-failures.js").ReadCause) => import("./words/read-failures.js").FailureCopy,
) {
  const observation = pending.getStore();
  if (labelOfRead(read) === undefined || observation === undefined) return undefined;
  const cause = observation.failures.get(read);
  if (cause === undefined) return undefined;
  observation.shown.add(read);
  return detail === undefined ? readFailureSentence(read, cause) : detail(cause);
}

export function displayReadFailureShown(read: string): boolean {
  return labelOfRead(read) !== undefined && pending.getStore()?.shown.has(read) === true;
}

const READ_GAP = /\b(?:could not be read|unavailable|cannot tell)\b/i;

// A returned null or a partial snapshot may have no exception for the failure banner.
// Associate each short state with its explanation, once per source on the page.
function readGuidance(body: string): string {
  const start = body.indexOf("<main");
  const end = body.indexOf("</main>", start);
  if (start < 0 || end < 0) return body;
  const main = body.slice(start, end);
  if (!READ_GAP.test(main)) return body;
  const help = new Map<string, string>();
  const annotated = main.replace(
    /<(?:script|style|textarea)\b[^>]*>[\s\S]*?<\/(?:script|style|textarea)>|<pre\b[^>]*>[\s\S]*?<\/pre>|<([a-z][a-z0-9-]*)\b([^>]*)>([^<]+)/gi,
    (whole: string, tag: string, attrs: string, words: string) => {
      if (!tag || !READ_GAP.test(words) || /^(?:option|code|time|input|textarea|script|style|pre)$/i.test(tag))
        return whole;
      if (tag === "span" && words.trim() === STATUS_WORDS.unknown) return whole;
      const [source, reason] = readAdvice(words);
      const id = `read-guidance-${source}`;
      help.set(id, reason);
      if (!/^(?:p|li|dd|td)$/i.test(tag) || /aria-describedby=/.test(attrs)) return whole;
      return `<${tag}${attrs} aria-describedby="${id}">${words}`;
    },
  );
  if (!help.size) return body;
  const lines = [...help].map(([id, reason]) => `<p id="${id}">${escHtml(reason)}</p>`).join("");
  const guide = `<details class="fold" data-read-guidance><summary>Why information is missing and what to check</summary>${lines}</details>`;
  const heading = '<details class="glossary"><summary>Help</summary>';
  const tail = body.slice(end);
  if (tail.includes(heading)) {
    return (
      body.slice(0, start) +
      annotated +
      tail.replace(
        heading,
        () =>
          `${heading}<section data-read-guidance><h2>Why information is missing and what to check</h2>${lines}</section>`,
      )
    );
  }
  return body.slice(0, start) + annotated + guide + tail;
}

export function showDisplayReadFailures(content: string, path: string): string {
  const body = readGuidance(content);
  const observation = pending.getStore();
  if (observation === undefined) return body;
  const uninstall = path === "/uninstall" || path.startsWith("/uninstall/");
  const defendWaiting =
    / data-defend-state="(?:deploying|not_deployed)"| data-defend-canonical-state="licensed_not_deployed"/.test(body);
  const firstScanWaiting = /class="pill health health-waiting"/.test(body);
  const rolloutRead = (id: string) =>
    !uninstall && defendWaiting && (id === "deploymentEvidence" || id === "defendHolds");
  const failures = [...observation.failures]
    .filter(([id, cause]) => {
      if (observation.shown.has(id)) return false;
      return (
        cause !== "missing" ||
        !(id === "advisoryStatus" || rolloutRead(id) || (id === "store.dashboard" && firstScanWaiting))
      );
    })
    .sort(([a], [b]) => a.localeCompare(b));
  if (failures.length === 0) return body;
  const tone = failures.every(([id, cause]) => cause === "denied" && rolloutRead(id)) ? "info" : "warn";
  const lines = failures
    .map(([id, cause]) => {
      const sentence =
        cause === "denied" && rolloutRead(id)
          ? readFailures.duringDefendRollout(labelOfRead(id) ?? id)
          : readFailureSentence(id, cause);
      return `<li data-read-source="${escHtml(id)}" data-read-cause="${escHtml(cause)}">${escHtml(sentence)}</li>`;
    })
    .join("");
  const retry = `<a href="${escHtml(path)}">Retry this page</a>`;
  return body.replace(
    /<main id="main"[^>]*>/,
    (main) =>
      `${main}<aside class="banner notice notice-${tone}${tone === "warn" ? " warn" : ""}" data-notice="${tone}" role="status" aria-label="Read failures"><ul>${lines}</ul><p>${retry}</p></aside>`,
  );
}
