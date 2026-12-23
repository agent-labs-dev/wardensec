import type { LoadedConfig } from "../model/config.js";
import type { RunId } from "../model/primitives.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { SinkClient } from "./client.js";
import type { FetchLike } from "./protocol.js";
import { buildSinkDeps, handleSinkRequest, type SinkDeps } from "./server.js";

// The sink, in the scanner's own process.

// A fetch that answers from handleSinkRequest instead of a socket: the client's request bodies and response parsing are
// untouched, and a test that stood a recording fetch in front of the client still can.
export function inProcessSinkFetch(deps: SinkDeps): FetchLike {
  return (url, init) => {
    const path = new URL(String(url)).pathname;
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? init.body : "";
    const signal = (init as { signal?: AbortSignal } | undefined)?.signal;
    const aborted = (): Error => Object.assign(new Error("This operation was aborted"), { name: "AbortError" });
    if (signal?.aborted === true) return Promise.reject(aborted());
    const handled = handleSinkRequest({ method, path, headers: {}, body, authenticated: true }, deps).then((out) => {
      const text = JSON.stringify(out.body);
      return {
        status: out.status,
        ok: out.status >= 200 && out.status < 300,
        text: () => Promise.resolve(text),
        json: () => Promise.resolve(JSON.parse(text) as unknown),
      } as unknown as Awaited<ReturnType<FetchLike>>;
    });
    if (signal === undefined) return handled;
    return new Promise((resolve, reject) => {
      const onAbort = (): void => reject(aborted());
      signal.addEventListener("abort", onAbort, { once: true });
      handled.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
    });
  };
}

// A sink that answers every call with one refusal: what the scanner composes when the sink's own secrets could not be
// assembled (its secrets not mounted, say).
function refusingFetch(detail: string): FetchLike {
  return () => {
    const text = JSON.stringify({ error: "UPSTREAM_FAILURE", detail: detail.slice(0, 200) });
    return Promise.resolve({
      status: 503,
      ok: false,
      text: () => Promise.resolve(text),
      json: () => Promise.resolve(JSON.parse(text) as unknown),
    } as unknown as Awaited<ReturnType<FetchLike>>);
  };
}

export interface LocalSink {
  client: SinkClient;
  // The assembled sink, or null when it could not be assembled; the manifest records its secret fingerprints.
  deps: SinkDeps | null;
}

// The handlers dial nothing: no model router and no Slack bot.
export function localSink(config: LoadedConfig, runId: RunId, log: ObsLog): LocalSink {
  const options = { run_id: runId, readToken: () => "local" };
  let deps: SinkDeps;
  try {
    deps = buildSinkDeps({ config, log });
  } catch (e) {
    const detail = e instanceof Error ? e.message : "sink not assembled";
    log.warn("sink.unassembled", { error: errorInfo(e) });
    return {
      client: new SinkClient({ ...options, url: "http://sink.local", fetch: refusingFetch(detail) }),
      deps: null,
    };
  }
  return { client: new SinkClient({ ...options, url: "http://sink.local", fetch: inProcessSinkFetch(deps) }), deps };
}
