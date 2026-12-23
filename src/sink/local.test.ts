import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { inProcessSinkFetch, localSink } from "./local.js";
import { SinkError } from "./protocol.js";

// The sink inside the scanner's process: the same handlers the sink Deployment ran, reached through the same client,
// with no socket and no TokenReview between them.
describe("the in-process sink", () => {
  const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as const;
  const NEEDS = { policy: true, secrets: true, namespace: true, models: true } as const;
  const loaded = (o: Parameters<typeof makeEstate>[0] = {}) => loadConfig({ paths: makeEstate(o), needs: NEEDS });
  it("assembles from the run's config and secrets, answers preflight, and records what it loaded", async () => {
    const config = loaded();
    const sink = localSink(config, RUN, silentLog);
    expect(sink.deps).not.toBeNull();
    const pre = await sink.client.preflight();
    // the Slack bot is gone, so the sink pins no workspace or bot and holds no token.
    expect(pre.slack_pinned).toEqual({ team_id: "", bot_id: "" });
    expect(sink.deps?.secret_fingerprints).toEqual({ model_key: null });
  });

  it("honors the client's deadline: an aborted signal rejects the way a socket would, before or during the call", async () => {
    const config = loaded();
    const sink = localSink(config, RUN, silentLog);
    if (sink.deps === null) throw new Error("assembled");
    const fetch = inProcessSinkFetch(sink.deps);
    const already = new AbortController();
    already.abort();
    await expect(
      fetch("http://sink.local/v1/preflight", { method: "GET", headers: {}, signal: already.signal }),
    ).rejects.toMatchObject({ name: "AbortError" });
    const during = new AbortController();
    const pending = fetch("http://sink.local/v1/preflight", { method: "GET", headers: {}, signal: during.signal });
    during.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    // Not aborted, the same call answers.
    const fine = await fetch("http://sink.local/v1/preflight", {
      method: "GET",
      headers: {},
      signal: new AbortController().signal,
    });
    expect(fine.status).toBe(200);
  });

  it("refuses a request that did not come from this process", async () => {
    const config = loaded();
    const sink = localSink(config, RUN, silentLog);
    const { handleSinkRequest } = await import("./server.js");
    if (sink.deps === null) throw new Error("assembled");
    const out = await handleSinkRequest({ method: "GET", path: "/v1/preflight", headers: {}, body: "" }, sink.deps);
    expect(out.status).toBe(401);
  });

  it("stands a refusing client in when the sink cannot be assembled, so the run degrades instead of crashing", async () => {
    // This test's subject changed: the sink loads no secrets, so a missing mount cannot stop it. A config the
    // sink cannot read its walls from still cannot be assembled, and the run still degrades the same way.
    const config = { ...loadConfig({ paths: makeEstate(), needs: NEEDS }), policy: undefined } as unknown as Parameters<
      typeof localSink
    >[0];
    const sink = localSink(config, RUN, silentLog);
    expect(sink.deps).toBeNull();
    await expect(sink.client.preflight()).rejects.toBeInstanceOf(SinkError);
  });
});
