import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { CONSOLE, SIGNER } from "./__fixtures__/estate.js";
import { edgeProbe, type HttpsGet, PROBE_TIMEOUT_MS, ProbeError } from "./probe.js";

describe("edgeProbe", () => {
  it("sends a GET to the console or signing address on 443 with the Host it is told, and nothing else", async () => {
    const get = vi.fn<HttpsGet>(() => Promise.resolve({ status: 302, location: "https://example.com/" }));
    const probe = edgeProbe({ hosts: [CONSOLE, SIGNER], get });
    expect(await probe.get(`https://${SIGNER}/sign`)).toEqual({ status: 302, location: "https://example.com/" });
    await probe.get(`https://${CONSOLE}/`, { host: "unknown.invalid" });
    expect(get.mock.calls.map(([o]) => o)).toEqual([
      { hostname: SIGNER, path: "/sign", host: SIGNER, timeoutMs: PROBE_TIMEOUT_MS },
      { hostname: CONSOLE, path: "/", host: "unknown.invalid", timeoutMs: PROBE_TIMEOUT_MS },
    ]);
  });

  it("refuses every other address, scheme, port, credential, query, fragment or Host before a request", async () => {
    const get = vi.fn<HttpsGet>(() => Promise.resolve({ status: 200, location: null }));
    const probe = edgeProbe({ hosts: [CONSOLE, SIGNER], get });
    const refused = [
      [`http://${CONSOLE}/`],
      ["https://example.org/"],
      [`https://${CONSOLE}:8443/`],
      [`https://user:pw@${CONSOLE}/`],
      [`https://${CONSOLE}/?next=/x`],
      [`https://${CONSOLE}/#frag`],
      [`https://${CONSOLE}/a b`],
      ["not a url"],
    ];
    for (const [url] of refused) {
      await expect(probe.get(url ?? ""), url).rejects.toBeInstanceOf(ProbeError);
    }
    await expect(probe.get(`https://${CONSOLE}/`, { host: "evil host" })).rejects.toMatchObject({
      code: "EPROBENOTALLOWED",
    });
    expect(get).not.toHaveBeenCalled();
  });

  it("builds requests that carry no session and follow no redirect", () => {
    const source = readFileSync(new URL("./probe.ts", import.meta.url), "utf8");
    expect(source).toMatch(/agent: false/);
    expect(source).not.toMatch(/followRedirect|maxRedirects|withCredentials/);
    const flat = source.replace(/\s+/g, " ").replace(/,\s*\}/g, " }");
    expect(flat).toContain(
      'headers: { host: opts.host, accept: "text/html", "user-agent": "wardensec-install-probe" }',
    );
  });
});
