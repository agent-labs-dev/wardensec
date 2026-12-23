import { describe, expect, it } from "vitest";
import * as protocol from "./protocol.js";

// The digest route is gone with the slack config block that was its only caller, so the wire contract carries no
// digest request, response, body cap or per-run digest cap.
describe("the sink wire contract", () => {
  it("names no digest request, response or cap", () => {
    const names = Object.keys(protocol);
    for (const gone of [
      "DigestRequest",
      "DigestResponse",
      "MAX_DIGEST_BODY_BYTES",
      "MAX_DIGESTS_PER_RUN",
      "MAX_DIGESTS_PER_DAY",
      "THREAD_TIMEOUT_MS",
    ])
      expect(names).not.toContain(gone);
    expect(Object.keys(protocol.ERROR_STATUS)).not.toContain("DIGEST_RUN_CAP");
    expect(Object.keys(protocol.ERROR_STATUS)).not.toContain("DIGEST_DAY_CAP");
  });
});
