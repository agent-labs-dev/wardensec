import { describe, expect, it } from "vitest";
import { ALICE, BOB, consoleHarness, VIEWER } from "./__fixtures__/signing.js";

// Administering Warden through the decision ledger is gone with it. A setting is a signed `policy.change` on
// Settings, and the console holds no secret control. The tests this file held (who may administer, a setting an admin
// signs, a secret an admin asks to set, what an admin action proves) had that path as their subject; they are replaced
// by these, which hold that the path answers 410 to everyone and writes nothing, not even a secret. deleted those 410
// routes, so the addresses now meet no route (404).

describe("administering Warden through the decision ledger, retired", () => {
  it("serves no admin address, for every approver and a viewer, and names no file", async () => {
    const h = await consoleHarness(undefined, { admins: [] });
    for (const path of ["/config/admin/draft", "/config/admin/decide", "/config/admin/secret"]) {
      for (const who of [ALICE, BOB, VIEWER]) {
        const res = await h.post(who, path, { what: "setting", setting_key: "llm.enabled", setting_value: "off" });
        expect(res.status, `${who} ${path}`).toBe(404);
        expect(res.body).not.toContain("operators.yaml");
      }
    }
  });

  it("writes no secret and records nothing, whatever the form carries", async () => {
    const h = await consoleHarness();
    const before = [...h.bucket.objects.keys()].sort();
    const res = await h.post(ALICE, "/config/admin/secret", { secret: "slack_token", value: "xoxb-not-a-token" });
    expect(res.status).toBe(404);
    expect([...h.bucket.objects.keys()].sort()).toEqual(before);
    expect(res.body).not.toContain("xoxb-not-a-token");
  });

  it("sends the old config page to Settings", async () => {
    const h = await consoleHarness();
    const res = await h.get(ALICE, "/decisions/config");
    expect([res.status, res.headers.location]).toEqual([301, "/settings"]);
  });
});
