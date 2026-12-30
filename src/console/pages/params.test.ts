import { expect, it } from "vitest";
import { ECS, FIRST_SCAN, localConsole } from "../../../tools/console-local.js";

it.each([ECS, FIRST_SCAN])(
  "labels finding exports beside their template names on %s",
  async (scenario) => {
    const server = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario });
    const page = await server.serve({
      method: "GET",
      url: "/install/reference/parameters",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    expect(page.status).toBe(200);
    const highlights = page.body.toString().split("data-param-highlights")[1]?.split("</section>")[0];
    expect(highlights).toContain("400 days");
    expect(highlights).toContain("EventBridge finding export");
    expect(highlights).not.toContain("OwnerEmail");
    expect(page.body.indexOf("data-param-highlights")).toBeLessThan(page.body.indexOf('data-param="'));
    expect(page.body).toMatch(/ASFF finding import\s+<code\b[^>]*>ExportSecurityHub<\/code>/);
    expect(page.body).toMatch(/EventBridge finding export\s+<code\b[^>]*>ExportEventBridge<\/code>/);
  },
  40_000,
);
