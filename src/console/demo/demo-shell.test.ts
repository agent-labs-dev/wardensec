import { describe, expect, it } from "vitest";
import { localConsole } from "../../../tools/console-local.js";
import { NOW } from "../__fixtures__/signing.js";
import { decoratePage, demoShellPolish } from "./banner.js";
import { computeDemoIntegrity, DEMO_INTEGRITY_FILE, rewriteBody, verifyDemoIntegrity } from "./site.js";

function stripClosedDetails(html: string): string {
  let out = html;
  for (;;) {
    const next = out.replace(/<details(?![^>]*\bopen\b)[^>]*>[\s\S]*?<\/details>/gi, "");
    if (next === out) return out;
    out = next;
  }
}

function visibleWordCount(html: string): number {
  const main = /<main\b[^>]*>([\s\S]*?)<\/main>/i.exec(html)?.[1] ?? html;
  const visible = stripClosedDetails(main)
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return visible === "" ? 0 : visible.split(" ").length;
}

describe("demo shell polish and byte-level freshness check", () => {
  it("removes always-empty Also names column and raw unset collector JSON in decorated demo pages", () => {
    const findingsSample =
      '<!doctype html><html lang="en"><head><meta charset="utf-8"></head><body><main>' +
      '<div class="list"><div class="list-head" data-titled role="row"><span aria-hidden="true"></span>' +
      '<span role="columnheader">Resource</span><span role="columnheader"></span>' +
      '<span class="c-where" role="columnheader">Where</span><span class="c-res" role="columnheader">Also names</span>' +
      '<span class="c-age" role="columnheader">Age</span></div>' +
      '<a class="row" data-titled><span class="c-where" role="gridcell">shared-services · us-east-1</span>' +
      '<span class="c-res" role="gridcell"></span><span class="c-age" role="gridcell">22d</span></a></div>' +
      "</main></body></html>";
    const polishedFindings = decoratePage(findingsSample, "/findings");
    expect(polishedFindings).not.toContain("Also names");
    expect(polishedFindings).toContain("shared-services · us-east-1");

    // Non-empty Also names column is preserved when rows actually name secondary resources.
    const withAlso = findingsSample.replace(
      '<span class="c-res" role="gridcell"></span>',
      '<span class="c-res" role="gridcell">arn:aws:s3:::bucket</span>',
    );
    expect(demoShellPolish(withAlso)).toContain("Also names");
  });

  it("keeps both installed console and decorated demo pages free of raw collector JSON and within a readable default word budget", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime(),
      board: { total: 40, critical: 4 },
    });
    const get = (url: string) =>
      c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
    for (const url of ["/", "/findings", "/settings", "/install"]) {
      const reply = await get(url);
      expect(reply.status, url).toBe(200);
      const html = typeof reply.body === "string" ? reply.body : Buffer.from(reply.body).toString("utf8");
      // The installed console itself (before demo decoration) must never emit raw unset collector JSON.
      expect(stripClosedDetails(html), `${url} installed raw unset collector JSON`).not.toContain(
        '{"endpoint_sha256":null,"signals":[]}',
      );
      expect(html, `${url} installed literal null collector JSON`).not.toContain('"endpoint_sha256":null');
      if (url === "/settings") {
        expect(html).not.toContain("Written as JSON.");
        expect(html).not.toContain("endpoint_sha256");
        expect(html).toContain('name="key" value="network.org_egress_cidrs"');
      }
      const decorated = decoratePage(html, url);
      const visible = stripClosedDetails(decorated);
      expect(visible, `${url} raw unset collector JSON`).not.toContain('{"endpoint_sha256":null,"signals":[]}');
      if (url === "/findings") {
        // When all rows have empty Also names cells, the column header is removed.
        if (!/<span class="c-res" role="gridcell">(?!<\/span>)/.test(html)) {
          expect(decorated).not.toContain("Also names");
        }
      }
      // Home, Findings, and Settings stay below the 4,000-word wall on default load (Install body belongs to its page unit).
      if (url !== "/install") {
        expect(visibleWordCount(decorated), `${url} visible word count`).toBeLessThan(3500);
      }
    }
  });

  it("fails the demo freshness integrity check immediately when a single byte is hand-edited", () => {
    const files = new Map<string, string | Buffer>([
      [
        "index.html",
        decoratePage('<!doctype html><html lang="en"><head></head><body><main><h1>Home</h1></main></body></html>', "/"),
      ],
      [
        "findings/index.html",
        decoratePage(
          '<!doctype html><html lang="en"><head></head><body><main><h1>Findings</h1></main></body></html>',
          "/findings",
        ),
      ],
    ]);
    const manifest = computeDemoIntegrity(files);
    files.set(DEMO_INTEGRITY_FILE, `${JSON.stringify(manifest, null, 2)}\n`);

    expect(verifyDemoIntegrity(files, manifest)).toEqual({ ok: true, mismatches: [] });

    // Hand-edit a single byte in index.html without regenerating the manifest.
    const edited = new Map(files);
    const orig = edited.get("index.html") as string;
    edited.set("index.html", `${orig} `);
    const check = verifyDemoIntegrity(edited, manifest);
    expect(check.ok).toBe(false);
    expect(check.mismatches).toEqual(["index.html"]);
  });

  it("keeps filtered findings CSV downloads live with the full query encoded once", () => {
    const live = rewriteBody('<a class="control" href="/findings.csv" data-export-csv>Export CSV (120 rows)</a>');
    expect(live.text).toContain('href="/findings.csv"');

    const filtered = rewriteBody(
      '<a class="control" href="/findings.csv?severity=critical&amp;state=NEW" data-export-csv>Export CSV (9 rows)</a>',
    );
    expect(filtered.text).toBe(
      '<a class="control" href="/findings/q/severity_3dcritical_26state_3dNEW/findings.csv" download="findings.csv" data-export-csv>Export CSV (9 rows)</a>',
    );
  });

  it("rewrites a bulk-renewal review page's signer step link into the demo warrant handoff", () => {
    const sample =
      '<ol class="renew-queue" data-renew-queue>' +
      '<li class="card review" data-renew-item="2" data-renew-step="1">' +
      '<a class="button primary" href="/__local/warrant#eyJ2IjoyfQ">Sign item 1 of 3 with passkey</a></li>' +
      '<li class="card review" data-renew-item="3" data-renew-step="2"><p class="muted" data-renew-queued>Queued</p></li>' +
      "</ol>";
    const out = rewriteBody(sample);
    expect(out.handoffs).toHaveLength(1);
    expect(out.handoffs[0]?.kind).toBe("warrant");
    expect(out.text).toContain(`/warrant/#${out.handoffs[0]?.key}`);
    expect(out.text).not.toContain("/__local/warrant");
    expect(out.text).toContain("data-renew-queued");
  });
});
