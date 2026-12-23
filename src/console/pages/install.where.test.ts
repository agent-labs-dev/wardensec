import { describe, expect, it } from "vitest";
import { IDENTITY_ROWS } from "../../footprint/identities.js";
import {
  CLUSTER_DEPENDENCIES,
  CLUSTER_OBJECT_ROWS,
  PLACE_WORDS,
  STACK_ROWS,
  WORKLOAD_ROWS,
} from "../../footprint/where.js";
import { DEPLOY_WINDOW_ORG_WORDS, DEPLOY_WINDOW_PARTS, WHO_CAN_CHANGE_WORDS } from "../../footprint/who-can-change.js";
import { escHtml } from "../../render/escape.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { FIRST_CSS } from "../css-first.js";
import { dumpViolations, screenText } from "../words/plain.js";
import { whereHtml, whoCanChangeHtml } from "./install.js";

// Install › Where it lives draws the generated tables (every stack, every workload, every identity) and the live "Who
// can change Warden" row. No estate text reaches the page but principal names, each escaped; a read that failed or
// never ran says so and never reads as "nobody".

const ADMIN = "arn:aws:iam::111122223333:user/admin";
const POWER = "arn:aws:iam::111122223333:user/power-user";
const where = (body: string) => body.slice(body.indexOf('id="where"'), body.indexOf('id="version"'));

describe("Install › Where it lives", () => {
  it("keeps the installer’s full access disclosure behind its cell’s Show all control", async () => {
    const h = await consoleHarness();
    const body = (await h.get(VIEWER, "/install/pieces")).body;
    const read = body.match(/data-identity="Wardensec-Installer"[\s\S]*?<td data-label="Read">([\s\S]*?)<\/td>/)?.[1];
    expect(read).toMatch(/^<details class="cell-more"><summary>.*<\/summary>/s);
    expect(read?.match(/<span class="pv">(.*?)<\/span>/)?.[1]?.length).toBeLessThan(200);
    expect(read).toContain(
      `<span class="cell-full">${escHtml(IDENTITY_ROWS.find((r) => r.names.includes("Wardensec-Installer"))?.read ?? "")}</span>`,
    );
  });
  it("renders every stack, workload and identity row, for an approver and a viewer, with no raw dump", async () => {
    const h = await consoleHarness();
    for (const who of [ALICE, VIEWER]) {
      const body = (await h.get(who, "/install")).body;
      const w = where(body);
      for (const s of STACK_ROWS) expect(w, s.stack).toContain(`data-stack="${s.stack}"`);
      // No inventory has read the cluster's workloads: the release's catalogue never stands in for a deployed one.
      for (const k of WORKLOAD_ROWS) expect(w, k.name).not.toContain(`data-workload="${k.name}"`);
      expect(w).toContain("data-workloads-unread");
      expect(w).not.toMatch(/<details class="where-place" open>/);
      for (const o of CLUSTER_OBJECT_ROWS) {
        expect(w, o.names.join(",")).toContain(`data-cluster-object="${o.kind}:${o.names.join(",")}"`);
      }
      for (const line of CLUSTER_DEPENDENCIES) expect(w, line).toContain(escHtml(line));
      for (const i of IDENTITY_ROWS) expect(w, i.names[0]).toContain(`data-identity="${i.names[0]}"`);
      // No Witness row or role.
      expect(w).not.toContain("Witness");
      expect(dumpViolations(body), who).toEqual([]);
    }
  });

  it("omits the unavailable invoke role from the installed footprint", async () => {
    const h = await consoleHarness();
    h.deps.config.installedScanner = true;
    const body = screenText(where((await h.get(VIEWER, "/install")).body));
    expect(body).not.toContain("Wardensec-Agent-Invoke");
    expect(body).not.toContain("the rules and the agents");
  });

  it("names who can change Warden from the stored read, the PowerUserAccess user among them", async () => {
    const h = await consoleHarness();
    h.deps.whoCanChange = () =>
      Promise.resolve({
        principals: [
          { arn: ADMIN, kinds: ["administrator", "stacks"] },
          { arn: POWER, kinds: ["stacks", "functions"] },
          { arn: "arn:aws:iam::111122223333:role/stackset-operator", kinds: ["stacksets"] },
        ],
        unread: ["arn:aws:iam::111122223333:role/<b>odd</b>"],
      });
    const w = where((await h.get(VIEWER, "/install")).body);
    expect(w).toContain(`<code>${ADMIN}</code>`);
    // The deploy window in one short paragraph, its parts in a fold, each said once on the page.
    const text = screenText(w);
    expect(w).toContain(
      `<p data-deploy-window>${escHtml(DEPLOY_WINDOW_PARTS.lead)} ${escHtml(DEPLOY_WINDOW_PARTS.short)}</p><details class="deploy-window">`,
    );
    for (const part of [DEPLOY_WINDOW_PARTS.opens, DEPLOY_WINDOW_PARTS.closes, DEPLOY_WINDOW_PARTS.left]) {
      expect(text.split(part).length - 1, part.slice(0, 40)).toBe(1);
    }
    for (const action of ["stop", "start", "remove"]) expect(w.split(`>warden edge ${action}</code>`)).toHaveLength(2);
    expect(text).toContain(DEPLOY_WINDOW_ORG_WORDS.split("runs ")[0]?.trim());
    expect(w).toContain(`org --to &quot;\${WARDEN_RELEASE:?Set WARDEN_RELEASE}&quot; --admin-door</code>`);
    expect(w).toContain("warden version --trust</code>");
    const trust = w
      .match(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g)
      ?.filter((block) => block.includes(">warden version --trust</code>"));
    expect(trust).toHaveLength(1);
    expect(trust?.[0]).toContain("Runs on your machine with local files. No AWS permissions needed.");
    expect(trust?.[0]).not.toMatch(/Danger|wardensec-auditor|administrator|· wardensec/);
    expect(text).not.toContain(WHO_CAN_CHANGE_WORDS.window);
    expect(w).toContain(`principals allowed to update stacks named wardensec-*: <code>${POWER}</code>`);
    expect(w).toContain(
      "principals allowed to drive Warden&#39;s StackSets, or to change, pass or assume its StackSets administration role: <code>arn:aws:iam::111122223333:role/stackset-operator</code>",
    );
    expect(w).toContain("&lt;b&gt;odd&lt;/b&gt;");
    expect(w).not.toContain("<b>odd</b>");
  });

  it("says not read when the read is absent, throws or is not its shape, never nobody", async () => {
    expect(whoCanChangeHtml(null)).toContain('data-who-can-change="unread"');
    const h = await consoleHarness();
    for (const read of [
      () => Promise.reject(new Error("gone")),
      () => Promise.resolve({ principals: [{ arn: "x", kinds: ["owner"] }], unread: [] }),
    ]) {
      h.deps.whoCanChange = read;
      const w = where((await h.get(VIEWER, "/install")).body);
      expect(w).toContain('data-who-can-change="unread"');
      expect(w).not.toContain("the account&#39;s root user</li>");
    }
  });

  it("says plainly that nothing lists them where this install has no read of who can change it, and promises none", async () => {
    const h = await consoleHarness();
    h.deps.whoCanChange = undefined;
    const body = (await h.get(VIEWER, "/install")).body;
    const w = where(body);
    expect(w).toContain('data-who-can-change="none"');
    expect(screenText(w)).toContain(WHO_CAN_CHANGE_WORDS.not_made);
    expect(screenText(body)).not.toContain("next full scheduled check reads it");
    expect(screenText(body)).not.toContain("lists them by name below");
  });

  it("shows cluster-wide objects and cluster dependencies for EKS and omits them on ECS", () => {
    const eks = whereHtml(null);
    expect(eks).toContain("data-cluster-objects");
    expect(eks).toContain("data-cluster-dependencies");
    const objectsFold = eks.slice(eks.indexOf("data-cluster-objects"), eks.indexOf("data-cluster-dependencies"));
    const depsStart = eks.indexOf("data-cluster-dependencies");
    const depsEnd = eks.indexOf(`<h3>${PLACE_WORDS.member}</h3>`, depsStart);
    expect(depsEnd).toBeGreaterThan(depsStart);
    const depsFold = eks.slice(depsStart, depsEnd);
    expect(objectsFold).toContain("eks-pod-identity-agent");
    expect(objectsFold).toContain("added only if the cluster has none");
    expect(objectsFold).toContain("cluster-wide get on services and discovery.k8s.io endpointslices named kubernetes");
    expect(depsFold).toContain("External Secrets controller (ESO)");
    expect(depsFold).not.toContain("External Secrets Operator");
    expect(depsFold).not.toContain("Pod Identity");
    const ecs = whereHtml(null, true, new Set(["ecs"]), "us-east-1", true, "ecs");
    expect(ecs).not.toContain("data-cluster-objects");
    expect(ecs).not.toContain("data-cluster-dependencies");
  });

  it("carries no estate text beyond principal names: the static tables are the release's words alone", () => {
    const text = screenText(whereHtml(null));
    expect(text).not.toMatch(/[0-9]{12}/);
    expect(text).not.toMatch(/arn:aws/);
  });
});

describe("Install › Where it lives › the identities table", () => {
  it("gives every column its own header, laid out as wide as the rows it heads", () => {
    const html = whereHtml(null);
    const table = /<table class="identities[^"]*">([\s\S]*?)<\/table>/.exec(html)?.[1] ?? "";
    const cells = (row: string) => (row.match(/<t[hd][ >]/g) ?? []).length;
    const head = /<thead>([\s\S]*?)<\/thead>/.exec(table)?.[1] ?? "";
    const rows = [...table.matchAll(/<tbody>[\s\S]*?<\/tbody>/g)].flatMap(
      (m) => m[0].match(/<tr[ >][\s\S]*?<\/tr>/g) ?? [],
    );
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(cells(row)).toBe(cells(head));
    // The rows are grids as wide as the table; a header group left as a table shrinks to its words and its columns
    // drift left of the ones below.
    expect(FIRST_CSS).toMatch(
      /table\.identities,table\.identities thead,table\.identities tbody\{display:block;width:100%\}/,
    );
  });
});
