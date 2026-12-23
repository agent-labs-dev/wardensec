import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../../src/chart/render.js";
import { CLUSTER_DEPENDENCIES, CLUSTER_OBJECT_ROWS, WORKLOAD_ROWS, whereItLives } from "../../src/footprint/where.js";
import { STACK_EXECUTION } from "../../src/footprint/who-can-change.js";
import { REGION_PRICE_RULE } from "../../src/model/capabilities.js";
import { RELEASE_FILES_V2 } from "../../src/release/files.js";
import { bindCatalogue, CatalogueFile } from "../../src/setup/catalogue.js";
import { catalogueFor } from "../../src/setup/hosting-view.js";
import { installPrices } from "../../src/setup/walk.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { buildCatalogue } from "../acts/index.js";
import { QUOTE_PLACE } from "../acts/pricing.js";
import { ROOT } from "../plan.js";
import { generateStackExecution } from "../stack-execution.js";
import { buildWhereItLives } from "./build.js";
import { WHERE_FILE, whereItLivesBytes, whereItLivesFile, writeWhereItLives } from "./where-it-lives.js";

// (reads it): the release file where-it-lives.json is the page's static data, byte for byte the same on every build,
// with setup's own estimate beside it, and never the live row.

const dir = makeTempDir("warden-where-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("where-it-lives.json", () => {
  it("equals the static data Install and the CLI draw", () => {
    const written = JSON.parse(writeWhereItLives(dir).toString("utf8"));
    expect(JSON.parse(readFileSync(join(dir, WHERE_FILE), "utf8"))).toEqual(written);
    expect(JSON.stringify(written.where)).not.toContain("Wardensec-Agent-Invoke");
    expect(written.where).toEqual(JSON.parse(JSON.stringify(whereItLives())));
    expect(written.where.cluster_objects).toEqual(CLUSTER_OBJECT_ROWS);
    expect(written.where.cluster_dependencies).toEqual(CLUSTER_DEPENDENCIES);
    const podIdentity = written.where.cluster_objects.find(
      (o: { kind: string; names: string[]; what: string }) =>
        o.kind === "EKS add-on" && o.names.includes("eks-pod-identity-agent"),
    );
    expect(podIdentity?.what).toContain("added only if the cluster has none");
    const gate = written.where.cluster_objects.find(
      (o: { kind: string; names: string[]; what: string }) =>
        o.kind === "ClusterRole" && o.names.includes("wardensec-gate"),
    );
    expect(gate?.what).toContain("cluster-wide get on services and discovery.k8s.io endpointslices named kubernetes");
    expect(written.where.cluster_dependencies.join("\n")).toContain("External Secrets controller (ESO)");
    expect(written.where.cluster_dependencies.join("\n")).not.toContain("External Secrets Operator");
    expect(written.where.cluster_dependencies.join("\n")).not.toContain("Pod Identity");
    // Under load this took 11.8 s. It builds the complete release footprint and compares it with the live code's data.
  }, 40_000);

  it("names the unused-access analyzer in the published footprint", () => {
    const hub = whereItLivesFile().where.stacks.find((s) => s.stack === "wardensec-hub");
    expect(hub?.what).toContain("wardensec-unused-access");
  });

  it("publishes the execution roles and recovery from the template inventory", () => {
    expect(STACK_EXECUTION).toEqual(generateStackExecution());
    const ecs = whereItLivesFile("ecs").where;
    const eks = whereItLivesFile().where;
    expect(new Set([...eks.stacks, ...ecs.stacks].map((row) => row.template))).toEqual(
      new Set(generateStackExecution().stacks.map((row) => row.template)),
    );
    const regular = ecs.stacks.filter((row) => row.place !== "member" && row.execution === "Wardensec-Deploy");
    expect(regular.map((row) => row.stack).sort()).toEqual([
      "wardensec-address",
      "wardensec-defend",
      "wardensec-ecs",
      "wardensec-edge",
      "wardensec-gate",
      "wardensec-hub",
      "wardensec-hub-global",
      "wardensec-release",
    ]);
    const policies = ecs.stacks.find((row) => row.stack === "wardensec-base-deploy");
    expect(policies).toMatchObject({
      template: "wardensec-base-deploy-ecs.yaml",
      execution: "The administrator's CloudFormation session",
    });
  });

  it("is the same bytes on every build", () => {
    expect(whereItLivesBytes().equals(whereItLivesBytes())).toBe(true);
  });

  it("publishes the regional pricing rule before the install Region is known", () => {
    const { v, cost } = whereItLivesFile();
    expect(v).toBe(4);
    expect(cost.basis).toBe(REGION_PRICE_RULE);
    expect(cost.example.region).toBe(QUOTE_PLACE.region);
    expect(cost.example.basis).toContain("new DNS zone");
    const bound = bindCatalogue(
      CatalogueFile.parse(buildCatalogue({ release: "unreleased", root: ROOT })),
      QUOTE_PLACE,
    );
    if (!bound.ok) throw new Error(bound.lines.join("\n"));
    for (const hosting of ["eks", "ecs"] as const) {
      const prices = installPrices(
        catalogueFor(bound.catalogue, hosting, "elsewhere", hosting === "eks", QUOTE_PLACE.region),
      );
      expect(cost.example[hosting]).toEqual({ watch: prices.watch, with_defend: prices.withDefend });
      expect(prices.watch).toBeGreaterThan(0);
      expect(prices.withDefend).toBeGreaterThan(prices.watch);
    }
    const text = whereItLivesBytes().toString("utf8");
    expect(text).not.toMatch(/arn:aws/);
    expect(text).not.toMatch(/[0-9]{12}/);
    expect(Object.keys(whereItLivesFile()).sort()).toEqual(["cost", "v", "where"]);
  });

  it("reports each chart schedule's daily pod count in the install footprint", () => {
    const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
    const jobs = renderChart(chart, chartValues(chart)).objects.filter((o) => o.kind === "CronJob");
    expect(jobs).toHaveLength(1);
    for (const job of jobs) {
      const { name } = job.metadata as { name: string };
      const { schedule } = job.spec as { schedule: string };
      const minutes = schedule.startsWith("*/") ? Number(schedule.split(" ")[0]?.slice(2)) : 1;
      const pods = (1440 / minutes).toLocaleString("en-US");
      expect(WORKLOAD_ROWS.find((row) => row.name === name)?.what).toContain(`${pods} pods per day`);
    }
  });

  it("is a release file the build writes", () => {
    expect(RELEASE_FILES_V2).toContain(WHERE_FILE);
    const f = buildWhereItLives(dir);
    expect(f.name).toBe(WHERE_FILE);
    expect(readFileSync(join(dir, WHERE_FILE)).equals(whereItLivesBytes())).toBe(true);
  });
});
