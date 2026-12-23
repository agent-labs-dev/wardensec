import { describe, expect, it } from "vitest";
import { foldWith } from "../__fixtures__/fold.js";
import { effectiveState } from "../effective.js";
import { ADVISORIES_FETCH, SBOM_EXPORT } from "./advisories.js";
import { DERIVERS, GATE_DRIFT_PARAMS } from "./index.js";

// the hub's AdvisoriesFetch from intel.advisories.fetch; the hub's schedule follows.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const REC = "d".repeat(64);
const fetchOf = (value: unknown, expires_ms?: number) =>
  foldWith([
    {
      key: "intel.advisories.fetch",
      value: value as never,
      by: REC,
      ...(expires_ms === undefined ? {} : { expires_ms }),
    },
  ]);
const param = (fold: ReturnType<typeof foldWith>) =>
  effectiveState(fold, NOW, {}, [ADVISORIES_FETCH]).params.find((p) => p.name === "AdvisoriesFetch");

describe("the advisory fetch cadence", () => {
  it("is live by the release's default, with the row as its source", () => {
    expect(param(foldWith())).toEqual({
      stack: "hub",
      name: "AdvisoriesFetch",
      value: "live",
      rows: ["intel.advisories.fetch"],
    });
  });

  it("follows a signed mode, and returns to live when a time-boxed slower mode lapses", () => {
    expect(param(fetchOf("daily"))?.value).toBe("daily");
    expect(param(fetchOf("on_request"))?.value).toBe("on_request");
    expect(param(fetchOf("hourly", NOW))?.value).toBe("live");
  });

  it("is one of the gate's derivers, and a drift on it is counted under its own name", () => {
    expect(DERIVERS).toContain(ADVISORIES_FETCH);
    expect(GATE_DRIFT_PARAMS).toContain("hub.AdvisoriesFetch");
  });
});

// the optional SBOM export, off by the release's default.
describe("the SBOM export parameters", () => {
  const sbom = (rows: { key: string; value: unknown }[]) =>
    effectiveState(foldWith(rows.map((r) => ({ key: r.key, value: r.value as never, by: REC }))), NOW, {}, [
      SBOM_EXPORT,
    ]).params.map((p) => `${p.stack}.${p.name}=${p.value}`);

  it("is off by default, and names no account", () => {
    expect(sbom([])).toEqual(["hub.SbomExport=no", "hub.SbomAdminAccount=", "org.SbomExportAccount="]);
  });

  it("turns on in the hub, and names the member that administers Inspector to the hub and the organization stack", () => {
    expect(sbom([{ key: "intel.advisories.sbom_export", value: true }])).toEqual([
      "hub.SbomExport=yes",
      "hub.SbomAdminAccount=",
      "org.SbomExportAccount=",
    ]);
    expect(
      sbom([
        { key: "intel.advisories.sbom_export", value: true },
        { key: "intel.advisories.sbom_admin_account", value: "210987654321" },
      ]),
    ).toEqual(["hub.SbomExport=yes", "hub.SbomAdminAccount=210987654321", "org.SbomExportAccount=210987654321"]);
    // Off names no account, whatever the row holds: no role is made anywhere.
    expect(sbom([{ key: "intel.advisories.sbom_admin_account", value: "210987654321" }])).toEqual([
      "hub.SbomExport=no",
      "hub.SbomAdminAccount=",
      "org.SbomExportAccount=",
    ]);
    expect(GATE_DRIFT_PARAMS).toEqual(expect.arrayContaining(["hub.SbomExport", "org.SbomExportAccount"]));
  });
});
