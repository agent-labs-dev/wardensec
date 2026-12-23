import { describe, expect, it } from "vitest";
import { GLOBAL_REGION } from "../model/primitives.js";
import {
  bindCatalogue,
  type CatalogueFile,
  type CatalogueIo,
  catalogueSha256,
  loadCatalogue,
  parseCatalogue,
} from "./catalogue.js";

// A catalogue is the words on every act card. It is parsed before it is believed, hashed before it is parsed into
// acts, and bound to this operator's own account and region — never to values a release could have guessed.

const ACCOUNT = "123456789012";

function act(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "A01",
    title: "Your address",
    kind: "stack",
    purpose: "the zone Warden's names live in",
    stack: {
      nameKey: "address",
      templateFile: "wardensec-address.yaml",
      templateSha256: "a".repeat(64),
      region: "session",
      capabilities: ["CAPABILITY_IAM"],
      parameters: [
        { name: "ZoneName", from: "zone" },
        { name: "ReviewedCapabilities", from: "capabilitiesSha256" },
      ],
    },
    needs: [],
    because: [],
    optional: false,
    verifiedBy: "R1",
    disclosure: {
      creates: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", name: "", sentence: "the zone" }],
      modifies: [],
      retains: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", name: "", why: "DeletionPolicy" }],
      changes: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", action: "Add" }],
      cost: [],
      irreversible: [],
      onFailure: ["nothing is left behind"],
      willNot: ["delete anything"],
      actions: [["cloudformation", "CreateChangeSet"]],
      typicalMs: 180_000,
    },
    ...over,
  };
}

function fileOf(acts: Record<string, unknown>[] = [act()]): CatalogueFile {
  const body = { v: 1 as const, release: "v0.4.1", acts } as unknown as Parameters<typeof catalogueSha256>[0];
  return { ...(body as object), sha256: catalogueSha256(body) } as CatalogueFile;
}

const io = (text: string): CatalogueIo => ({ exists: () => true, read: () => text });

describe("the step catalog", () => {
  it("binds the account and the region from the session, and the stack name from the install contract", () => {
    const bound = bindCatalogue(fileOf(), { account: ACCOUNT, region: "eu-central-1" });
    expect(bound.ok).toBe(true);
    if (!bound.ok) return;
    const first = bound.catalogue.acts[0];
    expect(first?.stack?.name).toBe("wardensec-address");
    expect(first?.stack?.account).toBe(ACCOUNT);
    expect(first?.stack?.region).toBe("eu-central-1");
    expect(bound.catalogue.templates.get("A01")).toEqual({ file: "wardensec-address.yaml", sha256: "a".repeat(64) });
  });

  it("sends a global step to the global region and nowhere else", () => {
    const bound = bindCatalogue(
      fileOf([act({ stack: { ...(act().stack as object), nameKey: "hubGlobal", region: "global" } })]),
      { account: ACCOUNT, region: "eu-central-1" },
    );
    expect(bound.ok).toBe(true);
    if (!bound.ok) return;
    expect(bound.catalogue.acts[0]?.stack?.region).toBe(GLOBAL_REGION);
    expect(bound.catalogue.acts[0]?.stack?.name).toBe("wardensec-hub-global");
  });

  it("refuses a catalog that does not hash to the sha256 it carries", () => {
    const file = { ...fileOf(), sha256: "b".repeat(64) } as CatalogueFile;
    const bound = bindCatalogue(file, { account: ACCOUNT, region: "eu-central-1" });
    expect(bound.ok).toBe(false);
    if (bound.ok) return;
    expect(bound.lines.join(" ")).toContain("does not hash to the sha256 it carries");
    expect(bound.lines.join(" ")).toContain("Nothing will be shown and nothing run");
  });

  it("refuses a catalog the release does not record, when the release's hash is known", () => {
    const bound = bindCatalogue(fileOf(), {
      account: ACCOUNT,
      region: "eu-central-1",
      expectSha256: "c".repeat(64),
    });
    expect(bound.ok).toBe(false);
    if (bound.ok) return;
    expect(bound.lines.join(" ")).toContain("is not the one the release records");
  });

  it("is a parse failure and not a bad step summary when the file is malformed", () => {
    expect(parseCatalogue("not json").ok).toBe(false);
    const missing = parseCatalogue(JSON.stringify({ ...fileOf(), acts: [{ id: "A01" }] }));
    expect(missing.ok).toBe(false);
    if (missing.ok) return;
    expect(missing.lines[0]).toContain("is not a step catalog");
  });

  it("refuses a step the engine's own schema would refuse, after binding", () => {
    // A template file the release does not publish never reaches the Act schema: it is refused at the catalogue's own
    // shape, which is where a release that published something else would be caught.
    const bad = parseCatalogue(
      JSON.stringify(fileOf([act({ stack: { ...(act().stack as object), templateFile: "wardensec-spoke.yaml" } })])),
    );
    expect(bad.ok).toBe(false);
  });

  it("refuses when the image carries no catalog at all, and says it is the image", () => {
    const loaded = loadCatalogue(
      "/opt/wardensec/setup/acts.json",
      { account: ACCOUNT, region: "eu-central-1" },
      {
        exists: () => false,
        read: () => {
          throw new Error("ENOENT");
        },
      },
    );
    expect(loaded.ok).toBe(false);
    if (loaded.ok) return;
    expect(loaded.lines.join(" ")).toContain("carries no step catalog");
    expect(loaded.lines.join(" ")).toContain("missing from this image");
  });

  it("reads a whole catalog through the io it was given", () => {
    const loaded = loadCatalogue(
      "acts.json",
      { account: ACCOUNT, region: "eu-central-1" },
      io(JSON.stringify(fileOf())),
    );
    expect(loaded.ok).toBe(true);
  });
});
