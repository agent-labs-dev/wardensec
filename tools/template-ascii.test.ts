import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { referenceArena } from "../src/proof/reference.js";
import { isTemplate, RELEASE_FILES_V2, WITNESS_FILES } from "../src/release/files.js";
import { headGateClient, nonAsciiParams } from "../src/setup/gate-client.js";
import {
  BOUNDARY_FILES,
  boundaryInput,
  generateBoundary,
  MEMBER_FILE,
  ORG_FILE,
  renderInto,
  withMemberBody,
} from "./gen-boundary.js";
import { dashboardYaml } from "./gen-dashboard.js";
import { generatedBlock } from "./gen-defend-spoke.js";
import { templateShape } from "./release/assemble.js";
import { moduleFile } from "./release/proof.js";
import { shippedTemplate } from "./release/shipped.js";
import { asciiTemplate, releaseTemplates, TreeError } from "./release/tree.js";

// CloudFormation stores a template it reads with every character outside ASCII replaced by "?", so the gate's hash of
// what CloudFormation holds never matches the release's and every stack act is refused as foreign. Every template,
// every generator's output and every value handed to CloudFormation beside them is ASCII.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string) => readFileSync(join(ROOT, rel));

const outsideAscii = (b: Uint8Array): number[] => {
  const lines: number[] = [];
  let line = 1;
  for (const byte of b) {
    if (byte === 0x0a) line++;
    else if (byte > 0x7f && lines.at(-1) !== line) lines.push(line);
  }
  return lines;
};

const dirFiles = (dir: string, ext: string) =>
  readdirSync(join(ROOT, dir))
    .filter((f) => f.endsWith(ext))
    .map((f) => `${dir}/${f}`);

describe("templates are ASCII byte for byte", () => {
  it("holds every template and policy document in the checkout to ASCII", () => {
    const files = [
      ...dirFiles("infra/cloudformation", ".yaml"),
      ...dirFiles("infra/org", ".json"),
      "data/iam/documents.json",
    ];
    expect(files.length).toBeGreaterThan(20);
    const bad = files.flatMap((f) => outsideAscii(read(f)).map((l) => `${f}:${l}`));
    expect(bad).toEqual([]);
  });

  it("holds every template the release carries, as it ships, to ASCII", () => {
    const listed = RELEASE_FILES_V2.filter(isTemplate).filter((f) => !(WITNESS_FILES as readonly string[]).includes(f));
    expect(releaseTemplates()).toEqual(listed);
    expect(listed.length).toBeGreaterThan(10);
    const bad = listed.flatMap((f) =>
      outsideAscii(shippedTemplate(read(`infra/cloudformation/${f}`))).map((l) => `${f}:${l}`),
    );
    expect(bad).toEqual([]);
  });

  it("holds every generator's output to ASCII", () => {
    const b = generateBoundary(boundaryInput(ROOT));
    const rendered = BOUNDARY_FILES.map((f) => [f, renderInto(read(f).toString("utf8"), b, f)] as const);
    const member = renderInto(read(MEMBER_FILE).toString("utf8"), b, MEMBER_FILE);
    const outputs: ReadonlyArray<readonly [string, string]> = [
      ...rendered,
      [ORG_FILE, withMemberBody(read(ORG_FILE).toString("utf8"), member)],
      ["gen-defend-spoke", generatedBlock()],
      ["gen-dashboard", dashboardYaml()],
      ["proof arena", referenceArena().body],
      ["proof module", moduleFile().toString("utf8")],
    ];
    const bad = outputs.flatMap(([name, text]) => outsideAscii(Buffer.from(text, "utf8")).map((l) => `${name}:${l}`));
    expect(bad).toEqual([]);
  });

  it("refuses a template outside ASCII at the release build and at assembly, naming the line", () => {
    const body = Buffer.from('AWSTemplateFormatVersion: "2010-09-09"\nDescription: a — b\nResources: {}\n', "utf8");
    expect(() => asciiTemplate("wardensec-x.yaml", body)).toThrow(TreeError);
    expect(() => asciiTemplate("wardensec-x.yaml", body)).toThrow(/wardensec-x\.yaml: line 2 .*outside ASCII/);
    const ascii = Buffer.from(body.toString("utf8").replace("—", "-"), "utf8");
    expect(asciiTemplate("wardensec-x.yaml", ascii)).toBe(ascii);
    expect(templateShape(body)).toContain('line 2: a character outside ASCII, which CloudFormation keeps as "?"');
    expect(templateShape(ascii)).toEqual([]);
  });
});

describe("parameter values reach CloudFormation as ASCII", () => {
  it("names each value outside ASCII", () => {
    expect(nonAsciiParams({ A: "plain", B: "café", C: "x — y", D: "" })).toEqual(["B", "C"]);
  });

  it("refuses a plan whose value is outside ASCII before the gate is asked", async () => {
    let asked = 0;
    const client = headGateClient(() => {
      asked++;
      return Promise.resolve(null);
    });
    const r = await client.send({
      op: "plan",
      release_sha256: "a".repeat(64),
      index_chain: [],
      stack: "wardensec-edge",
      keeper_params: { ControllerDenyWaiver: "accepted — by the keeper" },
    });
    expect(r).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    expect(r.ok ? "" : r.detail).toMatch(/^ControllerDenyWaiver: .*ASCII/);
    expect(asked).toBe(0);
  });
});
