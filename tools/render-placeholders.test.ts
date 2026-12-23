import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  findRenderedPlaceholders,
  listPlaceholders,
  main,
  RenderError,
  renderJson,
  renderText,
} from "./render-placeholders.js";

const values = { P: "aws", REGION: "eu-west-1", VPCE_IDS: ["vpce-0a", "vpce-0b"], NAT_EIP: ["198.51.100.7"] };

describe("renderText", () => {
  it("substitutes scalars and repeats a line per list element", () => {
    const out = renderText("arn:<P>:ec2:<REGION>\nid <VPCE_IDS> here\n", values);
    expect(out).toBe("arn:aws:ec2:eu-west-1\nid vpce-0a here\nid vpce-0b here\n");
  });
  it("is strict by default and lenient on request", () => {
    expect(() => renderText("<UNKNOWN>", values)).toThrow(RenderError);
    expect(renderText("<UNKNOWN>", values, { strict: false })).toBe("<UNKNOWN>");
  });
  it("refuses two list placeholders on one line", () => {
    expect(() => renderText("<VPCE_IDS> <NAT_EIP>", values)).toThrow(/two list-valued/);
  });
});

describe("renderJson", () => {
  it("splices list placeholders into arrays, applying prefix/suffix per element", () => {
    const doc = {
      Condition: {
        StringNotEquals: { "aws:SourceVpce": ["<VPCE_IDS>"] },
        NotIpAddress: { "aws:SourceIp": ["<NAT_EIP>/32"] },
      },
    };
    expect(renderJson(doc, values)).toEqual({
      Condition: {
        StringNotEquals: { "aws:SourceVpce": ["vpce-0a", "vpce-0b"] },
        NotIpAddress: { "aws:SourceIp": ["198.51.100.7/32"] },
      },
    });
  });
  it("refuses a list placeholder outside an array and reports missing names", () => {
    expect(() => renderJson({ a: "<VPCE_IDS>" }, values)).toThrow(/outside an array/);
    try {
      renderJson({ a: "<NOPE>" }, values);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(RenderError);
      expect((e as RenderError).missing).toEqual(["NOPE"]);
    }
  });
});

describe("listPlaceholders / cli", () => {
  it("lists placeholder names once, sorted", () => {
    expect(listPlaceholders("<b> <a> <b> <not a placeholder>")).toEqual(["a", "b"]);
  });
  it("renders files to stdout and fails on missing usage", () => {
    const dir = makeTempDir("warden-render-");
    const vals = join(dir, "v.json");
    const file = join(dir, "x.json");
    writeFileSync(vals, JSON.stringify(values));
    writeFileSync(file, JSON.stringify({ ids: ["<VPCE_IDS>"] }));
    let out = "";
    expect(main(["--values", vals, file], (s) => (out += s))).toBe(0);
    expect(JSON.parse(out)).toEqual({ ids: ["vpce-0a", "vpce-0b"] });
    expect(() => main([], () => undefined)).toThrow(RenderError);
  });
});

describe("findRenderedPlaceholders", () => {
  it("detects rendered undefined, NaN, bare null, [object Object], raw slots, and cut markers", () => {
    expect(findRenderedPlaceholders("<p>Status: undefined</p>").map((h) => h.kind)).toContain("undefined");
    expect(findRenderedPlaceholders("<p>Count: NaN</p>").map((h) => h.kind)).toContain("nan");
    expect(findRenderedPlaceholders("<p>Value: [object Object]</p>").map((h) => h.kind)).toContain("object-object");
    expect(findRenderedPlaceholders("<p>Hello {{slot}}</p>").map((h) => h.kind)).toContain("mustache-slot");
    expect(findRenderedPlaceholders("<p>Marker __UNFILLED_SLOT__</p>").map((h) => h.kind)).toContain("dunder-token");
    expect(findRenderedPlaceholders("<p>Name [cut at 56 characters]</p>").map((h) => h.kind)).toContain("cut-marker");
    expect(findRenderedPlaceholders("<p>so the next run says so: nothing: fix</p>").map((h) => h.kind)).toContain(
      "empty-nothing-slot",
    );
    expect(findRenderedPlaceholders('<button title="undefined">Open</button>').map((h) => h.kind)).toContain(
      "undefined",
    );
    expect(findRenderedPlaceholders("<p>All clear in eu-west-1.</p>")).toEqual([]);
  });
});
