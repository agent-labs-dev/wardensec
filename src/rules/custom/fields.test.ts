import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ruleFieldsFile } from "../../../tools/gen-rule-fields.js";
import { EVIDENCE_KINDS } from "../../model/evidence.js";
import { KIND_SPECS } from "../../normalise/kinds.js";
import { bucket, instance, NOW, role } from "./__fixtures__/estate.js";
import {
  buildFieldTable,
  EVENT_FIELDS,
  FIELD_TABLE,
  FIELDS_SHA256,
  fieldOf,
  fieldsSha256,
  kindInTable,
  ruleFieldsJson,
} from "./fields.js";
import { recordView } from "./read.js";
import { RELATIONS } from "./relations.js";

// the field table is derived from the normaliser's record schemas, closed and typed, and published as rule-fields.json
// whose hash is fields_sha256.

describe("WDC1 field table", () => {
  it("covers every kind the normaliser specifies except the k8s kinds, whose live records are not built from specs", () => {
    for (const kind of EVIDENCE_KINDS) {
      expect(FIELD_TABLE.kinds[kind] !== undefined).toBe(kindInTable(kind));
    }
  });

  it("offers no untrusted, tag, content, policy, digest or open-token field", () => {
    for (const kind of Object.keys(FIELD_TABLE.kinds) as (keyof typeof KIND_SPECS)[]) {
      const names = new Set((FIELD_TABLE.kinds[kind] ?? []).map((f) => f.name));
      for (const spec of KIND_SPECS[kind].fields) {
        const excluded =
          spec.cls === "untrusted" ||
          spec.cls === "tags" ||
          spec.cls === "content" ||
          ((spec.cls === "material" || spec.cls === "volatile") &&
            (spec.spec.t === "policy" || spec.spec.t === "digest" || spec.spec.t === "token"));
        if (excluded && !["account", "region", "id"].includes(spec.path)) expect(names.has(spec.path)).toBe(false);
      }
    }
  });

  it("names no request parameter, user agent or free-form field", () => {
    const all = [...Object.values(FIELD_TABLE.kinds).flat(), ...EVENT_FIELDS];
    for (const f of all) {
      expect(f?.name).not.toMatch(
        /(^|\.)(request|requestParameters|userAgent|user_agent|Description|errorMessage)(\.|$)/,
      );
      expect(f?.read.path).not.toMatch(/(^|\.)(request|userAgent|ua_flags)(\.|$)/);
      expect(f?.type).not.toBe("tags");
    }
  });

  it("types every field, flags attacker text exactly on keyed text, and reads each from its own kind", () => {
    for (const [kind, fields] of Object.entries(FIELD_TABLE.kinds)) {
      for (const f of fields ?? []) {
        expect(f.need).toBe(kind);
        expect(f.attacker_text).toBe(f.type === "keyed_text");
        if (f.type === "enum") expect((f.values?.length ?? 0) > 0 || f.vocab === "region").toBe(true);
      }
    }
    for (const f of EVENT_FIELDS) {
      expect(f.need).toBe("event");
      expect(f.attacker_text).toBe(false);
    }
  });

  it("declares every relation over ref fields the table holds", () => {
    for (const r of RELATIONS) {
      expect(fieldOf(FIELD_TABLE, r.from, r.from_field)?.type).toBe("ref");
      expect(fieldOf(FIELD_TABLE, r.to, r.to_field)?.type).toBe("ref");
    }
  });

  it("publishes rule-fields.json whose sha256 is fields_sha256, and the bytes are deterministic", () => {
    const { bytes, sha256 } = ruleFieldsFile();
    expect(sha256).toBe(FIELDS_SHA256);
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(FIELDS_SHA256);
    expect(ruleFieldsJson(buildFieldTable()).equals(bytes)).toBe(true);
    expect(JSON.parse(bytes.toString("utf8")).v).toBe(1);
  });

  it("moves the hash when a normaliser field changes", () => {
    const spec = KIND_SPECS["s3.bucket"];
    const renamed = {
      ...KIND_SPECS,
      "s3.bucket": {
        ...spec,
        fields: spec.fields.map((f) => (f.path === "Versioning.Status" ? { ...f, path: "Versioning.State" } : f)),
      },
    };
    expect(fieldsSha256(buildFieldTable(renamed))).not.toBe(FIELDS_SHA256);
  });

  it("reads plain, keyed and list fields off real normalised records", () => {
    const i = recordView(instance(1, { tokens: "optional", profile: 2, sgs: [3] }), NOW);
    const field = (k: "ec2.instance" | "iam.role" | "s3.bucket", n: string) => {
      const f = fieldOf(FIELD_TABLE, k, n);
      if (f === undefined) throw new Error(n);
      return f;
    };
    expect(i.values(field("ec2.instance", "MetadataOptions.HttpTokens"))).toEqual(["optional"]);
    expect(i.values(field("ec2.instance", "account"))).toEqual(["123456789012"]);
    expect(i.values(field("ec2.instance", "SecurityGroups[].GroupId"))?.[0]).toMatchObject({ h: expect.any(String) });
    expect(i.values(field("ec2.instance", "IamInstanceProfile.Arn"))?.[0]).toMatchObject({ h: expect.any(String) });
    expect(i.values(field("ec2.instance", "LaunchTime"))).toEqual([294]);
    expect(i.values(field("ec2.instance", "PublicIpAddress"))).toBeUndefined();
    const r = recordView(role(1, { name: "deployer" }), NOW);
    expect(r.values(field("iam.role", "RoleClass"))).toEqual(["customer"]);
    const b = recordView(bucket(1, { versioning: "Suspended" }), NOW);
    expect(b.values(field("s3.bucket", "Versioning.Status"))).toEqual(["Suspended"]);
  });
});
