import { createHash } from "node:crypto";
import { CLOUDFORMATION_CHANGE_MEMBERS } from "./cloudformation-change-members.gen.js";

const shape = (value: unknown) =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Readonly<Record<string, unknown>>)
    : {};

const names = /^[A-Za-z][A-Za-z0-9_.:-]{0,255}$/;
const path = /^(?:\/[A-Za-z0-9_~./:{}-]+|[A-Za-z][A-Za-z0-9_./-]*)$/;
const secrets = new Set(["BeforeValue", "AfterValue", "BeforeContext", "AfterContext", "PreviousDeploymentContext"]);

const publicMembers: ReadonlySet<string> = new Set(CLOUDFORMATION_CHANGE_MEMBERS);

export function changeFieldEvidence(keys: readonly string[]) {
  const names: string[] = [];
  const digests: string[] = [];
  for (const key of keys) {
    if (publicMembers.has(key)) names.push(key);
    else digests.push(createHash("sha256").update(key).digest("hex").slice(0, 16));
  }
  return { names, count: digests.length, digests };
}

function fields(value: unknown, keys: readonly string[]) {
  const row = shape(value);
  const result = Object.fromEntries(
    keys.flatMap((key) => {
      const item = row[key];
      return typeof item === "string" && item.length <= 512 && (key === "Path" ? path : names).test(item)
        ? [[key, item]]
        : [];
    }),
  );
  return { row, result };
}

function unknownFields(row: Readonly<Record<string, unknown>>, known: readonly string[]) {
  return changeFieldEvidence(Object.keys(row).filter((key) => !known.includes(key) && !secrets.has(key)));
}

function detailEvidence(value: unknown) {
  const keys = ["ChangeSource", "Evaluation", "CausingEntity"];
  const { row, result } = fields(value, keys);
  const target = fields(row.Target, ["Attribute", "Name", "Path", "RequiresRecreation", "AttributeChangeType"]);
  return {
    ...result,
    ...(row.Target === undefined
      ? {}
      : {
          Target: {
            ...target.result,
            UnknownFields: unknownFields(target.row, [
              "Attribute",
              "Name",
              "Path",
              "RequiresRecreation",
              "AttributeChangeType",
            ]),
          },
        }),
    UnknownFields: unknownFields(row, [...keys, "Target"]),
  };
}

/** A structural diagnostic. No request property values or provider contexts enter the log. */
export function changeRowEvidence(value: unknown) {
  const { row, result } = fields(value, ["Type"]);
  const keys = ["Action", "LogicalResourceId", "ResourceType", "Replacement", "PolicyAction"];
  const change = fields(row.ResourceChange, keys);
  const scope = change.row.Scope;
  const details = change.row.Details;
  return {
    ...result,
    ...(row.ResourceChange === undefined
      ? {}
      : {
          ResourceChange: {
            ...change.result,
            ...(Array.isArray(scope)
              ? { Scope: scope.filter((item) => typeof item === "string" && names.test(item)) }
              : {}),
            ...(Array.isArray(details) ? { Details: details.map(detailEvidence) } : {}),
            UnknownFields: unknownFields(change.row, [...keys, "Scope", "Details"]),
          },
        }),
    UnknownFields: unknownFields(row, ["Type", "ResourceChange"]),
  };
}
