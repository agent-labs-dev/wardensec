import { createHash } from "node:crypto";
import { z } from "zod";
import { canonical } from "../policy/canonical.js";
import { type AuthorityTable, budgets, families, familyLimits, type Manifest, type Operation } from "./contract.js";
import { markerField, operationLinks } from "./links.js";
import { assertFrozenOperation } from "./operations.js";
import { knownProjection } from "./projections.js";

const id = z.string().regex(/^[a-z][a-z0-9.-]{0,127}$/);
const text = z.string().min(1).max(2048);
const version = z.literal(1);
const partition = z.enum(["aws", "aws-cn", "aws-us-gov"]);
const command = z.enum(["try", "post-quantum"]);
const phase = z.enum(["identity", "inventory", "mfa"]);
const wireField = z.strictObject({
  name: z.string().regex(/^[A-Za-z][A-Za-z0-9-]{0,63}$/),
  value: z.union([
    z.strictObject({ literal: z.string().max(2048) }),
    z.strictObject({ bound: z.enum(["account", "region"]) }),
    z.strictObject({ handle: z.string().regex(/^[a-zA-Z][a-zA-Z0-9]{0,63}$/), field: text }),
    z.strictObject({ list: z.enum(["singleton", "classic-secure-policies"]), handle: text, field: text }),
    z.strictObject({ pageToken: z.literal(true) }),
  ]),
});
const fields = z.array(wireField).max(64);
const wire = z.union([
  z.strictObject({
    protocol: z.literal("query"),
    method: z.literal("POST"),
    action: text,
    version: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    path: z.literal("/"),
    contentType: z.literal("application/x-www-form-urlencoded"),
    form: fields,
  }),
  z.strictObject({
    protocol: z.enum(["rest-xml", "json"]),
    method: z.enum(["GET", "POST"]),
    path: z
      .string()
      .regex(/^\/[a-zA-Z0-9/{}_.-]*$/)
      .max(512),
    pathFields: fields,
    query: fields,
    headers: z.strictObject({ "content-type": z.literal("application/xml").optional() }),
    body: z.strictObject({ contentType: text, root: text.optional(), namespace: text.optional(), fields }).optional(),
  }),
]);
function boundedLimit(field: string, maximum: number) {
  const message = `INVALID_LIMIT: ${field}`;
  return z
    .number({ error: message })
    .int({ error: message })
    .min(1, { error: message })
    .max(maximum, { error: message });
}
const limits = z.strictObject(
  Object.fromEntries(Object.entries(budgets).map(([name, maximum]) => [name, boundedLimit(name, maximum)])) as Record<
    keyof typeof budgets,
    z.ZodNumber
  >,
);
function familyBudget(family: (typeof families)[number]) {
  return z.strictObject({
    regional: boundedLimit(`familyLimits.${family}.regional`, familyLimits[family].regional),
    aggregate: boundedLimit(`familyLimits.${family}.aggregate`, familyLimits[family].aggregate),
  });
}
export const manifestSchema = z.strictObject({
  version,
  limits,
  familyLimits: z.strictObject({
    control: familyBudget("control"),
    elbv2: familyBudget("elbv2"),
    classic: familyBudget("classic"),
    cloudfront: familyBudget("cloudfront"),
  }),
  operations: z
    .array(
      z.strictObject({
        id,
        phase,
        family: z.enum(families),
        hostPhase: z.literal(true).optional(),
        commands: z.array(command).min(1).max(2),
        scope: z.enum(["regional", "global"]),
        authority: id,
        wire,
        dependencies: z.record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9]{0,63}$/), id),
        projection: id,
        pageAttempts: z.number().int().positive().max(budgets.pageAttempts).nullable(),
        distinctItems: z.number().int().positive().nullable(),
      }),
    )
    .max(256),
});
const region = z.string().regex(/^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/);
export const authoritySchema = z.strictObject({
  version,
  authorities: z
    .array(
      z.strictObject({
        id,
        partition,
        region: region.nullable(),
        tlsName: z.hostname().regex(/^[a-z0-9.-]+$/),
        port: z.literal(443),
        signingService: id,
        signingRegion: region,
      }),
    )
    .max(4096),
});

function encode(value: unknown) {
  const bytes = Buffer.from(canonical(value), "utf8");
  return { bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
}

function assertDefined(value: unknown): void {
  if (value === undefined) throw new Error("undefined contract member");
  if (value && typeof value === "object") {
    const children = Array.isArray(value) ? [...value] : Object.values(value);
    for (const child of children) assertDefined(child);
  }
}

function parseCanonical<T>(bytes: Buffer, emit: (value: unknown) => { bytes: Buffer }, schema: z.ZodType<T>): T {
  // Bound artifact decoding before any manifest can supply runtime limits.
  if (bytes.length > 4 * 1024 * 1024) throw new Error("read contract exceeds size limit");
  const input: unknown = JSON.parse(bytes.toString("utf8"));
  if (!emit(input).bytes.equals(bytes)) throw new Error("noncanonical read contract");
  return schema.parse(input);
}

function validateWire(operation: Operation): void {
  const { wire } = operation;
  if (!knownProjection(operation.id) || operation.projection !== operation.id)
    throw new Error("wrong projection binding");
  const link = operationLinks(operation.id);
  if (
    canonical(operation.dependencies) !==
    canonical(Object.fromEntries(Object.entries(link).map(([slot, value]) => [slot, value.producer])))
  )
    throw new Error("invalid operation dependencies");
  const groups = wire.protocol === "query" ? [wire.form] : [wire.pathFields, wire.query, wire.body?.fields ?? []];
  const seenFields = new Set<string>();
  const expectedFields = Object.values(link).flatMap(({ fields }) => Object.keys(fields));
  let markers = 0;
  for (const group of groups) {
    const names = new Set<string>();
    for (const { name, value } of group) {
      if (names.has(name) || name === "Action" || name === "Version")
        throw new Error("duplicate or reserved wire field");
      names.add(name);
      if ("pageToken" in value) {
        if (name !== markerField(operation.id) || (wire.protocol !== "query" && group === wire.pathFields)) {
          throw new Error("wrong continuation field");
        }
        markers++;
      }
      if ("handle" in value) {
        const expected = link[value.handle]?.fields[value.field];
        if (expected !== ("list" in value ? value.list : "scalar")) throw new Error("unknown producer field");
        if (seenFields.has(value.field)) throw new Error("duplicate producer field");
        seenFields.add(value.field);
      }
    }
  }
  if (expectedFields.some((field) => !seenFields.has(field))) throw new Error("missing producer field");
  if (
    markers !== (operation.pageAttempts === null ? 0 : 1) ||
    (operation.pageAttempts !== null) !== (markerField(operation.id) !== undefined)
  ) {
    throw new Error("invalid continuation declaration");
  }
  if (wire.protocol !== "query") {
    const slots = [...wire.path.matchAll(/\{([^{}]+)\}/g)].map((match) => match[1]);
    if (canonical(slots) !== canonical(wire.pathFields.map(({ name }) => name))) throw new Error("invalid path slots");
    if ((wire.method === "POST") !== (wire.body !== undefined)) throw new Error("invalid body presence");
  }
}

export function emitManifest(input: unknown) {
  if (typeof input === "object" && input !== null && "operations" in input && Array.isArray(input.operations)) {
    for (const operation of input.operations) assertFrozenOperation(operation);
  }
  assertDefined(input);
  const manifest: Manifest = manifestSchema.parse(input);
  const seen = new Set<string>();
  for (const operation of manifest.operations) {
    if (
      seen.has(operation.id) ||
      Object.values(operation.dependencies).some((id) => !seen.has(id)) ||
      (operation.pageAttempts !== null && operation.pageAttempts > manifest.limits.pageAttempts)
    ) {
      throw new Error("invalid operation dependency order");
    }
    validateWire(operation);
    seen.add(operation.id);
  }
  return encode(manifest);
}

export function emitAuthorityTable(input: unknown) {
  assertDefined(input);
  const table = authoritySchema.parse(input);
  const keys = table.authorities.map(({ id, partition, region }) => JSON.stringify([id, partition, region]));
  if (new Set(keys).size !== keys.length) throw new Error("duplicate authority");
  return encode(table);
}

export function readManifest(bytes: Buffer): Manifest {
  return parseCanonical(bytes, emitManifest, manifestSchema);
}

export function readAuthorityTable(bytes: Buffer): AuthorityTable {
  return parseCanonical(bytes, emitAuthorityTable, authoritySchema);
}
