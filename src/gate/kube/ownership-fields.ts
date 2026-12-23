import { createHash } from "node:crypto";
import { FIELD_MANAGER, type KubeObject } from "../../install/kube/client.js";
import { canonicalJson, type Json } from "../../release/canon.js";

type Fields = { [key: string]: Fields };
type Path = string[];
const record = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function pathsOf(fields: unknown): Path[] | null {
  const out: Path[] = [];
  function walk(parent: Path, tree: unknown): boolean {
    if (!record(tree) || parent.length > 64 || out.length > 32768) return false;
    const keys = Object.keys(tree);
    if (keys.length === 0 && parent.length > 0) out.push(parent);
    return keys.every((key) => {
      if (key === ".") {
        if (!parent.length || !record(tree[key]) || Object.keys(tree[key]).length > 0) return false;
        out.push(parent);
        return true;
      }
      return /^[fikv]:.{1,4096}$/.test(key) && walk([...parent, key], tree[key]);
    });
  }
  return walk([], fields) ? out : null;
}

function encoded(paths: readonly Path[]): string[] {
  return paths.map((path) => JSON.stringify(path)).sort();
}

function digest(paths: readonly Path[]): string {
  return createHash("sha256")
    .update(JSON.stringify(encoded(paths)))
    .digest("hex");
}

function fieldsOf(paths: readonly Path[]): Fields {
  const fields: Fields = {};
  for (const path of [...paths].sort((a, b) => b.length - a.length)) {
    let branch = fields;
    for (const key of path) {
      branch[key] ??= {};
      branch = branch[key] as Fields;
    }
    if (Object.keys(branch).length) branch["."] = {};
  }
  return fields;
}

function ownFieldEntries(object: KubeObject): Record<string, unknown>[] | null {
  const fields = record(object.metadata) ? object.metadata.managedFields : undefined;
  if (!Array.isArray(fields) || !fields.every(record)) return null;
  return fields.filter((entry) => entry.manager === FIELD_MANAGER && !entry.subresource);
}

function entryPaths(entry: Record<string, unknown> | undefined, operation: string, apiVersion: unknown) {
  return entry?.operation === operation && entry.apiVersion === apiVersion && entry.fieldsType === "FieldsV1"
    ? pathsOf(entry.fieldsV1)
    : null;
}

function valueAt(root: unknown, path: Path): unknown {
  let value = root;
  for (const part of path) {
    const prefix = part.slice(0, 2);
    const key = part.slice(2);
    if (prefix === "f:") {
      if (!record(value) || !Object.hasOwn(value, key)) return undefined;
      value = value[key];
      continue;
    }
    if (!Array.isArray(value)) return undefined;
    if (prefix === "i:") {
      if (!/^(0|[1-9][0-9]*)$/.test(key)) return undefined;
      value = value[Number(key)];
      continue;
    }
    try {
      const selector: unknown = JSON.parse(key);
      value =
        prefix === "k:" && record(selector)
          ? value.find((item) => record(item) && Object.entries(selector).every(([k, v]) => item[k] === v))
          : value.find((item) => JSON.stringify(item) === JSON.stringify(selector));
    } catch {
      return undefined;
    }
  }
  return value;
}

function pathValues(object: KubeObject, paths: readonly Path[]): readonly (string | null)[] {
  const membership = new Set<string>();
  for (const path of paths) {
    for (let depth = 1; depth < path.length; depth++) membership.add(JSON.stringify(path.slice(0, depth)));
  }
  return paths.map((path) => {
    const value = valueAt(object, path);
    if (value === undefined) return null;
    // A parent marked as owned alongside some children carries membership, not every sibling child.
    const owned = membership.has(JSON.stringify(path)) ? (Array.isArray(value) ? "list" : "map") : value;
    return createHash("sha256")
      .update(canonicalJson(owned as Json))
      .digest("hex");
  });
}

function ordered(paths: readonly Path[]): Path[] {
  return encoded(paths).map((path) => JSON.parse(path) as Path);
}

function fieldLabel(path: Path): string {
  return path
    .map((part) => (part.startsWith("f:") ? part.slice(2) : "item"))
    .join(".")
    .slice(0, 220);
}

export interface CreationFields {
  readonly declared: Fields;
  readonly post: Fields;
  readonly post_sha256: string;
  readonly post_values_sha256: readonly string[];
}

/** Both answers are dry runs of the same signed object on the same API. */
export function creationFields(rendered: KubeObject, declared: KubeObject, post: KubeObject): CreationFields | null {
  const applies = ownFieldEntries(declared);
  const creates = ownFieldEntries(post);
  const apply = applies?.length === 1 ? entryPaths(applies[0], "Apply", declared.apiVersion) : null;
  const create = creates?.length === 1 ? entryPaths(creates[0], "Update", post.apiVersion) : null;
  if (!apply?.length || !create || declared.apiVersion !== post.apiVersion) return null;
  if (apply.some((path) => valueAt(rendered, path) === undefined)) return null;
  // POST can omit SSA-owned zero values. Every path it does register must be present in the verified POST body.
  const values = pathValues(post, ordered(create));
  if (values.some((value) => value === null)) return null;
  return {
    declared: fieldsOf(apply),
    post: fieldsOf(create),
    post_sha256: digest(create),
    post_values_sha256: values as string[],
  };
}

/**
 * An object this install created whose ownership record was never written. The declared set comes from a forced dry
 * run of the same signed object (nothing is stored); the creation set is the live object's own entry, which must
 * cover the declared set and hold a value at every path.
 */
export function adoptionFields(rendered: KubeObject, claimed: KubeObject, live: KubeObject): CreationFields | null {
  const ours = ownFieldEntries(live);
  const create = ours?.length === 1 ? entryPaths(ours[0], "Update", live.apiVersion) : null;
  const applies = ownFieldEntries(claimed)?.filter(({ operation }) => operation === "Apply");
  const apply = applies?.length === 1 ? entryPaths(applies[0], "Apply", claimed.apiVersion) : null;
  if (!apply?.length || !create || claimed.apiVersion !== live.apiVersion) return null;
  if (apply.some((path) => valueAt(rendered, path) === undefined)) return null;
  // A declared leaf the server filled in (an empty object given defaults) is covered by the paths beneath it. A POST
  // records no zero value it was given (false, 0, ""), so such a path is covered when the live object holds no other.
  const zero = (value: unknown) => value === false || value === 0 || value === "";
  const covers = (path: Path) =>
    create.some((held) => held.length >= path.length && path.every((part, i) => held[i] === part)) ||
    (zero(valueAt(rendered, path)) && [undefined, valueAt(rendered, path)].includes(valueAt(live, path)));
  if (!apply.every(covers)) return null;
  const values = pathValues(live, ordered(create));
  if (values.some((value) => value === null)) return null;
  return {
    declared: fieldsOf(apply),
    post: fieldsOf(create),
    post_sha256: digest(create),
    post_values_sha256: values as string[],
  };
}

export function creationFieldsDigest(proof: CreationFields): string {
  return createHash("sha256")
    .update(JSON.stringify([digest(pathsOf(proof.declared) ?? []), proof.post_sha256, proof.post_values_sha256]))
    .digest("hex");
}

export function isCreationFields(proof: unknown): proof is CreationFields {
  if (!record(proof) || Object.keys(proof).length !== 4 || typeof proof.post_sha256 !== "string") return false;
  const declared = pathsOf(proof.declared);
  const post = pathsOf(proof.post);
  return (
    !!declared?.length &&
    post !== null &&
    digest(post) === proof.post_sha256 &&
    Array.isArray(proof.post_values_sha256) &&
    proof.post_values_sha256.length === post.length &&
    proof.post_values_sha256.every((hash) => typeof hash === "string" && /^[a-f0-9]{64}$/.test(hash))
  );
}

export function creationFieldDifference(live: KubeObject, proof: CreationFields): string | null {
  const paths = ordered(pathsOf(proof.post) ?? []);
  const values = pathValues(live, paths);
  const changed = values.findIndex((value, index) => value !== proof.post_values_sha256[index]);
  return changed < 0 ? null : fieldLabel(paths[changed] as Path);
}

export function matchesCreationFields(live: KubeObject, proof: CreationFields): boolean {
  const own = ownFieldEntries(live);
  const paths = own?.length === 1 ? entryPaths(own[0], "Update", live.apiVersion) : null;
  return paths !== null && digest(paths) === proof.post_sha256;
}

export function ownershipMigration(live: KubeObject, proof: CreationFields): "held" | Record<string, unknown>[] | null {
  const entries = record(live.metadata) ? live.metadata.managedFields : undefined;
  const ours = ownFieldEntries(live);
  if (!Array.isArray(entries) || !entries.every(record) || !ours) return null;
  const apply = ours.find(({ operation }) => operation === "Apply");
  const update = ours.find(({ operation }) => operation === "Update");
  const declared = pathsOf(proof.declared);
  const post = pathsOf(proof.post);
  if (!declared?.length || !post || digest(post) !== proof.post_sha256) return null;
  const declaredPaths = new Set(encoded(declared));
  const defaults = post.filter((field) => !declaredPaths.has(JSON.stringify(field)));
  if (apply) {
    const applied = entryPaths(apply, "Apply", live.apiVersion);
    const heldDefaults = update ? entryPaths(update, "Update", live.apiVersion) : [];
    return ours.length === (defaults.length > 0 ? 2 : 1) &&
      applied &&
      heldDefaults &&
      digest(applied) === digest(declared) &&
      digest(heldDefaults) === digest(defaults)
      ? "held"
      : null;
  }
  if (!update || !matchesCreationFields(live, proof)) return null;
  return entries.flatMap((entry) =>
    entry !== update
      ? [entry]
      : [
          ...(defaults.length ? [{ ...update, fieldsV1: fieldsOf(defaults) }] : []),
          { ...update, operation: "Apply", fieldsV1: proof.declared },
        ],
  );
}
