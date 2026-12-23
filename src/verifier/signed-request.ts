// The standing-order grammar stays fixed. Only human signatures may carry an additional proof.
// Validate that extension separately, then let the original reader validate all other fields.
// Hashing, storage and quorum checks always receive the full object, including the proof.
import { isBase64Url } from "../authority/kernel/body.js";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import * as base from "./parse.js";

type Obj = { readonly [key: string]: Json };
const object = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function classical(v: Json, path: string): Json {
  if (!object(v) || !Object.hasOwn(v, "ml_dsa_87_v1")) return v;
  const { ml_dsa_87_v1: proof, ...rest } = v;
  if (!isBase64Url(proof) || proof.length !== 6170) base.failSchema(`${path}.ml_dsa_87_v1`);
  return rest;
}
export function readSignature(v: Json | undefined, path = "sig"): Obj {
  if (!object(v)) return base.readSignature(v, path);
  base.readSignature(classical(v, path), path);
  return v;
}

function request(v: Obj, path: string) {
  if (!Array.isArray(v.sigs) || v.sigs.length > 4) return v;
  return { ...v, sigs: v.sigs.map((s, i) => classical(s, `${path}.sigs[${i}]`)) };
}

export function readEntry(v: Json | undefined, path = "entry"): Obj {
  if (!object(v) || !object(v.request)) return base.readEntry(v, path);
  base.readEntry({ ...v, request: request(v.request, `${path}.request`) }, path);
  return v;
}

export function parseActRequest(stored: string): base.Parsed<base.ActRequest> {
  const original = base.parseActRequest(stored);
  if (original.ok || !/^request\.sigs\[[0-3]\]\.ml_dsa_87_v1$/.test(original.path)) return original;
  // The original reader must have accepted the size and canonical spelling before it reaches a proof.
  return base.parseChecked(() => {
    const p = parseCanonical(stored);
    if (!p.ok || !object(p.value)) base.failSchema("request");
    const parsed = base.parseActRequest(canon(request(p.value, "request")));
    if (!parsed.ok) base.failSchema(parsed.path, parsed.detail);
    const sigs = p.value.sigs;
    if (!Array.isArray(sigs) || !sigs.every(object)) base.failSchema("request.sigs");
    return Object.freeze({ ...parsed.value, sigs });
  });
}
