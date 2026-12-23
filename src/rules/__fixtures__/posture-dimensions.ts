import type { EvidenceRecord, JsonValue } from "../../model/index.js";

export interface ReadDimension {
  kind: string;
  eid: string;
  path: string;
  sample?: JsonValue;
}

export function traceFields(record: EvidenceRecord, visit: (read: ReadDimension) => void): void {
  const trace = <T extends object>(value: T, path: string): T =>
    new Proxy(value, {
      get(target, key, receiver) {
        const child = Reflect.get(target, key, receiver);
        if (typeof key !== "string" || key in Object.prototype || key === "toJSON") return child;
        if (Array.isArray(target) && !/^\d+$/.test(key)) return child;
        const field = Array.isArray(target) ? `${path}[${key}]` : `${path}.${key}`;
        visit({ eid: record.eid, kind: record.kind, path: field });
        return child !== null && typeof child === "object" ? trace(child, field) : child;
      },
    });
  record.material = trace(record.material, "material");
  record.volatile = trace(record.volatile, "volatile");
}

export function supplyField(record: EvidenceRecord, field: ReadDimension) {
  const keys = field.path.replace(/\[(\d+)\]/g, ".$1").split(".");
  let value: object = record;
  for (const [i, key] of keys.entries()) {
    const next = keys[i + 1];
    if (!next) {
      Reflect.set(value, key, field.sample);
      return;
    }
    if (!Reflect.get(value, key)) Reflect.set(value, key, /^\d+$/.test(next) ? [] : {});
    value = Reflect.get(value, key);
  }
}

export function dropField(record: EvidenceRecord, field: string) {
  const keys = field.replace(/\[(\d+)\]/g, ".$1").split(".");
  const leaf = keys.pop();
  let value: unknown = record;
  for (const key of keys) {
    if (!value || typeof value !== "object") return;
    value = Reflect.get(value, key);
  }
  if (leaf && value && typeof value === "object") Reflect.deleteProperty(value, leaf);
}

// Every pair of levels occurs in at least one row. Extra axes use a deterministic rotation.
export function* pairwise(sizes: readonly number[]) {
  const emitted = new Set<string>();
  for (const [i, left] of sizes.entries())
    for (let j = i + 1; j < sizes.length; j++)
      for (let a = 0; a < left; a++)
        for (let b = 0; b < (sizes[j] ?? 0); b++) {
          const row = sizes.map((size, k) => (k === i ? a : k === j ? b : (a + b + i + j) % size));
          if (emitted.has(row.join())) continue;
          emitted.add(row.join());
          yield row;
        }
}

export function* inputPairs<T extends Record<string, readonly unknown[]>>(axes: T) {
  const entries = Object.entries(axes);
  for (const levels of pairwise(entries.map(([, values]) => values.length))) {
    yield Object.fromEntries(
      entries.map(([name, values], index) => {
        const level = levels[index];
        if (level === undefined || !(level in values)) throw new Error(`Missing level for ${name}`);
        return [name, values[level]];
      }),
    ) as { [K in keyof T]: T[K][number] };
  }
}
