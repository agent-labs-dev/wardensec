import type { z } from "zod";
import type { SnapshotManifest, TrustedKey, TrustedState } from "../model/manifest.js";
import { Token } from "../model/primitives.js";
import { isStateError } from "./errors.js";
import type { StateStore } from "./s3.js";

// Trusted state (H13). Every overwritable object a later run trusts is read at the version the newest chained run
// recorded in its manifest, never at whatever the key holds now. The current version is read too: when it is another
// one, somebody wrote the key between runs. The recorded version is used, the edit changes nothing, and the run raises
// STATE_OBJECT_REWRITTEN naming the object and the version that is there now.

// Where a run's trusted objects are anchored: the manifest of the newest chained run (chain.ts newestChainedRun).
//   none:   no chained record (first run, chain broken, the head's manifest unreadable). Nothing is trusted: the
//           baselines start empty and every principal is LEARNING.
//   legacy: the head's manifest predates the binding. The objects are read unbound, once; this run binds its writes.
//   bound:  the head's manifest names each object's version and SHA-256.
export type TrustedAnchor =
  | { kind: "none" }
  | { kind: "legacy"; run_id: string }
  | { kind: "bound"; run_id: string; state: TrustedState };

export function anchorOf(manifest: SnapshotManifest | null): TrustedAnchor {
  if (manifest === null) return { kind: "none" };
  if (manifest.trusted_state === undefined) return { kind: "legacy", run_id: manifest.run_id };
  return { kind: "bound", run_id: manifest.run_id, state: manifest.trusted_state };
}

// How one object was read. `unbound` is the legacy read; `none` is nothing to trust (no anchor, or the anchor bound
// nothing under this name); `unreadable` is a binding whose version could not be read or does not hash to it.
export type TrustedReadStatus = "bound" | "unbound" | "none" | "unreadable";

// What a STATE_OBJECT_REWRITTEN carries: the object's closed name and what stands where the recorded version should.
// `current` is the version S3 names as current, as a token, or a closed word when there is none to name.
export interface TrustedRewrite {
  name: TrustedKey;
  current: string;
  recorded: "readable" | "missing" | "mismatch";
}

export interface TrustedRead<T> {
  value: T | null;
  status: TrustedReadStatus;
  rewrite: TrustedRewrite | null;
}

function versionToken(id: string | null): string {
  if (id === null) return "unnamed";
  const t = Token.safeParse(id);
  return t.success ? t.data : "unnamed";
}

// Reads one trusted object. `key` is where this run expects it; a binding that names another key is refused rather
// than followed, so a manifest can never point a reader outside the object it names.
export async function readTrusted<S extends z.ZodType>(
  store: StateStore,
  anchor: TrustedAnchor,
  name: TrustedKey,
  key: string,
  schema: S,
): Promise<TrustedRead<z.output<S>>> {
  if (anchor.kind === "none") return { value: null, status: "none", rewrite: null };
  if (anchor.kind === "legacy") {
    return { value: await store.getJson(schema, key), status: "unbound", rewrite: null };
  }
  const binding = anchor.state[name];
  if (binding === undefined) return { value: null, status: "none", rewrite: null };
  if (binding.key !== key) return { value: null, status: "unreadable", rewrite: null };

  let value: z.output<S> | null = null;
  let recorded: TrustedRewrite["recorded"] = "readable";
  try {
    const got = await store.getJsonVersion(schema, key, binding.version_id, { sha256: binding.sha256 });
    if (got === null) recorded = "missing";
    else if (got.sha256 !== binding.sha256) recorded = "mismatch";
    else value = got.value;
  } catch (e) {
    // The recorded bytes are there and hash right but this build cannot parse them (a schema a newer build wrote):
    // nothing was rewritten, the object is simply not usable here.
    if (!isStateError(e, "STATE_OBJECT_INVALID")) throw e;
    return { value: null, status: "unreadable", rewrite: null };
  }
  const current = await store.currentVersion(key);
  const currentId = current === "absent" ? null : current.version_id;
  const moved = current === "absent" || currentId !== binding.version_id;
  const rewrite: TrustedRewrite | null =
    moved || recorded !== "readable"
      ? { name, current: current === "absent" ? "absent" : versionToken(currentId), recorded }
      : null;
  return { value, status: recorded === "readable" ? "bound" : "unreadable", rewrite };
}
