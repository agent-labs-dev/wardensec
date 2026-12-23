import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { CapabilityManifest } from "../model/capabilities.js";
import { loadPinnedPsl, PSL_FILE, PSL_PATH_ENV, type PublicSuffixList } from "../model/psl.js";

// The two data files the install checklist's rows read beside themselves: the release's capability manifest and the
// pinned Public Suffix List. WHERE THEY ARE IS NOT ONE PLACE, AND THIS MODULE MUST NOT ASSUME IT IS.
export const CAPABILITIES_FILE = "capabilities.json";

export class BundleError extends Error {
  constructor(
    message: string,
    // What to do about it, written by whoever built this bundle.
    readonly remedy: string,
  ) {
    super(message);
    this.name = "BundleError";
  }
}

// The two remedies one front end offers, as a pair, because both files fail the same way and for the same reason.
export interface BundleRemedy {
  capabilities: string;
  psl: string;
}

export interface BundlePaths {
  capabilities: readonly string[];
  psl: readonly string[];
}

export interface BundleFiles {
  capabilities(): CapabilityManifest;
  psl(): PublicSuffixList;
}

export function bundleDirectory(env: Readonly<Record<string, string | undefined>>): string | null {
  const root = env.LAMBDA_TASK_ROOT?.trim();
  if (root !== undefined && root !== "") return root;
  const named = env[PSL_PATH_ENV]?.trim();
  return named !== undefined && named !== "" ? dirname(named) : null;
}

// The responder's layout: both files beside index.js in Lambda's task root, and the list at the exact path
// WARDEN_PSL_PATH names when the edge stack set one (src/install/contract.ts RESPONDER_ENV).
export function responderBundlePaths(env: Readonly<Record<string, string | undefined>>): BundlePaths {
  const dir = bundleDirectory(env);
  const named = env[PSL_PATH_ENV]?.trim();
  const psl = named !== undefined && named !== "" ? named : dir === null ? null : join(dir, PSL_FILE);
  return {
    capabilities: dir === null ? [] : [join(dir, CAPABILITIES_FILE)],
    psl: psl === null ? [] : [psl],
  };
}

// The first of these paths that exists, or null. Exported because a caller that has to declare one path before the file
// is read — src/setup/rows.ts, through responderSettings — must declare the one that will actually be read.
export function bundleFileAt(paths: readonly string[]): string | null {
  return paths.find((path) => existsSync(path)) ?? null;
}

// A missing file says where it was looked for, and every path is named.
function missingFile(name: string, tried: readonly string[]): string {
  return tried.length === 0 ? `${name} has no directory to be read from` : `${name} is not at ${tried.join(" or ")}`;
}

// The manifest at an exact path: read, parsed, and checked against its own sha256 before anything is taken from it.
export function capabilityManifestAt(
  path: string,
  said: { name: string; missing: string; remedy: string },
): CapabilityManifest {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new BundleError(said.missing, said.remedy);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new BundleError(`${said.name} is not JSON`, said.remedy);
  }
  const parsed = CapabilityManifest.safeParse(json);
  if (!parsed.success) {
    throw new BundleError(`${said.name} is not a capability manifest whose sha256 matches its content`, said.remedy);
  }
  return parsed.data;
}

export function bundleFiles(paths: BundlePaths, remedy: BundleRemedy): BundleFiles {
  let capabilities: CapabilityManifest | undefined;
  let psl: PublicSuffixList | undefined;
  return {
    capabilities(): CapabilityManifest {
      if (capabilities !== undefined) return capabilities;
      const path = bundleFileAt(paths.capabilities);
      const missing = missingFile(CAPABILITIES_FILE, paths.capabilities);
      if (path === null) throw new BundleError(missing, remedy.capabilities);
      capabilities = capabilityManifestAt(path, {
        name: CAPABILITIES_FILE,
        missing,
        remedy: remedy.capabilities,
      });
      return capabilities;
    },
    psl(): PublicSuffixList {
      if (psl !== undefined) return psl;
      const path = bundleFileAt(paths.psl);
      if (path === null) throw new BundleError(missingFile(PSL_FILE, paths.psl), remedy.psl);
      try {
        // The exact path, never a search: which copy of the list decided a registrable domain is a fact worth pinning,
        // and the search that found it has already happened above.
        psl = loadPinnedPsl({ env: { [PSL_PATH_ENV]: path } });
      } catch (e) {
        // A list that is there but will not parse is the same kind of answer as a list that is not there: the row that
        // needed it could not check, and the front end that built this bundle knows what to do about it.
        throw new BundleError(e instanceof Error ? e.message : `${PSL_FILE} did not load`, remedy.psl);
      }
      return psl;
    },
  };
}

// A bundle failure as a row renders it: what did not load, and what the front end that built the bundle says to do
// about it. Null for anything else, so a row rethrows an unrelated failure rather than reporting it as a missing file.
export function bundleFailure(e: unknown): { reason: string; remedy: string } | null {
  return e instanceof BundleError ? { reason: e.message, remedy: e.remedy } : null;
}
