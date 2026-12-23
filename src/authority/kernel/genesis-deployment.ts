import { type CanonResult, hasHiddenChar, tryCanon } from "./canon.js";
import { type BreakGlass, readDeployAssumers } from "./genesiscarry.js";
import { sha256, utf8 } from "./intrinsics.js";
import type { Json } from "./strictjson.js";

export interface GenesisDeployment {
  readonly facts: {
    readonly deploy_assumers: readonly BreakGlass[];
    readonly path_targets: readonly string[];
    readonly path_access: readonly string[];
    readonly alarm_targets: readonly string[];
    readonly concurrency: "reserved" | "shared";
    readonly network: readonly string[];
  };
  readonly sha256: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const isObject = (v: Json | undefined): v is Record<string, Json> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

function strings(v: Json | undefined, min: number, max: number): v is readonly string[] {
  return (
    Array.isArray(v) &&
    v.length >= min &&
    v.length <= max &&
    v.every((s) => typeof s === "string" && s.length > 0 && s.length <= 320 && s === s.trim() && !hasHiddenChar(s)) &&
    new Set(v).size === v.length
  );
}

/** The same digest the signer displays and the gate compares with a fresh provider reading. */
export function deploymentSha256(facts: GenesisDeployment["facts"]): string | null {
  const c: CanonResult = tryCanon(facts);
  return c.ok ? Array.from(sha256(utf8(c.text)), (b) => b.toString(16).padStart(2, "0")).join("") : null;
}

export function readGenesisDeployment(v: Json | undefined): GenesisDeployment | null {
  if (!isObject(v) || Object.keys(v).length !== 2 || typeof v.sha256 !== "string" || !HEX64.test(v.sha256)) return null;
  const f = v.facts;
  if (!isObject(f) || Object.keys(f).length !== 6) return null;
  const deploy_assumers = readDeployAssumers(f.deploy_assumers);
  const { path_targets, path_access, alarm_targets, concurrency, network } = f;
  if (!concreteTargets(path_targets)) return null;
  const measured = new Set(path_targets);
  if (
    deploy_assumers === null ||
    !Array.isArray(path_access) ||
    path_access.length > 2048 ||
    !path_access.every(
      (row, i) =>
        typeof row === "string" &&
        row.length <= 3072 &&
        /^arn:aws[a-z-]*:iam::[0-9]{12}:(user|role)\/[^\s]+ A(IDA|ROA)[A-Z0-9]+ \S+ [\w:]+(,[\w:]+)*$/.test(row) &&
        measured.has(row.split(" ")[2] ?? "") &&
        !hasHiddenChar(row) &&
        (i === 0 || String(path_access[i - 1]) < row),
    ) ||
    !strings(alarm_targets, 0, 32) ||
    (concurrency !== "reserved" && concurrency !== "shared") ||
    !strings(network, 1, 32)
  )
    return null;
  const facts = Object.freeze({
    deploy_assumers,
    path_targets: Object.freeze([...path_targets]),
    path_access: Object.freeze(path_access as string[]),
    alarm_targets: Object.freeze([...alarm_targets]),
    concurrency,
    network: Object.freeze([...network]),
  });
  return deploymentSha256(facts) === v.sha256 ? Object.freeze({ facts, sha256: v.sha256 }) : null;
}

export function concreteTargets(v: unknown): v is string[] {
  return (
    Array.isArray(v) &&
    v.length > 0 &&
    v.length <= 2048 &&
    v.every(
      (arn, i) =>
        typeof arn === "string" &&
        arn.length <= 2048 &&
        /^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[0-9]{12}:[!-~]+$/.test(arn) &&
        !/[*?]/.test(arn) &&
        (!i || v[i - 1] < arn),
    )
  );
}
