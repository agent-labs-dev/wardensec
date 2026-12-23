// AWS's published address ranges (data/ip-ranges.json; provenance in data/README.md, asserted by
// tools/check-ip-ranges.test.ts): the one source for whether an address is AWS's at all.

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseUnknown } from "../json/parse.js";
import { parseCidr } from "./ipclass.js";

export const AWS_RANGES_FILE = "ip-ranges.json";
export const AWS_RANGES_PATH_ENV = "WARDEN_IP_RANGES_PATH";

export interface AwsRanges {
  readonly sync_token: string;
  readonly create_date: string;
  // Every distinct prefix of every service, both families, as published.
  readonly cidrs: readonly string[];
  // Published entries that did not parse as a prefix: surfaced, never silently dropped.
  readonly rejected: readonly string[];
}

export interface AwsRangesLocation {
  env?: NodeJS.ProcessEnv;
  moduleUrl?: string;
}

export class AwsRangesError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AwsRangesError";
  }
}

export function awsRangesCandidates(opts: AwsRangesLocation = {}): string[] {
  const env = opts.env ?? process.env;
  const named = env[AWS_RANGES_PATH_ENV];
  if (named !== undefined && named !== "") return [named];
  const base = opts.moduleUrl ?? import.meta.url;
  return [
    fileURLToPath(new URL(`../data/${AWS_RANGES_FILE}`, base)),
    fileURLToPath(new URL(`../../data/${AWS_RANGES_FILE}`, base)),
  ];
}

const loaded = new Map<string, AwsRanges>();

export function parseAwsRanges(text: string): AwsRanges {
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    throw new AwsRangesError("ip-ranges.json is not JSON");
  }
  if (typeof raw !== "object" || raw === null) throw new AwsRangesError("ip-ranges.json is not an object");
  const o = raw as Record<string, unknown>;
  const syncToken = typeof o.syncToken === "string" && /^[0-9]{1,20}$/.test(o.syncToken) ? o.syncToken : null;
  if (syncToken === null) throw new AwsRangesError("ip-ranges.json has no syncToken");
  const createDate = typeof o.createDate === "string" ? o.createDate : "";
  const seen = new Set<string>();
  const rejected: string[] = [];
  const take = (list: unknown, key: string): void => {
    if (!Array.isArray(list)) throw new AwsRangesError(`ip-ranges.json ${key} is not a list`);
    for (const entry of list) {
      const v = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>)[key] : undefined;
      if (typeof v !== "string") continue;
      if (parseCidr(v) === null) rejected.push(v);
      else seen.add(v);
    }
  };
  take(o.prefixes, "ip_prefix");
  take(o.ipv6_prefixes, "ipv6_prefix");
  if (seen.size === 0) throw new AwsRangesError("ip-ranges.json names no prefix");
  return { sync_token: syncToken, create_date: createDate, cidrs: [...seen], rejected };
}

export function loadAwsRanges(opts: AwsRangesLocation = {}): AwsRanges {
  const candidates = awsRangesCandidates(opts);
  const path = candidates.find((p) => existsSync(p));
  if (path === undefined) {
    throw new AwsRangesError(`the baked AWS ip-ranges.json is missing: looked for ${candidates.join(" and ")}`);
  }
  const cached = loaded.get(path);
  if (cached !== undefined) return cached;
  const parsed = parseAwsRanges(readFileSync(path, "utf8"));
  loaded.set(path, parsed);
  return parsed;
}
