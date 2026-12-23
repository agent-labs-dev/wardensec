import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Json } from "../src/authority/kernel/strictjson.js";
import { parseNet } from "../src/verifier/actions/ipset.js";
import { BAKED, bakedSha256 } from "../src/verifier/steps.js";
import { sharedEgressFrom } from "./shared-egress.js";

// The release-pinned address lists the block-set and fence guards read: src/verifier/data/aws-ranges.json
// (AWS's published ranges) and src/verifier/data/shared-egress.json (addresses many people share).

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const AWS_RANGES_FILE = "src/verifier/data/aws-ranges.json";
export const SHARED_EGRESS_FILE = "src/verifier/data/shared-egress.json";
export const SHARED_NAMES = Object.freeze(["anonymity_exits", "consumer_vpn", "private_relay", "mobile_cgnat"]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** The CIDR as one canonical text (network address, no host bits), or null. */
export function canonicalCidr(text: string): string | null {
  const n = parseNet(text);
  if (n === null || !text.includes("/")) return null;
  const v6 = n.v6;
  let s: string;
  if (!v6) {
    const b = n.base;
    s = [24n, 16n, 8n, 0n].map((k) => String((b >> k) & 255n)).join(".");
  } else {
    const g = Array.from({ length: 8 }, (_, i) => Number((n.base >> BigInt(112 - 16 * i)) & 0xffffn));
    let best = -1;
    let len = 1;
    for (let i = 0; i < 8; ) {
      if (g[i] !== 0) {
        i++;
        continue;
      }
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i > len) {
        best = i;
        len = j - i;
      }
      i = j;
    }
    const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
    s = best < 0 ? hex(g) : `${hex(g.slice(0, best))}::${hex(g.slice(best + len))}`;
  }
  return `${s}/${n.bits}`;
}

function checkList(v: unknown, v6: boolean, where: string, out: string[]): void {
  if (!Array.isArray(v)) {
    out.push(`${where} is not a list`);
    return;
  }
  let prev: string | null = null;
  for (const x of v) {
    const c = typeof x === "string" ? canonicalCidr(x) : null;
    if (c === null || c !== x || x.includes(":") !== v6) {
      out.push(`${where} holds an entry that is not one canonical ${v6 ? "IPv6" : "IPv4"} CIDR`);
      return;
    }
    if (prev !== null && x <= prev) {
      out.push(`${where} is not sorted without repeats`);
      return;
    }
    prev = x;
  }
}

/** Issues with the AWS ranges snapshot; empty when it is well formed. */
export function checkAwsRanges(v: unknown): string[] {
  const out: string[] = [];
  if (!isObj(v)) return ["the AWS ranges file is not an object"];
  const keys = ["description", "source", "syncToken", "createDate", "ipv4", "ipv6"];
  if (Object.keys(v).sort().join() !== [...keys].sort().join()) out.push("the AWS ranges file's keys are not the six");
  if (v.source !== "https://ip-ranges.amazonaws.com/ip-ranges.json")
    out.push("the AWS ranges source is not AWS's file");
  checkList(v.ipv4, false, "ipv4", out);
  checkList(v.ipv6, true, "ipv6", out);
  if (v.syncToken === null) {
    if (v.createDate !== null) out.push("an unpinned snapshot carries a date");
    if ((Array.isArray(v.ipv4) && v.ipv4.length > 0) || (Array.isArray(v.ipv6) && v.ipv6.length > 0)) {
      out.push("an unpinned snapshot carries ranges");
    }
  } else {
    if (typeof v.syncToken !== "string" || !/^[0-9]{1,20}$/.test(v.syncToken)) out.push("the sync token is not AWS's");
    if (
      typeof v.createDate !== "string" ||
      !/^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}$/.test(v.createDate)
    ) {
      out.push("the create date is not AWS's");
    }
  }
  return out;
}

/** Issues with the shared-address list; empty when it is well formed. */
export function checkSharedEgress(v: unknown): string[] {
  const out: string[] = [];
  if (!isObj(v)) return ["the shared-address file is not an object"];
  if (Object.keys(v).sort().join() !== "description,pinned,ranges") out.push("the shared-address file's keys");
  if (v.pinned !== null && (typeof v.pinned !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(v.pinned))) {
    out.push("pinned is a date or null");
  }
  if (!Array.isArray(v.ranges)) return [...out, "ranges is not a list"];
  const names = v.ranges.map((r) => (isObj(r) ? r.name : null));
  if (names.join() !== SHARED_NAMES.join()) out.push("the shared-address categories are not the four, in order");
  for (const r of v.ranges) {
    if (!isObj(r)) continue;
    checkList(r.ipv4, false, `${String(r.name)}.ipv4`, out);
    checkList(r.ipv6, true, `${String(r.name)}.ipv6`, out);
    if (v.pinned === null && ((r.ipv4 as unknown[]).length > 0 || (r.ipv6 as unknown[]).length > 0)) {
      out.push("an unpinned list carries ranges");
    }
  }
  return out;
}

/** The snapshot of a copy of AWS's published ip-ranges.json: every prefix, canonical, sorted, without repeats. */
export function awsSnapshotFrom(published: unknown): Obj {
  if (!isObj(published)) throw new Error("not AWS's ip-ranges.json");
  const v4 = Array.isArray(published.prefixes) ? published.prefixes : [];
  const v6 = Array.isArray(published.ipv6_prefixes) ? published.ipv6_prefixes : [];
  const canon = (xs: unknown[], key: string) =>
    [
      ...new Set(
        xs.map((p) => {
          const c = isObj(p) && typeof p[key] === "string" ? canonicalCidr(p[key] as string) : null;
          if (c === null) throw new Error("a prefix is not a CIDR");
          return c;
        }),
      ),
    ].sort();
  const snap = {
    description:
      "AWS's published IP ranges, pinned by the release (tools/check-ip-ranges.ts --aws). Until a release pins them, syncToken is null and the aws_address guard refuses every address.",
    source: "https://ip-ranges.amazonaws.com/ip-ranges.json",
    syncToken: String(published.syncToken),
    createDate: String(published.createDate),
    ipv4: canon(v4, "ip_prefix"),
    ipv6: canon(v6, "ipv6_prefix"),
  };
  const issues = checkAwsRanges(snap);
  if (issues.length > 0) throw new Error(issues.join("; "));
  return snap;
}

/**
 * what stops a release carrying these lists: any malformed entry, an unpinned list (the guards would refuse every
 * address), or a list whose canonical hash is not the verifier's BAKED pin (its first step would fail closed).
 */
export function releaseListIssues(root = ROOT, baked: readonly { file: string; sha256: string }[] = BAKED): string[] {
  const aws = JSON.parse(readFileSync(resolve(root, AWS_RANGES_FILE), "utf8")) as unknown;
  const shared = JSON.parse(readFileSync(resolve(root, SHARED_EGRESS_FILE), "utf8")) as unknown;
  const out = [
    ...checkAwsRanges(aws).map((i) => `${AWS_RANGES_FILE}: ${i}`),
    ...checkSharedEgress(shared).map((i) => `${SHARED_EGRESS_FILE}: ${i}`),
  ];
  if (isObj(aws) && aws.syncToken === null) out.push(`${AWS_RANGES_FILE}: not pinned (no sync token)`);
  if (isObj(shared) && shared.pinned === null) out.push(`${SHARED_EGRESS_FILE}: not pinned`);
  for (const [file, value] of [
    [AWS_RANGES_FILE, aws],
    [SHARED_EGRESS_FILE, shared],
  ] as const) {
    const pin = baked.find((b) => b.file === file)?.sha256;
    if (pin === undefined || bakedSha256(value as Json) !== pin) {
      out.push(`${file}: not the verifier's baked pin (src/verifier/steps.ts BAKED)`);
    }
  }
  return out;
}

function opt(argv: readonly string[], name: string): string | undefined {
  const k = argv.indexOf(name);
  return k === -1 ? undefined : argv[k + 1];
}

export function main(argv: readonly string[], print: (s: string) => void, root = ROOT): number {
  if (argv[0] === "--shared" && typeof argv[1] === "string") {
    const need = (n: string) => {
      const f = opt(argv, n);
      if (f === undefined) throw new Error(`${n} <file> is required`);
      return readFileSync(f, "utf8");
    };
    const cgnat = opt(argv, "--mobile-cgnat");
    const snap = sharedEgressFrom(argv[1], {
      anonymity_exits: need("--anonymity-exits"),
      consumer_vpn: need("--consumer-vpn"),
      private_relay: need("--private-relay"),
      ...(cgnat === undefined ? {} : { mobile_cgnat: readFileSync(cgnat, "utf8") }),
    });
    const issues = checkSharedEgress(snap);
    if (issues.length > 0) throw new Error(issues.join("; "));
    writeFileSync(resolve(root, SHARED_EGRESS_FILE), sharedJson(snap));
    const counts = (snap.ranges as { name: string; ipv4: string[]; ipv6: string[] }[]).map(
      (r) => `${r.name} ${r.ipv4.length} + ${r.ipv6.length}`,
    );
    print(`${SHARED_EGRESS_FILE}: ${counts.join(", ")}\n`);
    return 0;
  }
  if (argv[0] === "--release") {
    const issues = releaseListIssues(root);
    for (const i of issues) print(`FAIL ${i}\n`);
    print(`${issues.length} issue(s)\n`);
    return issues.length === 0 ? 0 : 1;
  }
  if (argv[0] === "--aws" && typeof argv[1] === "string") {
    const snap = awsSnapshotFrom(JSON.parse(readFileSync(argv[1], "utf8")));
    writeFileSync(resolve(root, AWS_RANGES_FILE), `${JSON.stringify(snap, null, 2)}\n`);
    print(`${AWS_RANGES_FILE}: ${(snap.ipv4 as string[]).length} + ${(snap.ipv6 as string[]).length} ranges\n`);
    return 0;
  }
  const issues = [
    ...checkAwsRanges(JSON.parse(readFileSync(resolve(root, AWS_RANGES_FILE), "utf8"))).map(
      (i) => `${AWS_RANGES_FILE}: ${i}`,
    ),
    ...checkSharedEgress(JSON.parse(readFileSync(resolve(root, SHARED_EGRESS_FILE), "utf8"))).map(
      (i) => `${SHARED_EGRESS_FILE}: ${i}`,
    ),
  ];
  for (const i of issues) print(`FAIL ${i}\n`);
  print(`${issues.length} issue(s)\n`);
  return issues.length === 0 ? 0 : 1;
}

/** The file's bytes: one category per line block, so a refresh's diff names the ranges that moved. */
export function sharedJson(snap: Record<string, unknown>): string {
  return `${JSON.stringify(snap, null, 2)}\n`;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
