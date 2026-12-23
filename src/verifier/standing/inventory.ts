import type { FoldState } from "../../authority/kernel/fold.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { own } from "../../rules/clauses/event-fields.js";
import {
  accountFullyCovered,
  HUB_RULES,
  inventoryHash,
  inventoryScope,
  MEMBER_RULES,
  principalPin,
} from "../../rules/clauses/standing-inventory.js";
import { SCAN_BOUNDS, type StoreS3 } from "../store.js";
import type { InstallFacts } from "./caller-clauses.js";
import type { JudgeFacts } from "./firing.js";

const MAX_AGE = 26 * 3_600_000;
const ACCOUNT = /^\d{12}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MANIFEST = /^([0-9A-HJKMNP-TV-Z]{26})\.manifest\.json$/;
const TRAIL = /^arn:aws:cloudtrail:[a-z0-9-]+:(\d{12}):trail\/[\w.-]{3,128}$/;

type InventoryJudge = Pick<
  JudgeFacts,
  | "management_account"
  | "crown_jewel_resource_accounts"
  | "incomplete_coverage_accounts"
  | "workload_consumer"
  | "inventory_unavailable"
>;
export interface StandingInventory {
  readonly judge: InventoryJudge;
  readonly install: InstallFacts | null;
  readonly scope: string;
  readonly expires: number;
}

export const UNREAD_INVENTORY: InventoryJudge = {
  inventory_unavailable: true,
  management_account: null,
  crown_jewel_resource_accounts: [],
  incomplete_coverage_accounts: [],
  workload_consumer: () => null,
};

/** Match even a concealed parameter by its signed hash. A missing parameter never means the empty value. */
function signed(state: FoldState, name: string, value: string): boolean {
  const params = state.install_records.params.filter((p) => p.stack === "hub" && p.name === name);
  return params.length === 1 && params[0]?.value_sha256 === inventoryHash(value);
}

function installation(state: FoldState, data: unknown, accounts: readonly string[]): InstallFacts | null {
  const hub = state.install?.hub_account_id;
  const suffix = ["", "V2"].find((v) => signed(state, "DeployRoleSuffix", v));
  const trails = own(data, "trails"),
    rules = own(data, "rules"),
    roles = own(data, "roles");
  if (!hub || suffix === undefined || !Array.isArray(trails) || !Array.isArray(rules) || !Array.isArray(roles))
    return null;
  const bound: string[] = [];
  const trailInHub = signed(state, "TrailLogGroupInAccount", "true");
  for (const t of trails) {
    const arn = own(t, "arn"),
      group = own(t, "group");
    if (typeof arn !== "string" || !TRAIL.test(arn) || typeof group !== "string") return null;
    const log = /^arn:aws:logs:([a-z0-9-]+):(\d{12}):log-group:([\w./#-]+)(?::\*)?$/.exec(group);
    // Only the hub account's own trail delivering to the signed hub log group in the same region binds, and only
    // when the signed installation records say that log group lives in the hub account. A member account's local
    // trail sharing the same group name is never adopted.
    if (
      trailInHub &&
      log !== null &&
      arn.split(":")[4] === hub &&
      log[2] === hub &&
      log[1] === arn.split(":")[3] &&
      log[3] !== undefined &&
      signed(state, "TrailLogGroupName", log[3]) &&
      accounts.includes(hub)
    )
      bound.push(arn);
  }
  for (const rule of rules) {
    const m = typeof rule === "string" ? /^arn:aws:events:([a-z0-9-]+):(\d{12}):rule\/(.+)$/.exec(rule) : null;
    if (
      !m?.[2] ||
      !m[3] ||
      !accounts.includes(m[2]) ||
      !(MEMBER_RULES.includes(m[3]) || (m[2] === hub && HUB_RULES.includes(m[3])))
    )
      return null;
  }
  // The roles a scan names are its word alone, and a shared stack-set execution role serves the customer's own
  // stack sets too: no scanned role is ever adopted. Warden's own role here is the one the signed installation
  // facts name, in the hub the ledger sealed.
  if (roles.some((r) => typeof r !== "string")) return null;
  return { trails: bound, rules, roles: [`arn:aws:iam::${hub}:role/Wardensec-Deploy${suffix}`] };
}

/** Only the latest full, complete run for this installation and effective settings. No fallback to an older run. */
export async function readStandingInventory(
  s3: Pick<StoreS3, "listAllVersions" | "getObject">,
  bucket: string,
  root: string,
  state: FoldState,
  accounts: readonly string[],
  now: number,
): Promise<StandingInventory | null> {
  const install = state.install;
  if (!install || state.degraded || root !== `wardensec/${install.instance_id}/` || !Number.isSafeInteger(now))
    return null;
  try {
    const prefix = `${root}runs/`;
    const listing = await s3.listAllVersions(bucket, prefix, SCAN_BOUNDS);
    const run = listing
      .flatMap((v) => MANIFEST.exec(v.key.slice(prefix.length))?.[1] ?? [])
      .sort()
      .at(-1);
    if (!run) return null;
    const singleVersion = (key: string) => {
      const versions = listing.filter((v) => v.key === key);
      const v = versions[0];
      return versions.length === 1 &&
        v?.kind === "version" &&
        v.isLatest &&
        v.versionId &&
        v.versionId !== "null" &&
        v.lastModified
        ? v
        : null;
    };
    const load = async (suffix: string) => {
      const key = `${prefix}${run}.${suffix}.json`;
      const v = singleVersion(key);
      if (!v?.lastModified) return null;
      const lm = v.lastModified.getTime();
      if (!Number.isSafeInteger(lm) || lm > now || now - lm > MAX_AGE) return null;
      const obj = await s3.getObject(bucket, key, { versionId: v.versionId, maxBytes: 8 * 1024 * 1024 });
      const text = new TextDecoder("utf-8", { fatal: true }).decode(obj.body);
      const parsed = parseStrict(text);
      return parsed.ok ? { key, lm, value: parsed.value, bytes: obj.body.length, sha256: inventoryHash(text) } : null;
    };
    const [manifest, objects] = await Promise.all([load("manifest"), load("objects")]);
    if (!manifest || !objects || !Array.isArray(objects.value) || objects.lm < manifest.lm) return null;
    const seen = new Set<string>();
    let manifestMatches = 0;
    for (const entry of objects.value) {
      const key = own(entry, "key"),
        sha = own(entry, "sha256"),
        bytes = own(entry, "bytes"),
        bkt = own(entry, "bucket");
      if (
        typeof key !== "string" ||
        typeof sha !== "string" ||
        !HEX64.test(sha) ||
        typeof bytes !== "number" ||
        !Number.isSafeInteger(bytes) ||
        bytes < 0 ||
        (bkt !== undefined && bkt !== "spool")
      )
        return null;
      const pair = `${bkt ?? "state"}\0${key}`;
      if (seen.has(pair)) return null;
      seen.add(pair);
      if (bkt === undefined) {
        if (!key.startsWith(root)) return null;
        if (key.startsWith(prefix) && singleVersion(key) === null) return null;
        if (key === manifest.key) {
          if (sha !== manifest.sha256 || bytes !== manifest.bytes) return null;
          manifestMatches++;
        }
      }
    }
    if (manifestMatches !== 1) return null;
    const m = manifest.value;
    const start = Date.parse(String(own(m, "started"))),
      finish = Date.parse(String(own(m, "finished")));
    if (
      own(m, "instance_id") !== install.instance_id ||
      own(m, "run_id") !== run ||
      own(m, "profile") !== "full" ||
      own(m, "state") !== "COMPLETE" ||
      !(start <= finish && finish <= manifest.lm + 1000 && finish <= now && now - start <= MAX_AGE)
    )
      return null;
    // Provenance boundary: single-version write-once Object-Lock checks, the companion objects list covering
    // every listed runs/ object and the manifest's exact bytes and digest, chain_hash recomputation over
    // prev_chain_hash, report_hash and run_id, and the signed scope and installation-parameter cross-checks below
    // prove an intact, unrewritten full-run record for this installation. Because the verifier reads no
    // CloudWatch Logs run ledger, estate inventory (crown-jewel resources, workload consumers, coverage receipts
    // and hub trail pairings) rests on the scanner role's full-run record, while signed scope, identity pins,
    // installation parameters and Warden's own deploy role come from the authority ledger alone.
    const prev = own(m, "prev_chain_hash"),
      report = own(m, "report_hash"),
      chain = own(m, "chain_hash");
    if (
      typeof prev !== "string" ||
      typeof report !== "string" ||
      typeof chain !== "string" ||
      !HEX64.test(prev) ||
      !HEX64.test(report) ||
      inventoryHash(`${prev}${report}${run}`) !== chain
    )
      return null;
    const coverage = own(m, "coverage"),
      covered = own(coverage, "accounts"),
      receipts = own(coverage, "receipts");
    if (
      !Array.isArray(covered) ||
      !Array.isArray(receipts) ||
      !accounts.every(
        (a) =>
          covered.includes(a) &&
          receipts.some((r) => own(r, "collector") === "iam" && own(r, "account") === a && own(r, "status") === "OK"),
      )
    )
      return null;
    // An account is read in full only when every named region has an OK regional receipt, its global IAM receipt
    // is OK, no region of it is recorded unwatched, and every non-OK receipt is an expected skip or capped
    // eks-audit stream. Anything less holds the account as incomplete coverage and answers no consumer unused.
    const coveredFully = new Set(accounts.filter((a) => accountFullyCovered(coverage, a)));
    const incomplete = accounts.filter((a) => !coveredFully.has(a));
    const data = own(m, "standing"),
      scope = inventoryScope(state, accounts);
    if (own(data, "scope") !== scope) return null;
    const management = own(data, "management"),
      role = own(own(coverage, "organization"), "role");
    if (management !== null && (typeof management !== "string" || !ACCOUNT.test(management))) return null;
    const isHub = management === install.hub_account_id;
    if (
      !signed(state, "ManagementAccount", String(isHub)) ||
      role !== (management === null ? "none" : isHub ? "management" : "member")
    )
      return null;
    const jewels = own(data, "jewels"),
      consumers = own(data, "consumers");
    if (
      !Array.isArray(jewels) ||
      !jewels.every((a) => typeof a === "string" && covered.includes(a) && ACCOUNT.test(a)) ||
      !Array.isArray(consumers)
    )
      return null;
    const pins = new Map<string, boolean>();
    for (const c of consumers) {
      const pin = own(c, "pin"),
        used = own(c, "used");
      if (typeof pin !== "string" || !/^[0-9a-f]{64}$/.test(pin) || pins.has(pin) || typeof used !== "boolean")
        return null;
      pins.set(pin, used);
    }
    return {
      scope,
      expires: start + MAX_AGE,
      install: installation(state, data, accounts),
      judge: {
        management_account: management,
        crown_jewel_resource_accounts: jewels,
        incomplete_coverage_accounts: incomplete,
        workload_consumer(t) {
          const owner = t.kind === "access_key" ? t.owner : t.kind === "login_profile" ? null : t;
          return owner && coveredFully.has(t.account)
            ? (pins.get(principalPin(owner.arn, owner.unique_id)) ?? null)
            : null;
        },
      },
    };
  } catch {
    return null;
  }
}
