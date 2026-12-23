import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { VULN_PRICES } from "../src/vulns/prices.js";

// The vulnerability prices against AWS's Price List bulk files.

export interface PriceSource {
  readonly key: keyof typeof VULN_PRICES;
  /** The offer code: AmazonInspector2, AmazonEKS. */
  readonly offer: string;
  /** A substring of the product's `usagetype`, after its region prefix. */
  readonly usagetype: string;
  /** The unit the price is per, as the file's `unit` says ("Hrs", "Count"), or null for any. */
  readonly unit: string | null;
  /** Dollars per month the file's price is multiplied by to give the key's figure (hourly prices: 730). */
  readonly per: number;
  readonly verified: boolean;
}

export const PRICE_SOURCES: readonly PriceSource[] = Object.freeze([
  {
    key: "eksStandardSupportHour",
    offer: "AmazonEKS",
    usagetype: "AmazonEKS-Hours:perCluster",
    unit: "hours",
    per: 1,
    verified: false,
  },
  {
    key: "eksExtendedSupportHour",
    offer: "AmazonEKS",
    usagetype: "AmazonEKS-Hours:extendedSupport",
    unit: "hours",
    per: 1,
    verified: false,
  },
  {
    key: "inspectorEc2InstanceMonth",
    offer: "AmazonInspector2",
    usagetype: "Ec2InstanceMonth",
    unit: null,
    per: 1,
    verified: false,
  },
  {
    key: "inspectorEcrImageFirstScan",
    offer: "AmazonInspector2",
    usagetype: "EcrInitialScan",
    unit: null,
    per: 1,
    verified: false,
  },
  {
    key: "inspectorEcrImageRescan",
    offer: "AmazonInspector2",
    usagetype: "EcrRescan",
    unit: null,
    per: 1,
    verified: false,
  },
  {
    key: "inspectorLambdaFunctionMonth",
    offer: "AmazonInspector2",
    usagetype: "LambdaStandardMonth",
    unit: null,
    per: 1,
    verified: false,
  },
  {
    key: "inspectorLambdaCodeFunctionMonth",
    offer: "AmazonInspector2",
    usagetype: "LambdaCodeMonth",
    unit: null,
    per: 1,
    verified: false,
  },
  {
    key: "ecrStorageGbMonth",
    offer: "AmazonECR",
    usagetype: "TimedStorage-ByteHrs",
    unit: "GB-Mo",
    per: 1,
    verified: false,
  },
]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** The us-east-1 on-demand price of the first product whose usage type contains `usagetype`, or null. */
export function priceFrom(offer: unknown, src: Pick<PriceSource, "usagetype" | "unit">): number | null {
  if (!isObj(offer) || !isObj(offer.products) || !isObj(offer.terms) || !isObj(offer.terms.OnDemand)) return null;
  for (const [sku, product] of Object.entries(offer.products)) {
    if (!isObj(product) || !isObj(product.attributes)) continue;
    const a = product.attributes;
    const usage = typeof a.usagetype === "string" ? a.usagetype : "";
    // US East (N. Virginia): the file's own location word, or the USE1 usage prefix.
    const here = a.regionCode === "us-east-1" || a.location === "US East (N. Virginia)" || /^USE1-/.test(usage);
    if (!here || !usage.includes(src.usagetype)) continue;
    const terms = (offer.terms.OnDemand as Obj)[sku];
    if (!isObj(terms)) continue;
    for (const term of Object.values(terms)) {
      if (!isObj(term) || !isObj(term.priceDimensions)) continue;
      for (const dim of Object.values(term.priceDimensions)) {
        if (!isObj(dim) || !isObj(dim.pricePerUnit)) continue;
        if (src.unit !== null && typeof dim.unit === "string" && dim.unit.toLowerCase() !== src.unit.toLowerCase())
          continue;
        const usd = Number(dim.pricePerUnit.USD);
        if (Number.isFinite(usd) && usd >= 0) return usd;
      }
    }
  }
  return null;
}

export type PriceVerdict =
  | { readonly key: string; readonly status: "ok"; readonly ours: number; readonly aws: number }
  | { readonly key: string; readonly status: "differs"; readonly ours: number; readonly aws: number }
  | {
      readonly key: string;
      readonly status: "unchecked";
      readonly ours: number;
      readonly why: "no_offer" | "no_product";
    };

const near = (a: number, b: number): boolean => Math.abs(a - b) <= 0.005 + Math.abs(b) * 0.001;

/** Each source against the offers given (by offer code). Our figure and AWS's, or why it could not be checked. */
export function checkPrices(
  offers: Readonly<Record<string, unknown>>,
  sources: readonly PriceSource[] = PRICE_SOURCES,
  ours: Readonly<Record<string, number>> = VULN_PRICES as unknown as Record<string, number>,
): PriceVerdict[] {
  return sources.map((s): PriceVerdict => {
    const mine = ours[s.key] ?? Number.NaN;
    if (!Object.hasOwn(offers, s.offer)) return { key: s.key, status: "unchecked", ours: mine, why: "no_offer" };
    const aws = priceFrom(offers[s.offer], s);
    if (aws === null) return { key: s.key, status: "unchecked", ours: mine, why: "no_product" };
    const theirs = aws * s.per;
    return near(mine, theirs)
      ? { key: s.key, status: "ok", ours: mine, aws: theirs }
      : { key: s.key, status: "differs", ours: mine, aws: theirs };
  });
}

/** The process exit code: 1 when a price differs, or (strict) when any could not be checked. */
export function exitCodeOf(verdicts: readonly PriceVerdict[], strict: boolean): number {
  return verdicts.some((v) => v.status === "differs" || (strict && v.status === "unchecked")) ? 1 : 0;
}

export function reportLines(verdicts: readonly PriceVerdict[]): string[] {
  return verdicts.map((v) =>
    v.status === "unchecked"
      ? `unchecked ${v.key}: ours ${v.ours}; ${v.why === "no_offer" ? "its offer file was not given" : "no product matched its usage type"}`
      : `${v.status} ${v.key}: ours ${v.ours}, AWS ${v.aws}`,
  );
}

function main(argv: readonly string[]): number {
  const strict = argv.includes("--strict");
  const dir = argv.find((a) => !a.startsWith("--"));
  if (dir === undefined) {
    process.stderr.write("usage: check-vuln-prices.ts <directory of offer files> [--strict]\n");
    return 2;
  }
  const offers: Record<string, unknown> = {};
  for (const offer of new Set(PRICE_SOURCES.map((s) => s.offer))) {
    try {
      offers[offer] = JSON.parse(readFileSync(resolve(dir, `${offer}.json`), "utf8"));
    } catch {
      // Not given: reported as unchecked.
    }
  }
  const verdicts = checkPrices(offers);
  for (const line of reportLines(verdicts)) process.stdout.write(`${line}\n`);
  return exitCodeOf(verdicts, strict);
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  process.exitCode = main(process.argv.slice(2));
}
