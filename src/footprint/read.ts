import { AwsError, safeErrorCode } from "../awslite/http.js";
import { AwsCallError } from "../install/aws-call.js";
import { sha256Hex } from "../model/primitives.js";
import { errorInfo } from "../obs/errors.js";
import { redactString } from "../redact/log-text.js";
import { detailDeadline, readDetails, resolveOutcome, unavailableDetails } from "../state/optional-details.js";
import { InventoryExtras, inventoryKey } from "./record.js";

// The newest install inventory in the state bucket: the one object the console's Footprint page, the CLI's `footprint`
// and the uninstall plan all read.

/** The slice of the state store the reader needs. */
export interface InventoryStore {
  readonly baseInventoryOnly?: true;
  /** The keys under one directory of the instance's prefix, whole. */
  listKeys(
    dir: string,
    opts?: { maxPages?: number; keepPartial?: true },
  ): Promise<{ keys: string[]; complete: boolean; failedPage?: number }>;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
  getBytesWithEtag?(
    key: string,
    maxBytes: number,
    needEtag: boolean,
  ): Promise<{ bytes: Uint8Array; extras?: string } | null>;
  readonly prefix: string;
}

export const NO_SCAN_INVENTORY = "No full scan has written an install inventory yet.";

/** The stable code each footprint refusal prints, as `stopped (CODE):`. */
export type FootprintCode =
  | "FOOTPRINT_NO_HUB"
  | "FOOTPRINT_NOT_YET"
  | "FOOTPRINT_UNREAD"
  | "AFTER_UNINSTALL_JOURNAL"
  | "AFTER_UNINSTALL_UNREAD";

export class FootprintReadError extends Error {
  readonly code: FootprintCode;
  readonly basePresent: boolean;
  constructor(
    message: string,
    options: ErrorOptions & { readonly code?: FootprintCode; readonly basePresent?: boolean } = {},
  ) {
    super(message, options);
    this.code = options.code ?? "FOOTPRINT_UNREAD";
    this.basePresent = options.basePresent ?? false;
  }
}

export function footprintReadReason(error: unknown): string {
  const info = errorInfo(error);
  if (error instanceof AwsCallError || error instanceof AwsError) return redactString(safeErrorCode(error.code));
  return info.name === "other" || info.name === "Error" ? info.error_class.replaceAll("_", " ") : info.name;
}

function failedRead(action: string, error: unknown): FootprintReadError {
  if (error instanceof FootprintReadError) return error;
  return new FootprintReadError(`${action} failed (${footprintReadReason(error)}).`, { cause: error });
}

const MAX_INVENTORY_BYTES = 8 * 1024 * 1024;
const KEY = /\/footprint\/([0-9A-HJKMNP-TV-Z]{26})\.json$/;

/** The reader both the console (`deps.footprint`) and the CLI (`read`) take: the newest stored inventory, or null. */
export function newestInventory(store: InventoryStore, showPartial = false): () => Promise<unknown> {
  return async () => {
    const listed = await store
      .listKeys(`${store.prefix}/footprint/`, {
        maxPages: 20,
        ...(showPartial && { keepPartial: true }),
      })
      .catch((e: unknown) => {
        throw failedRead("s3:ListBucket for the inventory prefix", e);
      });
    const listingGap = listed.complete
      ? undefined
      : listed.failedPage === undefined
        ? "The inventory listing is incomplete."
        : `Inventory listing page ${listed.failedPage} could not be read.`;
    if (listingGap && !showPartial) {
      throw new FootprintReadError(
        "s3:ListBucket returned an incomplete inventory listing. Run warden footprint again.",
      );
    }
    const newest = listed.keys
      .flatMap((k) => {
        const id = KEY.exec(k)?.[1];
        return id === undefined || k !== `${store.prefix}/${inventoryKey(id)}` ? [] : [{ k, id }];
      })
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .at(-1);
    if (newest === undefined) {
      if (listingGap) throw new FootprintReadError(listingGap);
      return null;
    }
    const object = await (store.getBytesWithEtag
      ? store.getBytesWithEtag(newest.k, MAX_INVENTORY_BYTES, false)
      : store.getBytes(newest.k, MAX_INVENTORY_BYTES).then((bytes) => bytes && { bytes, extras: undefined })
    ).catch((e: unknown) => {
      throw failedRead("s3:GetObject for the newest inventory", e);
    });
    if (object === null)
      throw new FootprintReadError("s3:GetObject did not return the listed inventory. Run warden footprint again.");
    // Handed back as stored: the console and the CLI re-validate it, and an object that is not the shape is "could not
    // read" there, which is not the same as "none written yet".
    const { bytes } = object;
    let base: unknown;
    try {
      base = JSON.parse(Buffer.from(bytes).toString("utf8"));
    } catch {
      throw new FootprintReadError(
        "The newest inventory is not valid JSON. Run warden footprint again after the next full scan.",
      );
    }
    if (!base || typeof base !== "object") return base;
    const shown = listingGap ? { ...base, inventory_listing_gap: listingGap } : base;
    if (store.baseInventoryOnly || object.extras === "empty") return shown;
    const deadline = detailDeadline();
    const reference = await resolveOutcome(
      object.extras,
      (id) => store.getBytes(`${store.prefix}/${inventoryKey(id)}.outcome.json`, 1024),
      deadline,
      newest.id,
    );
    const reason = unavailableDetails(reference);
    if (reason) return { ...shown, certificate_details_unread: reason };
    if (reference && !/^[0-9a-f]{64}$/.test(reference))
      return { ...shown, certificate_details_unread: "invalid reference" };
    const key = `${newest.k}.${reference ?? sha256Hex(bytes)}.extras.json`;
    if (!reference && !listed.keys.includes(key)) return shown;
    const details = await readDetails(InventoryExtras, () => store.getBytes(key, 64 * 1024), reference, deadline);
    return { ...shown, ...("value" in details ? details.value : { certificate_details_unread: details.reason }) };
  };
}
