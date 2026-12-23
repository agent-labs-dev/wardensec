import { z } from "zod";
import {
  CHECK_IDS,
  CHECK_STATUSES,
  type CheckAnswer,
  type CheckId,
  MAX_TOPIC_RECIPIENTS,
  REASONS,
  RECIPIENT_HINT,
  RECIPIENT_STATES,
} from "../../checks/catalogue.js";
import { parseUnknown } from "../../json/parse.js";
import { IsoDateTime } from "../../model/primitives.js";
import { isStateError, StateError } from "../../state/errors.js";
import {
  type DetailFailure,
  DetailReadError,
  detailDeadline,
  detailReason,
  readDetails,
} from "../../state/optional-details.js";
import type { ListingFailure } from "../../state/s3.js";
import { readStoredMerge, storedCondition } from "../../state/stored-merge.js";
import type { CheckFailure } from "../checks.js";

export const CHECK_FAILURES: readonly [CheckFailure, ...CheckFailure[]] = [
  "unconfigured",
  "denied",
  "throttled",
  "unavailable",
  "invalid_response",
  "function_error",
];

const CheckItemSchema = z.strictObject({
  subject: z.string().regex(/^[A-Za-z0-9_.:/@+=,-]{1,256}$/),
  detail: z
    .string()
    .regex(/^[A-Za-z0-9_.:/@+=,-]{1,256}$/)
    .optional(),
  status: z.enum(["done", "needed", "not_needed", "unknown"]),
  reason: z.enum(REASONS),
});

const EmailRecipientSchema = z.strictObject({
  hint: z.string().regex(RECIPIENT_HINT),
  state: z.enum(RECIPIENT_STATES),
});

export const CheckAnswerSchema = z.strictObject({
  check: z.enum(CHECK_IDS),
  status: z.enum(CHECK_STATUSES),
  source: z.enum(["aws", "scanner", "gate"]).nullable(),
  at: IsoDateTime.nullable(),
  seen_at: IsoDateTime.optional(),
  items: z.array(CheckItemSchema).max(200),
  email_recipients: z
    .strictObject({
      "wardensec-pager": z.array(EmailRecipientSchema).max(MAX_TOPIC_RECIPIENTS).optional(),
      "wardensec-notice": z.array(EmailRecipientSchema).max(MAX_TOPIC_RECIPIENTS).optional(),
    })
    .optional(),
  probes: z
    .strictObject({
      used: z.number().int().min(0),
      limit_reached: z.boolean(),
    })
    .optional(),
});

/** Older timestamp-keyed records have no sequence. */
export const InstallCheckRecord = z.strictObject({
  check: z.enum(CHECK_IDS),
  at: IsoDateTime,
  started_at: IsoDateTime.optional(),
  sequence: z.int().nonnegative().optional(),
  answer: CheckAnswerSchema.nullable(),
  failure: z.enum(CHECK_FAILURES).optional(),
});
export type InstallCheckRecord = z.infer<typeof InstallCheckRecord>;

export const MAX_INSTALL_CHECK_HISTORY = 20;
export const INSTALL_CHECK_RETENTION_DAYS = 30;
const CHECK_HISTORY_BYTES = 256 * 1024;
const INSTALL_CHECKS_DIR = "console/runs/.install-checks";
export function installCheckDir(prefix: string, check: CheckId): string {
  return `${prefix}/${INSTALL_CHECKS_DIR}/${check}/`;
}

export function parseInstallCheckRecord(text: string): InstallCheckRecord | null {
  try {
    const parsed = InstallCheckRecord.safeParse(parseUnknown(text));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

export interface InstallChecksStore {
  readonly prefix?: string;
  listKeys?(
    dir: string,
    opts?: { maxPages?: number; keepPartial?: true },
  ): Promise<{ keys: string[]; complete: boolean; failure?: ListingFailure }>;
  getBytes?(key: string, maxBytes?: number): Promise<Uint8Array | null>;
  getBytesWithEtag?(key: string, maxBytes?: number): Promise<{ bytes: Uint8Array; etag: string } | null>;
  putBytesConditional?(
    key: string,
    bytes: Uint8Array,
    contentType: string,
    cond: { ifNoneMatch: true } | { ifMatch: string },
  ): Promise<void>;
}

export type HistoryFailure = DetailFailure | "listing incomplete" | "missing continuation" | "unexpected check";

export interface InstallCheckRecordInput {
  readonly check: CheckId;
  readonly at: string;
  readonly started_at?: string;
  readonly answer: CheckAnswer | null;
  readonly failure?: CheckFailure;
}

export function installCheckProblem(row: InstallCheckRecord, check: CheckId, ring = false): HistoryFailure | undefined {
  if (row.check !== check || (row.answer && row.answer.check !== check)) return "unexpected check";
  if (ring && row.sequence === undefined) return "invalid fields";
  return undefined;
}

function newestFirst(a: InstallCheckRecord, b: InstallCheckRecord): number {
  return Date.parse(b.at) - Date.parse(a.at) || (b.sequence ?? 0) - (a.sequence ?? 0);
}

/** Compare and swap the oldest slot so concurrent writers cannot claim the same sequence. */
export async function writeInstallCheckRecord(
  store: InstallChecksStore,
  record: InstallCheckRecordInput,
  reportMalformed?: (slot: number) => void,
): Promise<boolean> {
  if (!store.prefix || !store.getBytesWithEtag || !store.putBytesConditional) return false;
  const checked = InstallCheckRecord.parse(record);
  if (installCheckProblem(checked, record.check, false)) throw new DetailReadError("invalid fields");
  const deadline = detailDeadline();
  const directory = `${store.prefix}/console/install-checks/${checked.check}/`;
  for (let attempt = 0; attempt < MAX_INSTALL_CHECK_HISTORY; attempt++) {
    const slots = await Promise.all(
      Array.from({ length: MAX_INSTALL_CHECK_HISTORY }, (_, n) =>
        readStoredMerge(
          () => store.getBytesWithEtag?.(`${directory}slot-${n}.json`, CHECK_HISTORY_BYTES) ?? Promise.resolve(null),
          (slot) => {
            const row = parseInstallCheckRecord(Buffer.from(slot.bytes).toString("utf8"));
            if (!row || installCheckProblem(row, checked.check, true)) throw new DetailReadError("invalid fields");
            return row;
          },
          deadline,
        ),
      ),
    );
    const prior = slots.map(({ value, reason }, n) => {
      if (reason) reportMalformed?.(n);
      return value ?? null;
    });
    const sequence = 1 + Math.max(-1, ...prior.map((row) => row?.sequence ?? -1));
    const malformed = slots.findIndex((slot) => slot.reason !== undefined);
    const empty = malformed >= 0 ? malformed : prior.indexOf(null);
    const oldest = prior.reduce((index, row, n) => {
      const current = prior[index];
      return row && current && newestFirst(row, current) > 0 ? n : index;
    }, 0);
    const n = empty >= 0 ? empty : oldest;
    const row = InstallCheckRecord.parse({ ...checked, sequence });
    if (prior[n] && newestFirst(row, prior[n]) > 0) {
      throw new StateError("STATE_PRECONDITION_FAILED", "Install check completed before the retained history");
    }
    const held = slots[n];
    try {
      await store.putBytesConditional(
        `${directory}slot-${n}.json`,
        Buffer.from(JSON.stringify(row)),
        "application/json",
        storedCondition(held?.etag ?? null),
      );
      return true;
    } catch (error) {
      if (!isStateError(error, "STATE_PRECONDITION_FAILED")) throw error;
    }
  }
  throw new StateError("STATE_PRECONDITION_FAILED", "Install check history remained contended");
}

/** Read the newest install check results kept for one check, newest first (at most 20). */
export async function readInstallCheckHistoryFor(
  store: InstallChecksStore,
  check: CheckId,
  limit = MAX_INSTALL_CHECK_HISTORY,
  unread?: (reason: HistoryFailure, slot?: string) => void,
): Promise<InstallCheckRecord[]> {
  if (store.prefix === undefined || typeof store.listKeys !== "function" || typeof store.getBytes !== "function") {
    return [];
  }
  const get = store.getBytes.bind(store);
  const list = store.listKeys.bind(store);
  const entries = async (dir: string, label: string, maxPages: number) => {
    try {
      const page = await list(dir, { maxPages, keepPartial: true });
      if (page.failure) {
        const { page: number, reason } = page.failure;
        if (!unread) throw new DetailReadError(reason === "missing continuation" ? "invalid fields" : reason);
        unread(reason, number === 1 ? label : `${label} page ${number}`);
      } else if (!page.complete) {
        if (!unread) throw new DetailReadError("read failed");
        unread("listing incomplete", label);
      }
      return page.keys;
    } catch (error) {
      const reason = detailReason(error);
      if (!unread) throw new DetailReadError(reason);
      unread(reason, label);
      return [];
    }
  };
  const [listed, ring] = await Promise.all([
    entries(installCheckDir(store.prefix, check), "earlier history listing", 1),
    entries(`${store.prefix}/console/install-checks/${check}/`, "current history listing", MAX_INSTALL_CHECK_HISTORY),
  ]);
  const legacy = listed
    .filter((k) => /\/\d{14}-.*\.json$/.test(k))
    .sort()
    .slice(0, MAX_INSTALL_CHECK_HISTORY);
  const keys = [...legacy, ...ring.filter((k) => /\/slot-(?:[0-9]|1[0-9])\.json$/.test(k))];
  const rows = await Promise.all(
    keys.map(async (key) => {
      const read = await readDetails(InstallCheckRecord, () => get(key, CHECK_HISTORY_BYTES));
      if ("reason" in read) {
        if (!unread) throw new DetailReadError(read.reason);
        unread(read.reason, key.split("/").at(-1));
        return null;
      }
      const slot = key.split("/").at(-1);
      const problem = installCheckProblem(read.value, check, slot?.startsWith("slot-") ?? false);
      if (problem) unread?.(problem, slot);
      if (problem === "invalid fields") return null;
      return { row: read.value, misplaced: problem === "unexpected check" };
    }),
  );
  return rows
    .filter((r) => r !== null)
    .sort((a, b) => Number(a.misplaced) - Number(b.misplaced) || newestFirst(a.row, b.row))
    .slice(0, Math.min(MAX_INSTALL_CHECK_HISTORY, limit))
    .map(({ row }) => row)
    .sort(newestFirst);
}

/** Read the newest kept history for every check id. */
export async function readInstallCheckHistory(
  store: InstallChecksStore,
  limit = MAX_INSTALL_CHECK_HISTORY,
  unread?: (id: CheckId, reason: HistoryFailure, slot?: string) => void,
): Promise<Partial<Record<CheckId, readonly InstallCheckRecord[]>>> {
  if (store.prefix === undefined || typeof store.listKeys !== "function" || typeof store.getBytes !== "function") {
    return {};
  }
  const pairs = await Promise.all(
    CHECK_IDS.map(
      async (id): Promise<[CheckId, readonly InstallCheckRecord[]]> => [
        id,
        await readInstallCheckHistoryFor(
          store,
          id,
          limit,
          unread && ((reason, slot) => unread(id, reason, slot)),
        ).catch((error) => {
          if (!unread) throw error;
          unread(id, detailReason(error));
          return [];
        }),
      ],
    ),
  );
  const out: Partial<Record<CheckId, readonly InstallCheckRecord[]>> = {};
  for (const [id, rows] of pairs) {
    if (rows.length > 0) out[id] = rows;
  }
  return out;
}
