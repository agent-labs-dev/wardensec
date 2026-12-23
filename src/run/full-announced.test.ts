import { describe, expect, it } from "vitest";
import { fnd } from "../diff/__fixtures__/records.js";
import type { RunId } from "../model/index.js";
import type { FindingsBoard, PostRecord } from "../state/s3.js";
import { fullAnnounced, fullAnnouncedOn } from "./full-announced.js";
import { announcedOn, elsewhereOf } from "./log-announced.js";

const INSTANCE = "wardensec";
const R1 = "01J9Q3ZK2M7HX8ABCDEFGHJKM1" as RunId;
const ref = (n: number) => `t/5b0c1d2e-3f40-4a51-8b62-${String(n).padStart(12, "0")}`;
const board = (run_id: RunId, findings: FindingsBoard["findings"], instance_id = INSTANCE): FindingsBoard =>
  ({ schema_version: "1", run_id, instance_id, report_hash: "0".repeat(64), findings }) as unknown as FindingsBoard;
const delivered = { push_status: 200 } as unknown as PostRecord;

const sweep = fnd("V-018", [{ ref: ref(1), fields: ["event_name"] }], {
  mode: "log",
  first_seen: "2026-09-08T04:00:00Z",
});
const burstRow = (bursts: number, first: string, last: string) => ({
  ...sweep,
  facts: { ...sweep.facts, bursts, first_burst_at: first, last_burst_at: last, announced_burst_at: last },
});
const other = fnd("V-002", [{ ref: ref(2), fields: ["event_name"] }], { mode: "log" });

describe("the burst rows the full scan's newest board told, for an hourly check", () => {
  const row = burstRow(2, "2026-09-08T03:41:31Z", "2026-09-08T05:25:16Z");
  const read = (b: FindingsBoard | Error | null, post: PostRecord | null = delivered) =>
    fullAnnounced(
      {
        getPost: () => Promise.resolve(post),
        getFindings: () => (b instanceof Error ? Promise.reject(b) : Promise.resolve(b)),
      },
      R1,
      INSTANCE,
    );

  it("takes each row that counts bursts, with the burst told and the row's count, first and latest burst", async () => {
    const out = await read(board(R1, [row, other]));
    expect([...(out ?? [])]).toEqual([
      [
        sweep.fingerprint,
        {
          first_seen: "2026-09-08T04:00:00Z",
          announced_burst_at: "2026-09-08T05:25:16Z",
          prior: { bursts: 2, first: "2026-09-08T03:41:31Z", last: "2026-09-08T05:25:16Z" },
        },
      ],
    ]);
    expect(elsewhereOf(out)).toEqual([
      { fingerprint: sweep.fingerprint, bursts: 2, first: "2026-09-08T03:41:31Z", last: "2026-09-08T05:25:16Z" },
    ]);
  });

  it("takes nothing from a full scan whose notice was not confirmed delivered, or from no full scan", async () => {
    expect((await read(board(R1, [row]), null))?.size).toBe(0);
    expect(
      (
        await fullAnnounced(
          {
            getPost: () => Promise.reject(new Error("unused")),
            getFindings: () => Promise.reject(new Error("unused")),
          },
          null,
          INSTANCE,
        )
      )?.size,
    ).toBe(0);
  });

  it("is unread for a board it cannot read, of another run or another instance", async () => {
    expect(await read(new Error("refused"))).toBeNull();
    expect(await read(null)).toBeNull();
    expect(await read(board("01J9Q3ZK2M7HX8ABCDEFGHJKM2" as RunId, [row]))).toBeNull();
    expect(await read(board(R1, [row], "other"))).toBeNull();
  });

  it("takes no row that entered the board as baseline and was never told", () => {
    const { announced_burst_at: _told, ...quiet } = row.facts;
    expect(fullAnnouncedOn([{ ...row, facts: quiet }]).size).toBe(0);
  });
});

describe("the count a row's boards hold, whichever board was read first", () => {
  const early = burstRow(1, "2026-09-08T03:41:31Z", "2026-09-08T03:41:31Z");
  const late = { ...burstRow(2, "2026-09-08T03:41:31Z", "2026-09-08T05:25:16Z"), state: "CHANGED" as const };
  // A board that read only the second burst, its read cut by its page budget.
  const cut = burstRow(1, "2026-09-08T05:25:16Z", "2026-09-08T05:25:16Z");

  it("is the newest board's count from the earliest first burst", () => {
    for (const order of [
      [[early], [late]],
      [[late], [early]],
    ]) {
      expect(announcedOn(order).get(sweep.fingerprint)?.prior).toEqual({
        bursts: 2,
        first: "2026-09-08T03:41:31Z",
        last: "2026-09-08T05:25:16Z",
      });
    }
    // Two boards with the same latest burst: the one that counted more; a row whose read lost the first burst takes it
    // back from the other.
    expect(announcedOn([[cut], [late]]).get(sweep.fingerprint)?.prior).toEqual({
      bursts: 2,
      first: "2026-09-08T03:41:31Z",
      last: "2026-09-08T05:25:16Z",
    });
  });
});
