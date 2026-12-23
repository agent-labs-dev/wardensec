import type { LiveSnapshot, PlanView } from "../src/console/model/cases.js";

type AttackCase = LiveSnapshot["cases"][number];

function containPlan(snapshot: LiveSnapshot | null, attack: AttackCase | undefined): PlanView | undefined {
  return snapshot?.plans.find((p) => p.plan_id === attack?.response.contain_plan_id);
}

export function recordingEvents(main: LiveSnapshot, firstDraft: LiveSnapshot, earlySign: LiveSnapshot | null) {
  const attack = main.cases[0];
  const signed = containPlan(earlySign, earlySign?.cases[0])?.execution;
  return {
    firstCall: attack?.evidence.find((e) => e.id === "ev/ct-origin")?.at ?? null,
    laneHandoff: main.activity.find((a) => a.id === "act/lane")?.at ?? null,
    caseOpen: attack?.opened_at ?? null,
    planReady: containPlan(firstDraft, firstDraft.cases[0])?.plan.created ?? null,
    signed: signed?.signed_at ?? null,
    firstStep: signed?.steps.find((s) => s.n === 1)?.started_at ?? null,
    secondStep: signed?.steps.find((s) => s.n === 2)?.started_at ?? null,
  };
}

const DATA_READER = "a/fn-inv";
const DATA_READ = "ev/data-read";

export function dataReadEvent(attack: AttackCase) {
  return attack.evidence.find((e) => e.id === DATA_READ);
}

export function dataReaderTimes(main: AttackCase, earlySign: LiveSnapshot | null) {
  const read = dataReadEvent(main);
  const early = earlySign?.cases[0];
  const plan = containPlan(earlySign, early);
  const appeared = early?.actors.some((a) => a.actor_id === DATA_READER) ?? false;
  const targetEvidence = new Set(
    plan?.execution.steps.flatMap((run) => {
      const step = plan.plan.steps.find((s) => s.n === run.n);
      return run.status === "done" && step?.actor_ids.includes(DATA_READER) ? run.evidence : [];
    }),
  );
  const hold = appeared
    ? (early?.evidence.find(
        (e) => e.source === "defend_ledger" && (e.id === "ev/follow-fn-inv" || targetEvidence.has(e.id)),
      )?.at ?? null)
    : null;
  // Each time is named for the record it is read from: the read's own evidence, the case timeline entry that cites it,
  // the Defend ledger entry of the hold. The fixture holds no receipt time, so none is exported.
  return {
    read_status: read ? ("occurred" as const) : ("did_not_occur" as const),
    event_time_utc: read?.at ?? null,
    timeline_entry_utc: read ? (main.timeline.find((t) => t.cites.includes(read.id))?.at ?? null) : null,
    early_sign_reader:
      early === undefined ? ("unobserved" as const) : appeared ? ("occurred" as const) : ("did_not_occur" as const),
    hold_ledger_utc_early_sign: hold,
    post_hold_reads_count:
      hold === null
        ? null
        : (early?.evidence.filter((e) => e.name === "GetObject" && e.actor_ids.includes(DATA_READER) && e.at >= hold)
            .length ?? null),
  };
}

export function authorityTimes(
  records: readonly { seq: number; kind: string; lm: number }[],
  drills: readonly { case_id: string; marks?: { t0?: number | string } }[],
) {
  // The authority ledger's own record kinds (src/authority/kernel/record.ts): "genesis", then "keeper.confirm".
  const genesis = records.find((r) => r.kind === "genesis");
  const confirmation = records.find((r) => r.kind === "keeper.confirm");
  const asUtc = (time: number | string | undefined): string | null => {
    const ms = typeof time === "number" ? time : typeof time === "string" ? Date.parse(time) : NaN;
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
  };
  const genesisUtc = asUtc(genesis?.lm);
  const confirmedUtc = asUtc(confirmation?.lm);
  const practice = drills.map((r) => ({ case_id: r.case_id, at_utc: asUtc(r.marks?.t0) }));
  const complete = confirmedUtc !== null && practice.length > 0 && practice.every((p) => p.at_utc !== null);
  return {
    genesis,
    confirmation,
    genesisUtc,
    confirmedUtc,
    practice,
    practiceAfterConfirmation:
      complete && confirmedUtc !== null ? practice.every((p) => p.at_utc !== null && p.at_utc > confirmedUtc) : null,
  };
}

export function chatFrameAt(
  track: { keys: readonly number[]; frames: readonly Record<string, Record<string, string>>[] },
  at: number,
) {
  for (let index = track.keys.length - 1; index >= 0; index--) {
    const time = track.keys[index];
    if (time === undefined || time > at) continue;
    const body = track.frames[index]?.[""]?.data;
    return body ? { at: time, body } : null;
  }
  return null;
}
