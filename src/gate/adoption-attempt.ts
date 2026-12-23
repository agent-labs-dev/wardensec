import type { Driven, HeadKubeDeps } from "./adopt.js";
import { GATE_CODES, type GateCode } from "./codes.js";
import {
  bucketUnionRecords,
  HandsApplyAnswer,
  HandsApplyRequest,
  headKubeApply,
  readKubeBirths,
  settleAcknowledgedUnion,
} from "./kube/apply.js";
import { attemptCode, attemptKey, beginAttempt, UNKNOWN_ATTEMPT, writerPending } from "./record-refusal.js";

/** Keep the immutable attempt outside the replan: a partial apply can change the next plan's hash. */
export async function adoptionAttempt(
  head: HeadKubeDeps,
  record: string | null,
  step: string,
  run: (head: HeadKubeDeps) => Promise<Driven>,
): Promise<Driven> {
  if (!record) return run(head);
  const waiting = (detail: typeof UNKNOWN_ATTEMPT | "could not record the attempt", token: string | null): Driven => ({
    ok: false,
    code: attemptCode(detail),
    detail,
    kube_plan_sha256: token,
  });
  for (let index = 0; ; index++) {
    const key = attemptKey(record, `${step}-${index}`);
    const started = await head.store.get(key);
    if (started !== null) {
      const token = JSON.parse(Buffer.from(started).toString()).token;
      if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return waiting(UNKNOWN_ATTEMPT, null);
      const reply = await head.store.get(`${key}.result`);
      const status = reply === null ? null : Buffer.from(reply).toString();
      // Older attempts could report a union before the handoff. A creation receipt is
      // sufficient to resume that exact plan, never to reapply it or resume a narrow.
      if (step.startsWith("union-") && (status === null || status === "union")) {
        const unions = bucketUnionRecords(head.store);
        try {
          if ((status === null || !(await unions.completed(token))) && (await readKubeBirths(head.store, token))) {
            const resumed = await headKubeApply(
              {
                ...head,
                unions,
                replan: () => Promise.reject(new Error(UNKNOWN_ATTEMPT)),
              },
              { plan_sha256: token, phase: "union", resume_only: true },
            );
            if (!resumed.ok) {
              const issue = resumed.refusals[0];
              return issue ? { ok: false, ...issue, kube_plan_sha256: token } : waiting(UNKNOWN_ATTEMPT, token);
            }
            await head.store.putIfAbsent(`${key}.result`, Buffer.from("union"));
            return { ok: true, kube_plan_sha256: token };
          }
        } catch {
          return waiting(UNKNOWN_ATTEMPT, token);
        }
      }
      if (status === null) return waiting(UNKNOWN_ATTEMPT, token);
      if (status === "union") {
        const result = await settleAcknowledgedUnion(
          head.invoke,
          bucketUnionRecords(head.store),
          token,
          head.controllers,
        );
        const issue = result.refusals[0];
        if (issue) return { ok: false, ...issue, kube_plan_sha256: token };
      } else if (status !== "narrow") {
        if (!GATE_CODES.includes(status as GateCode)) return waiting(UNKNOWN_ATTEMPT, token);
        if (writerPending(status as GateCode)) continue;
        return { ok: false, code: status as GateCode, detail: status, kube_plan_sha256: token };
      }
      return { ok: true, kube_plan_sha256: token };
    }
    let uncertain: Driven | null = null;
    let handoff = false;
    const result = await run({
      ...head,
      async invoke(payload) {
        const request = HandsApplyRequest.safeParse(JSON.parse(payload));
        if (!request.success) return head.invoke(payload);
        const { kube_plan_sha256: token, phase } = request.data;
        const issue = await beginAttempt(head.store, key, token);
        uncertain = waiting(issue ?? UNKNOWN_ATTEMPT, token);
        if (issue) throw new Error(issue);
        const raw = await head.invoke(payload);
        const parsed = HandsApplyAnswer.safeParse(JSON.parse(raw));
        if (
          !parsed.success ||
          parsed.data.phase !== phase ||
          parsed.data.kube_plan_sha256 !== token ||
          parsed.data.progress.unconfirmed
        )
          throw new Error(UNKNOWN_ATTEMPT);
        // The claim stays unanswered until the measured refusal is durable. A later census
        // cannot reconstruct this reply.
        const refusal = parsed.data.ok ? undefined : parsed.data.refusals[0];
        if (refusal?.evidence) {
          uncertain = null;
          return raw;
        }
        const status = parsed.data.ok ? phase : parsed.data.refusals[0]?.code;
        if (!status) throw new Error(UNKNOWN_ATTEMPT);
        // headKubeApply persists the creation receipt before dispatching ownership.
        handoff = parsed.data.ok && parsed.data.births !== undefined;
        if (!handoff) await head.store.putIfAbsent(`${key}.result`, Buffer.from(status));
        uncertain = null;
        return raw;
      },
    });
    if (handoff && result.ok) {
      try {
        await head.store.putIfAbsent(`${key}.result`, Buffer.from("union"));
      } catch {
        return waiting("could not record the attempt", result.kube_plan_sha256);
      }
    }
    return uncertain ?? result;
  }
}
