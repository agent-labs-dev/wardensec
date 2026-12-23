import type { FoldState } from "../authority/kernel/fold.js";
import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { installedAiWords, installedInvestigationLanes } from "../authority/scanner-ai.js";
import { MODEL_LANE_NAMES, modelApprovalLines, modelLabel } from "../model/model-choice.js";
import { signedModelRuleDeclared } from "../model/scanner-route.js";
import { INSTALLED_AI_GRANT_RECORDED, INSTALLED_AI_UNAVAILABLE } from "../model/scanner-words.js";
import { escHtml } from "../render/html-escape.js";
import { laneChoice } from "./authority/model-target-form.js";
import { noticeBox } from "./components.js";
import type { LiveSnapshot } from "./model/cases.js";
import { signedLanePauseSentence } from "./words/agents.js";

export { installedAiWords } from "../authority/scanner-ai.js";

export function isAiSetting(key: string): boolean {
  return /^(?:llm|agents)\./.test(key);
}

export function inertAiSetting(state: FoldState | null, key: string): boolean {
  return (
    isAiSetting(key) &&
    (!signedModelRuleDeclared(state) ||
      key === "agents.models" ||
      key === "agents.allow_global_profile" ||
      key === "agents.budget.chat_day_usd")
  );
}

export const INSTALLED_AI_HEADING = "Model access";
export const MODEL_SETTINGS = "/settings?tab=agents";

export function installedAiLine(
  state?: FoldState | null,
  snapshot?: LiveSnapshot | null,
  page: "summary" | "agents" = "summary",
): string {
  const words = installedAiWords(state);
  if (!state || !signedModelRuleDeclared(state)) {
    return words === INSTALLED_AI_UNAVAILABLE
      ? noticeBox({
          tone: "info",
          className: "ai-unavailable",
          messageHtml: escHtml(words),
          next: { href: "/install#version", label: "Version details" },
        })
      : noticeBox({
          tone: "info",
          className: "ai-unavailable",
          messageHtml: escHtml(INSTALLED_AI_GRANT_RECORDED),
          next: { href: "/install/reference/version#ledger-rules", label: "Review ledger rules" },
        });
  }
  if (state.status !== "folded" || state.degraded !== null || !state.trust.current) {
    return noticeBox({
      tone: "info",
      messageHtml: escHtml(words),
      next: { href: "/install/reference/version#ledger-rules", label: "Review ledger rules" },
    });
  }
  if (page !== "agents") {
    return `<p class="muted">Fixed rules run by default. <a href="/agents">Review investigation lanes and access checks</a></p>`;
  }
  const paused = state.policy["llm.enabled"] === false;
  const enabled = installedInvestigationLanes(state);
  const description = paused
    ? "Model access is paused. An approver can resume access before choosing a model. Fixed rules keep running."
    : enabled
      ? words
      : "No investigation lane is enabled. Fixed rules run by default. To enable a lane, an approver chooses a Bedrock model, sets limits and signs the choice. Each signed choice runs one billed access check. Model findings are advisory.";
  const action = paused
    ? { href: "/settings/change/llm.enabled", label: "Review and resume model access" }
    : {
        href: "/settings/change/agents.model_target",
        label: enabled ? "Change a model or retry a paused check" : "Choose a model for a lane",
      };
  const message = noticeBox({ tone: "info", messageHtml: escHtml(description), next: action });
  const rows = LANES.map((role) => {
    const row = laneChoice(state.policy["agents.model_target"], role);
    const cell = `<th scope="row">${MODEL_LANE_NAMES[role]}</th>`;
    if (!row || row.target.kind === "off") return `<tr>${cell}<td>Off</td><td>—</td></tr>`;
    const target = row.target;
    const last = snapshot?.agent.lanes?.find(
      (l) => l.role === role && l.revision === row.ref.revision && l.model === target.invokeId,
    );
    const status =
      state.policy["llm.enabled"] === false
        ? "Paused by the installation’s model access setting."
        : !last || last.status === "waiting"
          ? "Waiting for the scanner to verify access and report the probe result."
          : snapshot?.agent.state === "tripped" || snapshot?.agent.state === "budget_reached"
            ? snapshot.agent.why
            : last.status === "ready"
              ? "Ready at the last scan. Probe passed."
              : signedLanePauseSentence(last.status, true);
    const usage = last?.usage;
    const price = target.caps.price;
    const dollars = (micros: number) => `$${(micros / 1_000_000).toFixed(6)}`;
    const spend = usage
      ? `${usage.day} UTC · ${usage.input} / ${target.caps.dayIn} input tokens · ${usage.output} / ${target.caps.dayOut} output tokens · ${price.mode === "strict" && usage.microusd !== null ? `${dollars(usage.microusd)} of ${dollars(price.dayMicrousd)} including reservations` : "Dollar total unknown"}`
      : "Usage has not been reported for this revision.";
    const detail = modelApprovalLines(row)
      .map((line) => `<li>${escHtml(line)}</li>`)
      .join("");
    return `<tr>${cell}<td><code>${escHtml(target.invokeId)}</code><br>${modelLabel(role, target)}<details><summary>Route and limits</summary><ul>${detail}</ul></details></td><td>${escHtml(status)}<p class="muted">${escHtml(spend)}</p></td></tr>`;
  }).join("");
  return `${message}<div class="scroll"><table class="models"><thead><tr><th>Investigation lane</th><th>Bedrock model</th><th>Access check</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

export function isRulesActivity(row: { readonly job: string }): boolean {
  return row.job === "code" || row.job === "defend";
}
