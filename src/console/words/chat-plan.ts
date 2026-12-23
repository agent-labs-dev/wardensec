// the words the chat says around a plan and the proposal rows it drafted.

export const CHAT_PLAN_WORDS = Object.freeze({
  viewer_signs: "An approver signs this plan with their passkey.",
  expired: "This plan expired unsigned; nothing in it runs. Ask again for the plan the case has now.",
  proposals_head: "Fixes drafted for this case, not applied",
  proposals_review: "Review and sign on Harden",
  proposals_none_written:
    "The fixes this answer names are not on Harden yet. They appear there once the agent writes them; nothing is applied until you sign.",
  proposals_more: (n: number) => `${n} more on Harden.`,
  // "Block them" before the case has its plan says when it will, and where it will be.
  pending_head: "The plan to stop the attack is not ready yet.",
  pending_eta: (n: number) => (n > 0 ? `It should be ready in about ${n} s.` : "It should be ready any moment."),
  pending_eta_template: "It should be ready in about {n} s.",
  // The countdown above says when; the note makes no promise a plan's own clock can break.
  pending_note: "Fixed code drafts it from the case's records. Nothing runs until an approver signs it.",
  pending_link: "Open the case's response",
  // The chat's first line, before any question. The plan promise is said only where a plan can be shown.
  empty: "Ask in plain words about what Warden sees.",
  empty_plan: "Ask in plain words. Ask it to stop something and it shows the plan, ready to sign.",
  // The chat page's line under its title, by what the chat can do now: no open case, an open case with Defend not on
  // (nothing can be signed to stop it), an open case with Defend on.
  lede_calm: "Ask what to fix first, or what changed on your accounts.",
  lede_case: "Ask what is happening and what is at risk.",
  lede_stop: "Ask what is happening, or tell Warden what to stop.",
});
