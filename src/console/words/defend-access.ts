// The words the console says where Defend is locked: every release carries Defend, and only a Defend licence unlocks
// it.

export const DEFEND_ACCESS_WORDS = Object.freeze({
  title: "Defend is locked on this install",
  /** The Defend page's state tile beside its title, as it says On or Off; the card under it says the rest. */
  tile: "Locked",
  what: "Defend contains an attack while it happens: for each case it prepares a response plan (deactivate the keys the attacker created, block the identities they used, isolate an instance), each step checked live against its target, time-boxed and undone by itself, and runs nothing until one of the people who approve signs it with a passkey.",
  locked:
    "This install needs a Defend licence. An approver can then turn on Defend in Settings. Turning it on does not approve a plan or standing order.",
  setup_intro:
    "Defend prepares a plan to contain an attack. Review which keys to deactivate, identities to block or instances to isolate. Each action has a time limit.",
  setup_approval:
    "An approver can turn on Defend in Settings after adding a Defend license. A person must sign a plan or standing order before Defend can act.",
  setup_link_note: "The link opens the new deployment form without sending your license ID.",
  unlicensed:
    "Your license does not include Defend now. Defend starts nothing new; what it holds ends at its own time.",
  preview_lede: "These plans are previews. A Defend license is required to sign or run them.",
  no_previews: "No case has a plan to show yet.",
  previews_title: "Plans Defend would have prepared",
  request: "Get a Defend licence",
  unlock: "Unlock Defend to run this plan",
  unlock_note: "This is the plan Defend would run for this case. Without a Defend licence it cannot be signed or run.",
  demo: "View the recorded demo",
  link_note:
    "The link opens the new deployment form in your Warden account without sending your licence ID. Choose Defend if available. For an existing deployment, check its licence in Deployments first.",
  refused_title: "Defend is locked",
  refused:
    "Defend turns on only with a Defend licence, and this install has none, so nothing was written. Settings › Defend shows how to get a licence.",
  preview_dry: "Live check: not run.",
  preview_box: (box: string) => `Would last ${box}, then end by itself.`,
  preview_held: "waits for a second reading",
  preview_now: "would run when signed",
  plan_line: (steps: number) => `${steps} ${steps === 1 ? "step" : "steps"}`,
});
