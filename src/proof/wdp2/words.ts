import type { DrillStatement } from "../drill/statement.js";
import { HOLD_REASON_WORDS, KNOWN_DRILLS, PLAN_HOLD_S } from "./format.js";

// The words a verified wd.proof/2 statement allows (PROOF-DESIGN section 3, "Words"). They name the drill and its
// version, the date, the domain, what the drill made, what was seen and contained and how fast, what happened to the
// caller, the release and the expiry. They always show what was not seen or not contained, even when that is 0. They
// never say more than the drill's moves show, never compare, and never use a word on the refused list (words.test.ts).
// A statement that did not verify has no words. The stand-alone verifier prints the same lines (its words function;
// the vector test holds the two equal).
//
// The domain is the statement's claim until the online DNS check binds the seal's key to it: an offline check never
// binds it, so its first line names the domain as a claim and is no "Warden Proof · <domain>" heading. A page that
// has made the DNS check and seen it pass asks for the bound lines.

const MOVE_NAMES: Readonly<Record<string, string>> = {
  read: "reads",
  user: "decoy users",
  key: "decoy keys",
  role: "decoy roles",
};

/** Seconds as people read them: 40 s, 3 min 10 s, 2 min, 1 h 5 min. */
export function duration(s: number): string {
  if (s < 60) return `${s} s`;
  if (s < 3600) return s % 60 === 0 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 60)} min ${s % 60} s`;
  const m = Math.floor((s % 3600) / 60);
  return m === 0 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 3600)} h ${m} min`;
}

/**
 * The lines a verified statement allows, in order. `domainBound` only when the DNS record for the statement's domain
 * was checked and lists the seal's key. Throws for a statement no verifier passed (an unknown drill).
 */
export function proofWords(st: DrillStatement, domainBound: boolean): string[] {
  const known = KNOWN_DRILLS.find((k) => k.sha256 === st.drill.sha256);
  if (known === undefined) throw new RangeError("words are for a verified statement of a known test run");
  const reads = st.steps.find((s) => s.move === "read")?.made ?? 0;
  const made = st.steps.filter((s) => s.move !== "read").reduce((n, s) => n + s.made, 0);
  const refused = st.steps.reduce((n, s) => n + s.refused_by_your_controls, 0);
  const date = st.window.first_move.slice(0, 10);
  const out = [
    domainBound
      ? `Warden Proof · ${st.subject.domain} · ${known.title} · ${date} · self-run in its own AWS account`
      : `${known.title} · ${date} · the statement names ${st.subject.domain}, not checked against its DNS record`,
    `${made} decoys made by the test run caller in ${st.drill.sessions} sessions, after ${reads} reads` +
      (refused > 0 ? `; ${refused} moves refused by the company's own controls` : ""),
  ];
  for (const s of st.steps) {
    let line = `${MOVE_NAMES[s.move]}: seen ${s.seen} of ${s.made}, not seen ${s.made - s.seen}`;
    if (s.first_seen_s !== null) line += `, first after ${duration(s.first_seen_s)}`;
    if (s.contained !== null) {
      line += ` · contained ${s.contained} of ${s.made} by signed standing orders, not contained ${s.made - s.contained}`;
      if (s.median_contained_s !== null) line += `, median ${duration(s.median_contained_s)}`;
      if ((s.held_for_a_person ?? 0) > 0)
        line += ` · held for a person ${s.held_for_a_person} (${s.held_reasons.map((r) => HOLD_REASON_WORDS[r]).join(", ")})`;
    }
    out.push(line);
  }
  if (!st.defend.on) out.push("Defend off: this Proof shows what was seen, and contains nothing.");
  const c = st.caller;
  let caller = c.seen_s === null ? "the caller: not seen" : `the caller: seen after ${duration(c.seen_s)}`;
  if (st.defend.caller_plan === "defend_off") caller += ", not locked out (Defend off)";
  else if (st.defend.caller_plan === "not_signed") caller += ", not locked out (no plan signed)";
  else if (c.in_force_s === null) caller += `, a plan signed after ${duration(c.signed_s ?? 0)}, not locked out`;
  else {
    caller += `, locked out by a signed plan after ${duration(c.in_force_s)}`;
    // The hold is claimed only when the signed times show it: in force at least 15 minutes after the signing.
    if (c.in_force_s - (c.signed_s as number) >= PLAN_HOLD_S) caller += " (includes a 15-minute hold)";
  }
  out.push(caller);
  out.push(st.first_notice_s === null ? "no notice sent" : `first notice after ${duration(st.first_notice_s)}`);
  out.push(`other Warden acts during the test run: ${st.other_acts}`);
  out.push(`cleanup: ${st.cleanup.made} made, ${st.cleanup.removed} removed at ${st.cleanup.verified_at}`);
  out.push(
    `release ${st.release.version} · on ${st.hosting.toUpperCase()} · issued ${st.validity.issued.slice(0, 10)} · expires ${st.validity.expires.slice(0, 10)}`,
  );
  return out;
}
