import { PROOF_BOUNDS } from "../authority/kernel/kinds/proof.js";
import {
  type DrillStatement,
  PLAN_HOLD_S,
  PROOF_STATEMENT_RULES,
  validateProofStatement,
} from "../authority/words/proof-statement.js";

function scriptJson(v: unknown): string {
  return JSON.stringify(v)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

const MOVE_WORDS: Readonly<Record<string, string>> = {
  read: "reads",
  user: "decoy users",
  key: "decoy keys",
  role: "decoy roles",
};

function durationOf(s: number): string {
  if (s < 60) return `${s} s`;
  if (s < 3600) return s % 60 === 0 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 60)} min ${s % 60} s`;
  const m = Math.floor((s % 3600) / 60);
  return m === 0 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 3600)} h ${m} min`;
}

/** The exact statement lines the signer page renders, including coverage, open findings and worst timings. */
export function signerStatementLines(st: DrillStatement): string[] {
  const known = PROOF_STATEMENT_RULES.drills.find((k) => k.sha256 === st.drill.sha256);
  if (!known) throw new RangeError("unknown test run");
  const reads = st.steps.find((s) => s.move === "read")?.made ?? 0;
  const made = st.steps.reduce((n, s) => n + (s.move === "read" ? 0 : s.made), 0);
  const refused = st.steps.reduce((n, s) => n + s.refused_by_your_controls, 0);
  const out = [
    `${known.title} · ${st.window.first_move.slice(0, 10)} · the statement names ${st.subject.domain}, not checked against its DNS record`,
    `${made} decoys made by the test run caller in ${st.drill.sessions} sessions, after ${reads} reads${
      refused > 0 ? `; ${refused} moves refused by the company's own controls` : ""
    }`,
  ];
  for (const s of st.steps) {
    let line = `${MOVE_WORDS[s.move]}: seen ${s.seen} of ${s.made}, not seen ${s.made - s.seen}`;
    if (s.first_seen_s !== null) {
      line += `, first after ${durationOf(s.first_seen_s)}`;
      if (s.worst_seen_s !== null) line += `, last after ${durationOf(s.worst_seen_s)}`;
    }
    if (s.contained !== null) {
      line += ` · contained ${s.contained} of ${s.made} by signed standing orders, not contained ${s.made - s.contained}`;
      if (s.median_contained_s !== null) {
        line += `, median ${durationOf(s.median_contained_s)}`;
        if (s.worst_contained_s !== null) line += `, worst ${durationOf(s.worst_contained_s)}`;
      }
      if ((s.held_for_a_person ?? 0) > 0) {
        line += ` · held for a person ${s.held_for_a_person} (${s.held_reasons
          .map((r) => PROOF_STATEMENT_RULES.holdReasons[r])
          .join(", ")})`;
      }
    }
    out.push(line);
  }
  if (!st.defend.on) out.push("Defend off: this Proof shows what was seen, and contains nothing.");
  const c = st.caller;
  let caller = c.seen_s === null ? "the caller: not seen" : `the caller: seen after ${durationOf(c.seen_s)}`;
  if (st.defend.caller_plan === "defend_off") caller += ", not locked out (Defend off)";
  else if (st.defend.caller_plan === "not_signed") caller += ", not locked out (no plan signed)";
  else if (c.in_force_s === null) caller += `, a plan signed after ${durationOf(c.signed_s ?? 0)}, not locked out`;
  else {
    caller += `, locked out by a signed plan after ${durationOf(c.in_force_s)}`;
    if (c.in_force_s - (c.signed_s ?? 0) >= PLAN_HOLD_S) caller += " (includes a 15-minute hold)";
  }
  out.push(caller);
  out.push(st.first_notice_s === null ? "no notice sent" : `first notice after ${durationOf(st.first_notice_s)}`);
  out.push(`other Warden acts during the test run: ${st.other_acts}`);
  out.push(`cleanup: ${st.cleanup.made} made, ${st.cleanup.removed} removed at ${st.cleanup.verified_at}`);
  out.push(
    `coverage: ${st.coverage.accounts_watched} of ${st.coverage.accounts_in_org} accounts watched, ${st.coverage.regions} Regions · trail ${st.coverage.trail_ok ? "OK" : "check failed"}`,
  );
  out.push(
    `open findings: ${st.open_findings.critical} critical, ${st.open_findings.high} high, ${st.open_findings.medium} medium, ${st.open_findings.low} low`,
  );
  out.push(
    `release ${st.release.version} · on ${st.hosting.toUpperCase()} · issued ${st.validity.issued.slice(0, 10)} · expires ${st.validity.expires.slice(0, 10)}`,
  );
  return out;
}

/** The offline Proof words, ported for the signer. The signer has no DNS binding. */
export const STATEMENT_LINES_JS = `  var PROOF_RULES = __PROOF_RULES__;
  var PROOF_ORDER_BOUNDS = __PROOF_ORDER_BOUNDS__;
  var checkStatement = __CHECK_STATEMENT__;
  var MOVE_WORDS = { read: 'reads', user: 'decoy users', key: 'decoy keys', role: 'decoy roles' };
  function durationOf(s) {
    if (s < 60) return s + ' s';
    if (s < 3600) return s % 60 === 0 ? Math.floor(s / 60) + ' min' : Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
    var m = Math.floor((s % 3600) / 60);
    return m === 0 ? Math.floor(s / 3600) + ' h' : Math.floor(s / 3600) + ' h ' + m + ' min';
  }
  function statementResultLines(st) {
    var known = PROOF_RULES.drills.find(function (k) { return k.sha256 === st.drill.sha256; });
    var reads = st.steps.find(function (s) { return s.move === 'read'; }).made;
    var made = st.steps.reduce(function (n, s) { return n + (s.move === 'read' ? 0 : s.made); }, 0);
    var refused = st.steps.reduce(function (n, s) { return n + s.refused_by_your_controls; }, 0);
    var out = [
      known.title + ' · ' + st.window.first_move.slice(0, 10) + ' · the statement names ' + st.subject.domain + ', not checked against its DNS record',
      made + ' decoys made by the test run caller in ' + st.drill.sessions + ' sessions, after ' + reads + ' reads' +
        (refused > 0 ? '; ' + refused + " moves refused by the company's own controls" : '')
    ];
    st.steps.forEach(function (s) {
      var line = MOVE_WORDS[s.move] + ': seen ' + s.seen + ' of ' + s.made + ', not seen ' + (s.made - s.seen);
      if (s.first_seen_s !== null) {
        line += ', first after ' + durationOf(s.first_seen_s);
        if (s.worst_seen_s !== null) line += ', last after ' + durationOf(s.worst_seen_s);
      }
      if (s.contained !== null) {
        line += ' · contained ' + s.contained + ' of ' + s.made + ' by signed standing orders, not contained ' + (s.made - s.contained);
        if (s.median_contained_s !== null) {
          line += ', median ' + durationOf(s.median_contained_s);
          if (s.worst_contained_s !== null) line += ', worst ' + durationOf(s.worst_contained_s);
        }
        if (s.held_for_a_person > 0)
          line += ' · held for a person ' + s.held_for_a_person + ' (' +
            s.held_reasons.map(function (r) { return PROOF_RULES.holdReasons[r]; }).join(', ') + ')';
      }
      out.push(line);
    });
    if (!st.defend.on) out.push('Defend off: this Proof shows what was seen, and contains nothing.');
    var c = st.caller;
    var caller = c.seen_s === null ? 'the caller: not seen' : 'the caller: seen after ' + durationOf(c.seen_s);
    if (st.defend.caller_plan === 'defend_off') caller += ', not locked out (Defend off)';
    else if (st.defend.caller_plan === 'not_signed') caller += ', not locked out (no plan signed)';
    else if (c.in_force_s === null) caller += ', a plan signed after ' + durationOf(c.signed_s) + ', not locked out';
    else {
      caller += ', locked out by a signed plan after ' + durationOf(c.in_force_s);
      if (c.in_force_s - c.signed_s >= __PLAN_HOLD__) caller += ' (includes a 15-minute hold)';
    }
    out.push(caller);
    out.push(st.first_notice_s === null ? 'no notice sent' : 'first notice after ' + durationOf(st.first_notice_s));
    out.push('other Warden acts during the test run: ' + st.other_acts);
    out.push('cleanup: ' + st.cleanup.made + ' made, ' + st.cleanup.removed + ' removed at ' + st.cleanup.verified_at);
    out.push('coverage: ' + st.coverage.accounts_watched + ' of ' + st.coverage.accounts_in_org + ' accounts watched, ' +
      st.coverage.regions + ' Regions · trail ' + (st.coverage.trail_ok ? 'OK' : 'check failed'));
    out.push('open findings: ' + st.open_findings.critical + ' critical, ' + st.open_findings.high + ' high, ' +
      st.open_findings.medium + ' medium, ' + st.open_findings.low + ' low');
    out.push('release ' + st.release.version + ' · on ' + st.hosting.toUpperCase() + ' · issued ' +
      st.validity.issued.slice(0, 10) + ' · expires ' + st.validity.expires.slice(0, 10));
    return out;
  }
`
  .replace("__PROOF_RULES__", () => scriptJson(PROOF_STATEMENT_RULES))
  .replace("__PROOF_ORDER_BOUNDS__", () => scriptJson(PROOF_BOUNDS))
  .replace("__CHECK_STATEMENT__", () => validateProofStatement.toString())
  .replace("__PLAN_HOLD__", String(PLAN_HOLD_S));
