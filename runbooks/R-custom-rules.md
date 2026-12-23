# R-custom-rules — a rule you or a pack wrote did not run as written

These codes are about the rules written in WDC1: the customer rules an approver signed on the Rules page (`CR-` ids) and
the rules of the adopted vendor pack (`P-` ids). None of them touches Warden's own code rules, which always run
first, with their own budget, and never wait for these. Each finding names the rule id and version; open the rule on
the Rules page to see it.

| Code | What it claims |
|---|---|
| `CUSTOM_RULE_BUDGET` | A rule, or its group, would have spent more than its budget in this run, so it was skipped and what it watches is marked unobserved. |
| `CUSTOM_WINDOW_FULL` | A count rule's own window reached its ceiling, so that rule stopped counting for the rest of the cycle and is marked unobserved. |
| `CUSTOM_RULE_NOISY` | A rule posted more than 200 new findings in one run; the rest are counted in this one finding. |
| `CUSTOM_RULE_INVALID` | A rule's signed body is one the scanner refuses, or its severity differs from the entry that enabled it. |
| `CUSTOM_RULE_STALE` | A newly adopted release changed a field the rule reads; the rule is unobserved until it is updated. |
| `CUSTOM_RULE_CHANGED` | Under a newly adopted release, the rule's own test records give a different answer than when it was signed. |

Every step below is read-only.

## `CUSTOM_RULE_BUDGET`

**What it claims.** Over this run's records, the rule's cost estimate was above 200,000 node evaluations, or its group
(customer rules, or the pack's rules) had spent its 5 million evaluations or its 2 seconds of CPU. The rule did not run
and everything it watches is unobserved for this run, never clean.

**What to do.** On the Rules page, narrow the rule: fewer conditions, or a kind with fewer records. If many rules share
the group's budget, turn off rules you can retire.

## `CUSTOM_WINDOW_FULL`

**What it claims.** A rule that counts events over a window kept so many of them that its own window reached its
ceiling. That rule alone stopped counting for the rest of the cycle and what it watches is unobserved, never clean. The
carried window of the vendor live-event rules and the other written rules are not touched.

**What to do.** On the Rules page, narrow the rule: a shorter window, or a more specific event. If the volume is the
attack, open the events the rule matches in the case it belongs to.

## `CUSTOM_RULE_NOISY`

**What it claims.** The rule matched more than 200 records it had not matched before. The first 200 are on the board;
the finding states how many more there were.

**What to do.** Usually the rule is broader than meant. Use "Edit" to narrow it, or "Turn off" while you decide.

## `CUSTOM_RULE_INVALID`

**What it claims.** The scanner refused the rule's signed body (it names the refusal code), or the body's severity is
not the severity the signed entry carries. The rule did not run.

**What to do.** Open the rule and sign it again from the wizard; the wizard shows the refusal's sentence.

## `CUSTOM_RULE_STALE`

**What it claims.** The release you adopted removed or changed a field this rule reads ("This rule reads a field this
release changed; open it to update"). The rule is unobserved until an approver signs an updated version.

**What to do.** Open the rule; the wizard marks the field that changed.

## `CUSTOM_RULE_CHANGED`

**What it claims.** The rule still validates, but replaying its captured test records under the new release gives a
different answer for at least one of them. Medium: the rule runs, and may now match more or less than before.

**What to do.** Open the rule and run its preview; sign it again once the matches are what you expect.
