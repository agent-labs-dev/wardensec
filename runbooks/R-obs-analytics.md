# R-obs-analytics — a daily or monthly rollup is missing

Warden keeps daily and monthly rollups of what it found and how fast. None of it is evidence and none of it can change
a policy, suppress a finding or mark anything safe. This code says a period has no rollup it can trust.

| Code | What it claims |
|---|---|
| `ANALYTICS_GAP` | A closed day or month has no rollup, or its rollup is marked incomplete or unsealed. |

Every step below is **read-only**. Set once per shell: `R=<home region>`, `B=<state bucket>`, `ID=<InstallId>`, `P="wardensec/$ID"`.

## `ANALYTICS_GAP`

**What it claims.** A day or a month closed and there is no rollup for it, or the rollup says it is incomplete, or the
next run has not yet sealed it. The figures for that period are drawn hatched. It is never a run state. Low.

**Decide.** A gap after an outage of the analytics step fills itself: the next eligible run writes the missing rollup.
A gap that stays across several runs is the step failing; its log line says why.

**It is over when** the period has a sealed, complete rollup.
