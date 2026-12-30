# R-obs-sight — Warden stopped seeing part of the environment

Silence is not health. These three codes say that a part of the environment went quiet because Warden stopped reading
it, or was never reading it, not because nothing happened there. All are high and go to the page. None can be
suppressed.

| Code | What it claims |
|---|---|
| `FAMILY_UNOBSERVED_STREAK` | An event family was `unobserved` in three full runs in a row. |
| `FINDING_LOST_SIGHT` | A high or critical finding closed because Warden stopped reading what it was about. |
| `SCOPE_GAP_NEW` | A place Warden knows exists, and does not read, appeared since the previous run. |

Every step below is **read-only**. Set once per shell: `R=<home region>`, `RUN=<the run id the finding names>`.

## `FAMILY_UNOBSERVED_STREAK`

**What it claims.** An event family (a kind of CloudTrail or cluster audit event a rule reads) had no source Warden
could read in each of the last three full runs. `unobserved` is not zero: zero is a source read and empty, while
`unobserved` means the source was never read. Every rule that reads that family has been blind for those runs. The
threshold, three runs, is `coverage.families.streak`. High.

**Is it real.** The health page's coverage table shows each family's state per run. The run's completeness receipts say
why a source was not read: a denied read, a missing trail, a stopped data source.

**Decide and fix.** Follow the receipt to its cause. A denied read is [`R-14`](R-14.md). A trail or an audit log that
was turned off is [`R-03`](R-03.md). A family you have chosen not to send (an audit log off by signed choice) is a
declared gap: record it as one through a signed policy change, and the streak stops counting it.

**It is over when** the family is observed in a full run, or is declared.

## `FINDING_LOST_SIGHT`

**What it claims.** A high or critical finding disappeared from the board, and the reason is not that it was fixed: the
run that closed it could no longer read the thing it was about. Warden closes such a finding as `lost_sight`, never
`resolved`, and counts it apart from time to resolve. High.

**Is it real.** The finding's close names the run and the reason. Read that run's completeness receipts for the account,
region or cluster the finding was about.

**Decide.** Treat the finding as still open until you can see the thing again. Losing sight of a critical finding is the
shape an intruder who holds the finding's subject would want: check that the read was not removed by the same principal
the finding named.

**Fix.** Restore the read (the receipt says what failed); the next run that can read the subject either reopens the
finding or closes it as resolved.

**It is over when** the subject is read again and the finding has a real close.

## `SCOPE_GAP_NEW`

**What it claims.** Warden knows of a place it does not read, and the previous run did not hold that place as
unwatched. The finding's subject says which kind: `account` (an organization account outside the signed scope),
`region` (a region the account has enabled that the scan does not cover) or `cluster` (a cluster the account's EKS
listing returned that the register excludes). `account_more`, `region_more` and `cluster_more` sit on the hub and count
the places past the first 25 of a kind; each is named on its own the next run that sees it new. An intruder works where
nothing reads, so a new region, a new account or a new cluster outside the watch is the place to look first. High.

**Is it real.** The run's coverage block lists every unwatched place. Check whether the place was created on purpose:
the region opt-in, the account creation or the cluster creation in the trail of the account that owns it, and who
made it.

**Decide and fix.** A place that should be watched is brought into scope through a signed scope change in the console
(accounts, regions, or the cluster register). A place you have chosen not to watch stays unwatched and stays counted:
it is not raised again while it stays unwatched. A place nobody made on purpose is an incident: start at
[`R-01`](R-01.md).

**It is over when** the place is in scope and read, or the next run holds it as unwatched.

## `SCAN_BUDGET_TRUNCATED`

**What it claims.** One of the scan's per-run read budgets ran out before a collector finished, so part of the environment
was not read this run. The finding names the budget (`budget.api_calls_per_account`, `budget.bytes_per_collector`,
`budget.insights_gb_per_run` or `sensors.eks_audit_gb_per_run`) and what was not read: the collector, the account and
the region or cluster. Medium. The budgets are settings: their values, and who signed them, are on Settings, Watching,
Schedule, Details.

One name is not a setting: `scan.software_read` is the full scan's read of running software and images (Amazon Inspector,
ECS, ECR, Systems Manager, Lambda and Elastic Beanstalk), which stops at its own time or call limit. Each finding names
one Region it did not finish. Known vulnerabilities there are held as not observed, never closed.

**Is it real.** The run's completeness receipt for that collector says PARTIAL with the budget as its reason, or, for
the cluster audit read, says where coverage starts.

**Decide and fix.** If the environment has grown, raise the budget on Settings with its dollar line in view: a raise within
the cost rule is one signature; a large raise waits. If one account or cluster is unusually noisy, narrow the watch
scope instead, or leave the budget and accept the gap for that scope: it stays on the board every run it happens.
For `scan.software_read`, raising a budget does not help: check that no Region answers slowly or throttles, raise the
Regions read at once (`budget.region_concurrency`) if the account uses many, and report it when it stays for two days.

**It is over when** a run reads the scope within its budget.
