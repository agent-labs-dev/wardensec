# R-obs-plane — the alarms, the notice, the metrics endpoint or the log level are not as released

Warden's observability plane is what tells a person something is wrong: the hub's metric filters and alarms, the
`wardensec-notice` topic, the scrape receipts, and the scanner's log level. These codes say part of
it is not as the release shipped it. Silencing the product must raise an alarm, so each change here raises a code of
its own.

| Code | What it claims |
|---|---|
| `OBSERVE_ALARM_DRIFT` | A metric filter, an alarm or the notice subscription differs from the release. |
| `NOTICE_UNSUBSCRIBED` | No confirmed subscriber on `wardensec-notice`. |
| `OBS_METRICS_FORWARDED` | A metric stream or an observability link sends the `Wardensec` namespaces out of the account. |
<!-- hosting:eks -->
| `OBS_ENDPOINT_DOWN` | The metrics pod exists and is not ready, or its scrape receipts stopped. |
<!-- /hosting:eks -->
| `OBS_RECEIPT_EARLY` | A scrape receipt was written outside its window. |
| `METRICS_UNSCRAPED` | A registered scraper token has not scraped for two hours. |
| `LOG_OVERRIDE` | The break-glass log level is set. |
| `LABEL_REFUSED` | A metric label value outside its closed list was folded to `other`. |

Every step below is **read-only**. Set once per shell: `R=<home region>`, `B=<state bucket>`, `ID=<InstallId>`, `P="wardensec/$ID"`.

## `OBSERVE_ALARM_DRIFT`

**What it claims.** Each run reads the hub's Warden metric filters, alarms and the notice subscription and compares
them with the release. One differs: removed, re-pointed, a threshold or period changed, an action dropped. The finding
names which. The Watchdog checks the same objects from outside. Medium.

**Is it real.**

```sh
aws cloudwatch describe-alarms --region "$R" --alarm-name-prefix wardensec-
aws logs describe-metric-filters --region "$R" --log-group-name "/wardensec/ledger/$ID"
```

**Decide.** Read CloudTrail for `PutMetricAlarm`, `DeleteAlarms`, `PutMetricFilter` or `DeleteMetricFilter` and note the
principal. A change you made by hand is still drift: the alarm is part of the release.

**Fix.** Re-apply the hub stack from the release through the same path you installed it. Never edit the alarm in place
to match.

**It is over when** the next run reads the release's filters and alarms.

## `NOTICE_UNSUBSCRIBED`

**What it claims.** The `wardensec-notice` topic, which carries early warnings, has no confirmed subscriber. The setup
subscribes the notice address (the pager address when none was given); this code means the subscription was never
confirmed or was removed. Low.

**Is it real.**

```sh
aws sns list-subscriptions-by-topic --region "$R" \
  --topic-arn "arn:aws:sns:$R:<account>:wardensec-notice"
```

**Fix.** Confirm the subscription mail, or re-apply the hub stack so the signed notice address is subscribed again.

**It is over when** a confirmed subscriber exists.

## `OBS_METRICS_FORWARDED`

**What it claims.** A CloudWatch metric stream or an observability access link exports the `Wardensec` namespaces, or
every namespace, out of the hub account. Warden's default metrics are chosen so that nothing in them tells a reader
what was found, but they leave the account all the same. The finding's subject is `stream` or `link`. Low.

**Is it real.**

```sh
aws cloudwatch list-metric-streams --region "$R"
aws oam list-links --region "$R"
```

**Decide.** A stream your monitoring team set up on purpose is fine; leave it. One nobody can name is worth asking about.

**It is over when** the stream or link is explained or removed.

<!-- hosting:eks -->
## `OBS_ENDPOINT_DOWN`

**What it claims.** This code is reserved for the Prometheus metrics endpoint. The shipped chart does not deploy
that endpoint or use `observe.endpoint` (see `docs/reference/METRICS.md`). If you see the code, check the installed
release and the alert source before investigating a metrics workload. Restore any drift through the install service.

<!-- /hosting:eks -->

## `OBS_RECEIPT_EARLY`

**What it claims.** Each scrape receipt under `obs/receipts/` must be written between the end of its hour and 15 minutes
after. One was written at another time. Receipts written ahead of time are how somebody keeps a dead scrape looking
alive, so this is a tamper signal. High.

**Is it real.**

```sh
aws s3api list-object-versions --region "$R" --bucket "$B" --prefix "$P/obs/receipts/"
```

Compare each receipt's `LastModified` with the hour its key names.

**Decide.** Read CloudTrail for `PutObject` on the key and note the principal. Check that the writer matches the released metrics reader.

**It is over when** the writer is explained and the next receipts land in their windows.

## `METRICS_UNSCRAPED`

**What it claims.** A scraper token you registered has not scraped for two hours, whatever else scraped. Low; medium
after six hours. A scraper deleted and replaced by a loop that keeps receipts green looks exactly like this.

**Is it real.** The health page lists each registered token with its last scrape.

**Decide.** Check that your monitoring stack's scrape job still exists and still holds the token. A token for a scraper
you retired should be unregistered, not left to raise this.

**It is over when** the token scrapes again or is unregistered.

## `LOG_OVERRIDE`

**What it claims.** `WARDEN_LOG_LEVEL` is set on a Warden process. It is a break-glass override of the level
Warden runs at (`info`): it never stops a start, but it is recorded in the run's ledger block
(`obs.log_override`), it fails the `log.override` integrity check, and it pages. High.

<!-- hosting:eks -->
**Is it real.**

```sh
kubectl -n wardensec get cronjobs,deployments -o yaml | grep -n WARDEN_LOG_LEVEL
```

**Decide.** If you set it during an incident, finish and remove it. If nobody can say who set it, treat it as a change to
Warden outside its release: read the cluster audit log for the change and note the principal.

**Fix.** Remove the variable through the GitOps hand-off. Every process then logs at `info` again. There is no signed
setting for the level in this release: this variable is the only way to change it, for as long as an incident needs it.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
**Read first.** In Amazon ECS, inspect the task definition and each affected task's environment for `WARDEN_LOG_LEVEL`. Read CloudTrail for the task definition registration and service change. Restore the released task definition through the install service. Every process then logs at `info` again.
<!-- /hosting:ecs -->

**It is over when** no Warden process carries the variable.

## `LABEL_REFUSED`

**What it claims.** A metric label value was not in its closed list and was folded to `other`. Labels never carry text
from the environment; a value outside the list is usually a name from the environment that reached an encoder, and folding it is
the protection working. Info.

**Decide.** Nothing to do in the environment. If it repeats, it is a product defect worth reporting with the label key from
the finding; never the value.

**It is over when** the run raises none.
