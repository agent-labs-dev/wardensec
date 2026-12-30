# R-obs-notify — a report did not reach a target, or was not sent as built

The run's push step delivers every report Warden sends: run mail and notices to the `wardensec-notice` topic, the
same notices to every Slack channel the signed channel set holds, and the daily letter to both. A delivery that fails
is tried again on later runs for 24 hours. Each target's history is in the run record's `delivery` block and in the
delivery book at `$P/notify/delivery.json`. Silence is never a delivery state, so each of these raises a code.

| Code | What it claims |
|---|---|
| `REPORT_UNDELIVERED` | A target the push step sends to has received nothing for 24 hours. |
| `REPORT_WITHHELD` | A report was not sent as built: the outbound safety gate withheld it, the target was refused, or its retries ran out. |

Both codes show on the board, and each one first raised in a run is counted in the run record's `obs.undelivered_new`.
The hub alarm `wardensec-undelivered-new` pages on that count through the pager topic, which is not a delivery
channel, so when every channel is silenced or failing the failure still reaches a person.

Every step below is **read-only**. Set once per shell: `R=<home region>`, `B=<state bucket>`, `ID=<InstallId>`, `P="wardensec/$ID"`.

## `REPORT_UNDELIVERED`

**What it claims.** The finding's subject is a target id: `notice` for the notice topic, or a channel id from the
signed channel set. Every delivery to it since the time in the record's `failing_since` has failed or been refused, for
at least 24 hours. Mail and the other channels still carry what they can. High.

**Is it real.**

```sh
aws s3 cp "s3://$B/$P/notify/delivery.json" - | jq '.targets'
aws sns list-subscriptions-by-topic --region "$R" \
  --topic-arn "arn:aws:sns:$R:<account>:wardensec-notice"
```

The last few deliveries name their reason in closed words: `network`, `status`, `resolve`, `publish`, `url`, `address`.

**Decide.** `publish` is the topic refusing the scanner: read CloudTrail for `SetTopicAttributes` on
`wardensec-notice`. `url` or `address` is a Slack address that fails validation: the receiver moved.
`network` or `status` is the receiver itself.

**Fix.** Fix the receiver, or replace the channel with a signed `witness.channels` record and stage its new address.
Never edit the delivery book: it is never trusted as evidence, and the next run's record is what counts.

**It is over when** a delivery to the target lands; the next run raises none.

## `REPORT_WITHHELD`

**What it claims.** The subject is the message kind and why: `gate` (the notification gate refused the body and the
fixed withheld message went in its place), `target` (the target was refused by the URL or address rule), or `given_up`
(24 hours of retries ran out). Nothing was dropped silently. High.

A subject that starts with `case_alert.` is about Under attack and Blinded alerts. It names the destination, `email` or a
channel id from the signed channel set, then what happened:

| Subject ends in | What happened |
|---|---|
| `failed` | All 8 tries of an alert failed, the last of them in the last 24 hours. The earlier tries can be older. |
| `refused` | The safety check held back an alert's details in the last 24 hours. Settings › Alerts says whether a fixed alert was accepted in its place. That alert carries the case reference and the Notice ID. When the check holds back those too, the email says only that a message was held back, and Slack gets nothing. With no acceptance recorded, treat the alert as not delivered. v0.1.0 kept no time for a refusal, so one it made is raised for 24 hours after its last scan. |
| `waiting` | An alert has waited 3 hours or more. No address or signing key is staged for the channel, the scan could not read its record or prove that it is the only sender, or no scan ran. |

`case_alert.record.full` means the alert record is out of room, by its size or by the number of alerts, cases or scans it
lists. Emails go first: an alert to a Slack channel or webhook can be late, or be dropped once its email was accepted. The
log line `push.notify.undelivered` with reason `CASE_ALERT_RECORD_FULL` counts the dropped ones.
When many scans cannot be read in full, the newest of them lose their case lists first. An alert then goes without
waiting for those scans, so it can come before the news of an earlier one.

**Is it real.** Read the record's `delivery` block for `withheld` and `given_up`, and the run's log for `push.mail`
and `push.slack`. For `case_alert.` subjects, open Settings › Alerts: it lists each alert, its tries and its outcome.

**Decide.** `gate` means the outbound safety check (`neverPost`) blocked the report body. The report is in your console. Open
it yourself and read it there. `target` and `given_up` follow `REPORT_UNDELIVERED`.

**Fix.** Nothing in the environment for `gate`; report a repeat as a product defect with the code the withheld message
named. For the others, fix the target as above. For `waiting`, stage the channel's address, and for a signed webhook its
signing key, or start a scan if none ran. For a signed webhook that `failed`, make its
receiver answer 2xx to messages of type `wardensec.case`; any other answer is a failed try. For `case_alert.` subjects,
read the case in the console now: its alert may have reached nobody.

**It is over when** 24 hours pass with nothing withheld, no case alert has waited 3 hours, and the alert record has room.
