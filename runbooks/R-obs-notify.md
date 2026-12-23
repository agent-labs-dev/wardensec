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

**Is it real.** Read the record's `delivery` block for `withheld` and `given_up`, and the run's log for `push.mail`
and `push.slack`.

**Decide.** `gate` means the outbound safety check (`neverPost`) blocked the report body. The report is in your console. Open
it yourself and read it there. `target` and `given_up` follow `REPORT_UNDELIVERED`.

**Fix.** Nothing in the environment for `gate`; report a repeat as a product defect with the code the withheld message
named. For the others, fix the target as above.

**It is over when** 24 hours pass with nothing withheld.
