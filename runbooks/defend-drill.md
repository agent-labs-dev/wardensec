# defend-drill — the install dry runs, and what a dry run proves

A dry run is a Defend act with `drill: true`. The verifier checks and authorizes it for real, mints the real
credentials, runs every step as a dry run, writes `drill_passed` and changes nothing. Its mail says **TEST RUN** in its
first word (the verifier's closed list of first words keeps that one); an action that executed says **ACTED**. An approver who rehearsed and receives ACTED knows within a minute that a
page lied about what was signed.

## When

- **At install.** Defend's setup ends with one dry run per approver, through the second reading the signed policy names:
  the four words from the Warden e-mail by default, or a signature from the terminal under
  `assurance.second_path: terminal`. The `/defend` page lists each approver and the dry run the verifier passed for them.
- **After a change** to the approvers, their passkeys, the confirmation address or the second-reading policy.
- **Whenever** an approver wants to see the path work before they need it.

## Do

1. Open any finding with a Contain panel, ask for a plan, and on the review page choose **Dry run it: nothing changes**
   instead of **Sign with your passkey**. The signing page says it is a dry run before you touch the key.
2. Do the second reading exactly as you would for a real act. A dry run goes through it and skips the hold, because it
   changes nothing: type the four words from the mail on the action page, or have the terminal signature pasted on the
   shared review.
3. Check the mail: heading TEST RUN, the action id and check words the same as the page. On `/defend`, your row shows the
   act and when it passed.

## If it does not pass

| What you see | What it means |
|---|---|
| The mail never came | the confirmation address or its subscription is wrong; the action page's field still waits. The action expires unused |
| Mail says ACTED | stop. A page rendered a dry run and a real act was signed. Freeze the passkey that signed ([`R-freeze`](R-freeze.md)) and read the action's page and [`defend-undo`](defend-undo.md) |
| Refused: "class", "expired", "key class" | the dry run found what a real act would have hit. Fix it now, while nothing is at stake |
| `/defend` says no dry run after TEST RUN arrived | the page reads only the verifier's `drill_passed` verdicts; reload once the verifier has written it |
