# Publish or withdraw a signed test result

Who this is for: an operator with a working Warden install who wants to publish (or withdraw) a signed test
result (`.wdproof`). Everyone else can skip this page; installation and daily operation live in
[operations](operations.md).

Start with a signed `.wdproof` file and a working Warden install. Put the signed file in its own directory and run the commands from that directory. Save signer downloads there too. You need a passkey listed in the signed file. Before submitting, set up the DNS records described below.

Your AWS session reads the install’s signed records, its release evidence and its run history. Reading the run history requires `logs:DescribeLogStreams` and `logs:GetLogEvents` on the install’s ledger log group.

## Publish

```sh
warden authority sign-offline --publication result.wdproof
```

The command checks the signed file and shows what goes public, including per-move detection and containment timings, coverage, open findings and limits. Anyone can download the signed file and the approval, including the account IDs, Region, install and approver IDs, public keys, and signing host. Read the disclosure before typing `publish`.

Open the signing link, use your passkey, then save the signed response in this directory and give its relative path to the command. The command records the approval in the install. The file stays private while the approval is pending and while it waits to take effect; recording an approval does not submit anything.

On an install with multiple approvers, the approval stays pending until another approver signs. While it is pending, an approver can veto or cancel it. With the second signature, the approval takes effect at once and you can submit the file. There is no veto or cancellation window after it takes effect.

On a solo install, the 1-hour hold starts right away and the command prints when it ends; you can cancel the waiting approval during the hold. The approval takes effect when that hold ends.

Only after the approval has taken effect, run:

```sh
warden authority submit --publication result.wdproof
```

A cancellation recorded after the last check cannot stop a request already sent, so withdraw the public result if that happens.

This invocation uses a fresh operator session to read the ledger again. It checks the original approval and the hold before sending. The command prints the public address after it reads back the matching signed publication. If the connection fails, rerun the same command. It checks the public record before retrying the write.

The service checks DNS before publishing. Set one TXT record under `_wardensec-proof.<domain>` for each signing key in the file, in the form `v=wdp2; key=<fingerprint>`. `warden authority sign-offline --publication result.wdproof` prints the record name and the exact value for every signing key on its `DNS key record` line. Do not use a CNAME.

## Withdraw

```sh
warden authority submit --withdrawal result.wdproof
```

Use a passkey from the signed file that is still listed in the domain’s DNS. Sign at the link shown, save the response beside the signed file, and give its relative path to the command. The command submits the signed withdrawal and reads back the public address.

Keep at least one approver’s key from the file in DNS while the result is public. Without access to a listed approver’s key still in DNS, you cannot withdraw. The public page marks the record Withdrawn and keeps the signed file downloadable.
