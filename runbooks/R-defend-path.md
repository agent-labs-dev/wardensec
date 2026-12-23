# R-defend-path — someone new can change Defend's code

In one account no organization policy stands between an administrator and Defend's two functions, the verifier
(`wardensec-defend`) and the signer (`wardensec-signer`). Whoever may update their code, configuration, alias or
code-signing settings holds Defend's write path. A17 printed that list, by ARN, before it deployed Defend, and recorded
it. `DEFEND_PATH_CHANGED` (critical) says the list read now is not the recorded one. The finding names who was added and
who was removed.

## Read first (read-only)

1. The finding's `added` and `removed` ARNs.
2. For each added ARN: `aws iam simulate-principal-policy --policy-source-arn <arn> --action-names lambda:UpdateFunctionCode lambda:UpdateAlias --resource-arns <the two function ARNs>`, and the policies attached to it.
3. CloudTrail for the change that granted it: `AttachRolePolicy`, `PutRolePolicy`, `CreatePolicyVersion` or a new role.
4. The verifier's alias: its version's `CodeSha256` must still equal the adopted release's digest.

## Decide

- **The grant is yours and expected** (a new administrator role): the list is the new normal. Run A17 again so it
  records it; the finding clears on the next run.
- **Nobody can say where it came from**: treat it as an intruder holding Defend's write path. Remove the grant, then
  compare the verifier's and the signer's code with the release (step 4). A mismatch is `R-01`.

Nothing here is undone by Warden: the grant is your IAM, and Defend never writes a permission policy.
