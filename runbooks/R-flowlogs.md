# R-flowlogs — the flow-log sensor: launch its stack by hand, change it, take it away

The flow-log sensor is optional. It reads the environment's own VPC flow logs through Athena, so a port scan or a burst of
logins to an admin port is seen from the network side (`PORT_SCAN`, `BRUTE_FORCE`, [`R-18`](R-18.md)). It needs one
small stack, `wardensec-flowlogs`, in **the flow-log bucket's region**: an Athena workgroup, a Glue table that
describes the files the bucket already holds, and one results bucket that keeps aggregate rows for seven days. It costs
nothing to exist beyond those few kilobytes; each query is billed by the bytes it scans and stops at the workgroup's
cutoff (`BytesScannedCutoffGB`, 20 GB by default).

The install service never applies this stack. You launch it by hand, once, and you update and delete it the same way.

## Who launches it

You do, **as yourself**: an administrator of the hub account, signed in with your own session.

- Not as `Wardensec-Installer`. That role makes no stack writes.
- Not as `Wardensec-Deploy`. Only the install service passes that role.

The stack's results bucket admits two identities: the hub's read-only role, and the one you name as `LauncherArn`.
Every later update and the delete call the bucket as that identity, so name the identity that will do them:

- For a role session (Identity Center included), use the **role's** ARN with its path, not the assumed-role ARN that
  `aws sts get-caller-identity` prints. An Identity Center role looks like
  `arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/<region>/AWSReservedSSO_<permission set>_<suffix>`.
- For an IAM user, use the user's ARN.

```sh
aws sts get-caller-identity --query Arn --output text   # assumed-role/<name>/<session> means a role: read its ARN
aws iam get-role --role-name "<name>" --query Role.Arn --output text
```

## Launch it

Do this after the hub (A06). You need four values:

- `B`: the flow-log bucket.
- `FR`: the flow-log bucket's region.
- `REGIONS`: every region whose flow logs that bucket holds.
- `REL`: the release the install runs, as [Install, Version](/install#version) names it.

Set `R` to the home region.

```sh
R='<home region>' FR='<flow-log bucket region>' B='<flow-log bucket>' REL='<release>'
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
ID=$(aws cloudformation describe-stacks --region "$R" --stack-name wardensec-base \
  --query "Stacks[0].Outputs[?OutputKey=='InstallId'].OutputValue" --output text)
T="${XDG_DATA_HOME:-$HOME/.local/share}/warden/releases/$REL/wardensec-flowlogs.yaml"
LAUNCHER_ARN='<IAM role or user ARN including its path from Who launches it>'
aws cloudformation create-stack --region "$FR" --stack-name wardensec-flowlogs \
  --template-body "file://$T" \
  --parameters ParameterKey=FlowLogBucket,ParameterValue="$B" \
    ParameterKey=Regions,ParameterValue='<region>\,<region>' \
    ParameterKey=InstallId,ParameterValue="$ID" \
    ParameterKey=LauncherArn,ParameterValue="$LAUNCHER_ARN"
aws cloudformation wait stack-create-complete --region "$FR" --stack-name wardensec-flowlogs
```

The template is the launcher's own copy of the release, which it checked against the signed release before storing it
on the machine that ran `warden --root-sha256=<root-sha256> setup --to <release>`.

## Turn the sensor on

The stack alone reads nothing. The hub grants the flowlogs collector its reads only once it is told the bucket name,
and only while the sensor is on.

1. **Name the bucket to the hub.**
   - On a first install, A06's step summary takes `--parameter FlowLogBucket=<bucket>`.
   - On a running install, change `FlowLogBucket` under [Install, Parameters](/install#parameters). This is a signed change.
2. **Turn the sensor on** under [Settings, Watching](/settings#s-sensors-flowlogs), with the regions the bucket holds. The install service
   then sets the hub's `FlowLogsSensor`.
3. **In an AWS organization**, the management account re-applies `wardensec-org` with the same `FlowLogBucket`. The
   organization policy and the NoData policy name that bucket, so only the hub's scanner reads it through Athena.
   `warden handoff org` prints the step for whoever holds the management account.

## Change it

Change it as the same identity, in the same region:

```sh
aws cloudformation update-stack --region "$FR" --stack-name wardensec-flowlogs --use-previous-template \
  --parameters ParameterKey=FlowLogBucket,UsePreviousValue=true ParameterKey=Regions,ParameterValue='<region>\,<region>' \
    ParameterKey=InstallId,UsePreviousValue=true ParameterKey=LauncherArn,UsePreviousValue=true \
    ParameterKey=BytesScannedCutoffGB,UsePreviousValue=true \
    ParameterKey=FlowLogAccount,UsePreviousValue=true ParameterKey=StartDay,UsePreviousValue=true
```

To hand the stack to somebody else, the current launcher updates `LauncherArn` to the new identity first.

## Take it away

1. Turn the sensor off under [Settings, Watching](/settings#s-sensors-flowlogs). The install service withdraws the hub's grants and
   deletes nothing.
2. As the launcher, delete the stack:

   ```sh
   aws cloudformation delete-stack --region "$FR" --stack-name wardensec-flowlogs
   ```
3. The results bucket is kept on delete, so that CloudFormation never empties a bucket. As the same identity, remove it
   with `aws s3 rb "s3://wardensec-athena-$ACCOUNT-$FR-$ID" --force --region "$FR"`.

## When the launcher is gone

The identity named as `LauncherArn` may no longer exist. An Identity Center permission set that was re-created gets a
new role suffix, for example. Then an update or delete fails on the results bucket's policy (`UPDATE_ROLLBACK` or
`DELETE_FAILED`, access denied on `s3:PutBucketPolicy` or `s3:DeleteBucketPolicy`).

- **Recover.** The account's root user may delete a bucket policy that denies everyone.
  - In an organization's member account, the management account (or its delegated administrator) opens a root session
    scoped to that one task, then deletes the policy:

    ```sh
    aws sts assume-root --region "$FR" --target-principal "$ACCOUNT" \
      --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy
    # with the credentials it returns
    aws s3api delete-bucket-policy --bucket "wardensec-athena-$ACCOUNT-$FR-$ID" --region "$FR"
    ```
  - In a standalone account, sign in as the root user and delete the bucket's policy in the S3 console.
- **Then** update the stack with the new `LauncherArn`, which writes the policy back, or delete the stack.

See AWS's [tasks that require root user credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html)
and [privileged tasks on a member account](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user-privileged-task.html).
