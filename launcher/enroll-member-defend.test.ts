// biome-ignore lint/style/noRestrictedImports: executes the published administrator command against a fake AWS CLI.
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createTempRoot, removeTempRoot } from "../src/testing/__fixtures__/temp.js";

const script = fileURLToPath(new URL("./enroll-member-defend.sh", import.meta.url));
const memberTemplate = fileURLToPath(new URL("../infra/cloudformation/wardensec-member-defend.yaml", import.meta.url));
const fixture = String.raw`#!/usr/bin/env bash
set -eu
profile=$2
shift 4
printf '%s %s\n' "$profile" "$*" >> "$MEMBER_TEST_LOG"
case "$1 $2" in
  'sts get-caller-identity') if [[ "$profile" == hub ]]; then echo 111111111111; else echo 222222222222; fi ;;
  'cloudformation describe-stacks')
    if [[ "$*" == *StackId* ]]; then echo "arn:aws:cloudformation:$MEMBER_TEST_REGION:222222222222:stack/wardensec-member-fence-admin-abcdefgh/fixture"
    elif [[ "$MEMBER_TEST_STATE" == admin-broad ]]; then
      echo arn:aws:iam::222222222222:role/AWSCloudFormationStackSetExecutionRole
    else echo None; fi ;;
  'iam get-role') if [[ "$profile:$MEMBER_TEST_STATE" == member:wrong-install || "$profile:$MEMBER_TEST_STATE" == hub:wrong-hub-tag ]]; then echo false; else echo true; fi ;;
  'iam simulate-principal-policy')
    if [[ "$profile" == hub ]]; then
      if [[ "$MEMBER_TEST_STATE" == blocked-admitted && "$*" == *--context-entries* ]]; then echo false
      elif [[ "$MEMBER_TEST_STATE" == old-gate ]]; then echo false
      else echo true; fi
    else
      if [[ "$MEMBER_TEST_STATE" == allow-self && "$*" == *iam:UpdateAssumeRolePolicy* ]]; then echo false
      elif [[ "$MEMBER_TEST_STATE" == allow-boundary && "$*" == *"--resource-arns arn:aws:iam::222222222222:policy/Wardensec-Boundary-MemberExec "* ]]; then echo false
      elif [[ "$MEMBER_TEST_STATE" == allow-mutation ]]; then echo false
      else echo true; fi
    fi ;;

  'cloudformation describe-stack-set')
    if [[ "$*" == *"ParameterKey=='InstallId'"* ]]; then echo abcdefgh
    elif [[ "$*" == *"ParameterKey=='SigningProfileVersionArn'"* ]]; then
      echo "arn:aws:signer:$MEMBER_TEST_REGION:111111111111:/signing-profiles/wardensec/fixture"
    elif [[ "$*" == *"ParameterKey=='FenceWriterSignedKey'"* ]]; then printf 'member-code/%064d\n' 0
    elif [[ "$*" == *"ParameterKey=='FenceWriterSignedVersion'"* ]]; then echo signed-version
    elif [[ "$*" == *"ParameterKey=='FenceWriterCodeSha256'"* ]]; then echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    elif [[ "$*" == *"--query StackSet.StackSetARN --output"* ]]; then
      echo "arn:aws:cloudformation:$MEMBER_TEST_REGION:111111111111:stackset/wardensec-member-defend:fixture"
    elif [[ "$*" == *"--query contains(not_null(StackSet.Tags"* ]]; then echo false
    elif [[ "$*" == *"--query StackSet.ExecutionRoleName --output"* ]]; then
      if [[ "$MEMBER_TEST_STATE" == broad ]]; then echo CustomerExecution; else echo Wardensec-MemberExec; fi
    elif [[ "$*" != *StackSet.TemplateBody* ]]; then echo true
    elif [[ "$MEMBER_TEST_STATE" == foreign ]]; then echo "Other template"
    else cat "$MEMBER_TEST_TEMPLATE"; printf '\n'; fi ;;
  's3api head-object') [[ "$MEMBER_TEST_STATE" == archive-mismatch ]] && echo false || echo true ;;
  'cloudformation deploy') ;;
  'cloudformation describe-stack-resource')
    if [[ "$profile" == hub ]]; then echo Wardensec-MemberAdmin
    elif [[ "$*" == *MemberExecutionRole* ]]; then echo Wardensec-MemberExec
    elif [[ "$*" == *wardensec-member-fence-admin-zzzzzzzz* ]]; then echo arn:aws:iam::222222222222:policy/wardensec/Wardensec-Defend-Fence-zzzzzzzz
    else echo arn:aws:iam::222222222222:policy/wardensec/Wardensec-Defend-Fence-abcdefgh; fi ;;

  'iam get-policy')
    if [[ "$*" == *DefaultVersionId* ]]; then echo v1
    elif [[ "$*" == *AttachmentCount* ]]; then echo true
    else echo ANPATEMPORARY000001; fi ;;
  'iam get-policy-version') [[ "$MEMBER_TEST_STATE" != mismatch ]] && echo true || echo false ;;
  'iam list-entities-for-policy')
    if [[ "$*" == *"PermissionsPolicy --entity-filter Role"* ]]; then
      case "$MEMBER_TEST_STATE" in attached) echo Workload ;; named-none) echo None ;; esac
    elif [[ "$MEMBER_TEST_STATE" == held-boundary && "$*" == *"PermissionsBoundary --entity-filter Role"* ]]; then echo Workload
    fi ;;
  'cloudformation list-imports') echo 0 ;;
  'iam delete-policy'|'cloudformation delete-stack'|'cloudformation wait') ;;
  'cloudformation describe-stack-instance')
    if [[ "$MEMBER_TEST_STATE" == existing ]]; then echo true
    elif [[ "$MEMBER_TEST_STATE" == other-enrollment ]]; then echo false
    else echo StackInstanceNotFoundException >&2; exit 254; fi ;;
  'cloudformation create-stack-instances'|'cloudformation update-stack-instances') echo fixture-operation ;;
  'cloudformation describe-stack-set-operation') echo SUCCEEDED ;;
  'cloudformation list-stack-set-operation-results') echo SUCCEEDED ;;
  *) echo "Unexpected fixture call: $*" >&2; exit 90 ;;
esac
`;

function run(mode: string, state: string, region = "us-east-1", removalInstall?: string) {
  const dir = createTempRoot();
  try {
    const log = join(dir, "calls");
    writeFileSync(join(dir, "aws"), fixture, { mode: 0o700 });
    const localScript = join(dir, "enroll-member-defend.sh");
    const localTemplate = join(dir, "wardensec-member-defend.yaml");
    writeFileSync(localScript, readFileSync(script));
    writeFileSync(localTemplate, readFileSync(memberTemplate));
    const result = spawnSync(
      process.env.WD_BASH32_SH ?? "bash",
      [localScript, mode, "hub", "member", region, ...(removalInstall === undefined ? [] : [removalInstall])],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${dir}:${process.env.PATH}`,
          MEMBER_TEST_TEMPLATE: localTemplate,
          MEMBER_TEST_LOG: log,
          MEMBER_TEST_STATE: state,
          MEMBER_TEST_REGION: region,
        },
      },
    );
    return { ...result, calls: readFileSync(log, "utf8") };
  } finally {
    removeTempRoot(dir);
  }
}

describe("the member administrator enrollment command", () => {
  it("provisions the policy before creating the home and global instances without enabling Defend", () => {
    const r = run("enroll", "new", "eu-west-1");
    expect(r.status, r.stderr).toBe(0);
    expect(r.calls.indexOf("member cloudformation deploy")).toBeLessThan(
      r.calls.indexOf("hub cloudformation create-stack-instances"),
    );
    expect(r.calls).toMatch(
      /create-stack-instances.*--regions eu-west-1.*FencePolicyArn,ParameterValue=arn:aws:iam::222222222222:policy\/wardensec\/Wardensec-Defend-Fence-abcdefgh ParameterKey=MemberExecutionRoleName,ParameterValue=Wardensec-MemberExec ParameterKey=DefendEnabled,ParameterValue=no/,
    );
    expect(r.calls).toMatch(/create-stack-instances.*--regions us-east-1/);
  });

  it("recognizes an enrolled instance without rewriting its signed overrides", () => {
    const r = run("enroll", "existing");
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain("is already enrolled");
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it("refuses an existing instance without the fence enrollment", () => {
    const r = run("enroll", "other-enrollment");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("lacks the expected fence enrollment");
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it("refuses an archive version that differs from the admitted StackSet", () => {
    const r = run("enroll", "archive-mismatch");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("archive version or digest differs");
    expect(r.calls).not.toContain("create-stack-instances");
  });

  it("refuses a different StackSet template even when it declares the expected parameter", () => {
    const r = run("enroll", "foreign");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("exact verified release template");
    expect(r.calls).not.toContain("cloudformation deploy");
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it("allows a customer role to service the administrator's standalone stack", () => {
    const r = run("enroll", "admin-broad");
    expect(r.status, r.stderr).toBe(0);
    expect(r.calls).toContain("member cloudformation deploy");
    expect(r.calls).toContain("hub cloudformation create-stack-instances");
    expect(r.calls).toContain("MemberExecutionRoleName,ParameterValue=Wardensec-MemberExec");
  });

  it("refuses provisioning while the hub Gate can still operate the unadmitted StackSet", () => {
    const r = run("prepare", "old-gate");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("the hub Gate can still update an unadmitted StackSet");
    expect(r.calls).not.toContain("cloudformation deploy");
  });

  it("lets the administrator prepare the member role before switching a legacy StackSet", () => {
    const r = run("prepare", "broad");
    expect(r.status, r.stderr).toBe(0);
    expect(r.calls).toContain("member iam simulate-principal-policy");
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it.each(["broad", "allow-mutation", "allow-self", "allow-boundary", "blocked-admitted"])(
    "refuses an unchecked or allowed execution role in %s mode",
    (state) => {
      const r = run("enroll", state);
      expect(r.status).toBe(1);
      expect(r.stderr).toContain("cannot enroll Wardensec-MemberExec because");
      expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
    },
  );

  it("requires the expected hub administrator role tag before provisioning in the member", () => {
    const result = run("enroll", "wrong-hub-tag");
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("the hub administrator role does not match this install");
    expect(result.calls).not.toContain("member cloudformation deploy");
  });

  it("refuses an execution role without this install's tag", () => {
    const r = run("enroll", "wrong-install");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain(
      "Account 222222222222 cannot enroll Wardensec-MemberExec because the expected permissions boundary or install tag is missing.",
    );
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it("refuses a different policy document before changing the member instance", () => {
    const r = run("enroll", "mismatch");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("The default version does not contain Warden's fixed deny.");
    expect(r.calls).not.toMatch(/(create|update)-stack-instances/);
  });

  it("leaves the policy attached and names the principal during removal", () => {
    const r = run("remove", "attached");
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain("Role Workload stays fenced by Wardensec-Defend-Fence-abcdefgh");
    expect(r.stdout).toContain(
      "aws --profile member iam detach-role-policy --role-name Workload --policy-arn arn:aws:iam::222222222222:policy/wardensec/Wardensec-Defend-Fence-abcdefgh",
    );
    expect(r.calls).not.toMatch(/iam (detach-.*|delete)-policy/);
    expect(r.calls).toContain("member cloudformation delete-stack --stack-name wardensec-member-fence-admin-abcdefgh");
  });

  it("uses the former install ARN for manual release after the hub has a different install", () => {
    const r = run("remove", "attached", "us-east-1", "zzzzzzzz");
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain(
      "aws --profile member iam detach-role-policy --role-name Workload --policy-arn arn:aws:iam::222222222222:policy/wardensec/Wardensec-Defend-Fence-zzzzzzzz",
    );
    expect(r.calls).not.toContain("Fence-abcdefgh");
    expect(r.calls).not.toContain("describe-stack-set");
    expect(r.calls).not.toMatch(/iam (detach-role-policy|delete-policy)/);
  });

  it("prints a member-profile check of the exact boundary before a manual release", () => {
    const result = run("plan-removal", "held-boundary");
    expect(result.status, result.stderr).toBe(0);
    const release = result.stdout.split("\n").find((s) => s.startsWith("Release with"));
    expect(release).toContain("aws --profile member iam get-role");
    expect(release).toContain("arn:aws:iam::222222222222:policy/wardensec/Wardensec-Defend-Fence-abcdefgh");
    expect(release).toContain("&& aws --profile member iam delete-role-permissions-boundary");
    expect(result.calls).not.toContain("delete-role-permissions-boundary");
  });

  it("keeps a principal whose actual IAM name is None", () => {
    const r = run("remove", "named-none");
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain("Role None stays fenced");
    expect(r.calls).not.toMatch(/iam (detach-.*|delete)-policy/);
    expect(r.calls).toContain("member cloudformation delete-stack --stack-name wardensec-member-fence-admin-abcdefgh");
  });

  it("previews and then deletes an unused policy under the member profile", () => {
    expect(run("plan-removal", "unused").calls).not.toMatch(/delete-policy|delete-stack/);
    const r = run("remove", "unused");
    expect(r.status, r.stderr).toBe(0);
    expect(r.calls).toContain("member iam delete-policy");
    expect(r.calls).toContain("member cloudformation delete-stack");
  });
});
