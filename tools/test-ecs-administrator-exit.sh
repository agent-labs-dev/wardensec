#!/usr/bin/env bash
# Exercise the AWS-only removal instructions with a local fake ECS account.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
node --import tsx --input-type=module -e '
  import { spawnSync } from "node:child_process";
  import { rmSync } from "node:fs";
  import { makeTempDir } from "./src/testing/__fixtures__/temp.ts";
  const dir = makeTempDir("ecs-administrator-exit-");
  try {
    const run = spawnSync("bash", ["-seu", "-o", "pipefail", "--", process.cwd()], { cwd: dir, stdio: "inherit" });
    process.exitCode = run.status ?? 1;
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
' <<'FIXTURE'
root=$1
sed -n '/^ecs_revisions() {/,/^```$/{ /^```$/!p; }' "$root/docs/operations.md" > ./removal-functions
source ./removal-functions
declare -F ecs_verify_gone >/dev/null
account=111111111111
home_region=us-east-1
install=abcdefgh
ecs_arn="arn:aws:cloudformation:$home_region:$account:stack/wardensec-ecs/fixture"
prefix="arn:aws:ecs:$home_region:$account:task-definition"
owned="$prefix/wardensec-scanner:12"
hidden="$prefix/wardensec-scanner:9"
other="$prefix/wardensec-scanner:13"
similar="$prefix/wardensec-scanner-other:4"
jq -n --arg a "$owned" --arg h "$hidden" --arg o "$other" --arg s "$similar" \
  '{($a):"ACTIVE",($h):"INACTIVE",($o):"ACTIVE",($s):"ACTIVE"}' > state
check_account() { [[ $account == 111111111111 ]]; }
stack_resources() {
  [[ $1 == wardensec-ecs && $2 == "$ecs_arn" ]] || return 1
  jq -n --arg arn "$owned" '{StackResourceSummaries:[{LogicalResourceId:"ScannerTaskDefinition",ResourceType:"AWS::ECS::TaskDefinition",PhysicalResourceId:$arn}]}'
}
aws() {
  local op=$2 arn status="" key=""
  shift 2
  while (($#)); do
    case "$1" in
      --status) status=$2; shift;;
      --resource-arn|--task-definition|--task-definitions) key=$2; shift;;
      --family-prefix) return 1;;
    esac
    shift
  done
  case "$op" in
    list-task-definitions) jq --arg s "$status" --arg h "$hidden" '{taskDefinitionArns:[to_entries[]|select(.value==$s and (.key!=$h or $s!="INACTIVE"))|.key]}' state;;
    get-resources) jq --arg o "$other" '{ResourceTagMappingList:[keys[]|select(.!=$o)|{ResourceARN:.}]}' state;;
    list-tags-for-resource)
      jq -e --arg a "$key" 'has($a)' state >/dev/null || return 1
      if [[ $key == "$other" ]]; then arn=otherinstall; else arn=$install; fi
      jq -n --arg i "$arn" '{tags:[{key:"wardensec:install",value:$i}]}';;
    describe-task-definition) jq -er --arg a "$key" '.[$a]' state;;
    deregister-task-definition)
      [[ $key == "$owned" && $(jq -r --arg a "$key" '.[$a]' state) == ACTIVE ]] || return 1
      jq --arg a "$key" '.[$a]="INACTIVE"' state > next && mv next state
      jq -n --arg a "$key" '{taskDefinition:{taskDefinitionArn:$a,status:"INACTIVE"}}';;
    delete-task-definitions)
      [[ $key == "$owned" || $key == "$hidden" ]] || return 1
      jq -e --arg a "$key" '.[$a]=="INACTIVE"' state >/dev/null || return 1
      jq --arg a "$key" '.[$a]="DELETE_IN_PROGRESS"' state > next && mv next state
      jq -n --arg a "$key" '{taskDefinitions:[{taskDefinitionArn:$a}],failures:[]}';;
    *) return 1;;
  esac
}
ecs_snapshot "$ecs_arn" > revisions.json
jq -e --arg a "$owned" --arg h "$hidden" '(.revisions|sort)==([$a,$h]|sort)' revisions.json >/dev/null
: > revisions.json.accepted
if ecs_retire_revision "$similar" revisions.json; then exit 1; fi
if ecs_retire_revision "$other" revisions.json; then exit 1; fi
ecs_retire_revision "$owned" revisions.json
ecs_retire_revision "$hidden" revisions.json
# Acknowledgement alone must not satisfy the proof while ECS still lists deletion.
if ecs_verify_gone revisions.json 2>/dev/null; then exit 1; fi
jq --arg a "$owned" --arg h "$hidden" 'del(.[$a],.[$h])' state > next && mv next state
ecs_verify_gone revisions.json
jq -e --arg o "$other" --arg s "$similar" '.=={($o):"ACTIVE",($s):"ACTIVE"}' state >/dev/null
FIXTURE
