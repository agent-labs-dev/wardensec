#!/usr/bin/env bash
set -euo pipefail
export AWS_PAGER=""

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# -eq 4 || ( $# -eq 5 && ( "$1" == plan-removal || "$1" == remove ) ) ]] || die "Usage: bash enroll-member-defend.sh prepare|enroll|plan-removal|remove HUB_PROFILE MEMBER_PROFILE HOME_REGION [INSTALL_ID for removal]"
mode=$1
hub_profile=$2
member_profile=$3
region=$4
[[ "$mode" == prepare || "$mode" == enroll || "$mode" == plan-removal || "$mode" == remove ]] || die "Choose prepare, enroll, plan-removal or remove."
[[ -n "$hub_profile" && -n "$member_profile" && "$region" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || die "Supply both AWS profiles and Warden's home region."

member() { aws --profile "$member_profile" --region "$region" "$@"; }
hub() { aws --profile "$hub_profile" --region "$region" "$@"; }
member_account=$(member sts get-caller-identity --query Account --output text)
hub_account=$(hub sts get-caller-identity --query Account --output text)
[[ "$member_account" =~ ^[0-9]{12}$ && "$hub_account" =~ ^[0-9]{12}$ && "$member_account" != "$hub_account" ]] ||
  die "Use an administrator profile for the member account and a separate profile for the hub."
stackset=wardensec-member-defend
stackset_param() {
  hub cloudformation describe-stack-set --stack-set-name "$stackset"     --query "StackSet.Parameters[?ParameterKey=='$1'].ParameterValue | [0]" --output text
}
install_id=${5:-}
if [[ -z "$install_id" ]]; then install_id=$(stackset_param InstallId); fi
[[ "$install_id" =~ ^[a-z2-7]{8}$ ]] || die "Supply the exact Warden install ID for the member deny policy."
stack="wardensec-member-fence-admin-$install_id"
policy_name="Wardensec-Defend-Fence-$install_id"
policy_arn="arn:aws:iam::${member_account}:policy/wardensec/$policy_name"
template_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if stack_role=$(member cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].RoleARN' --output text 2>&1); then
  if [[ "$stack_role" != None ]]; then
    [[ "$stack_role" == "arn:aws:iam::$member_account:role/"* ]] ||
      die "The administrator stack's service role is outside the member account."
    service_role_name=${stack_role##*/}
    [[ "$service_role_name" != Wardensec-* && "$service_role_name" != wardensec-* ]] ||
      die "The administrator stack cannot use a standing Warden role."
  fi
elif [[ ( "$mode" != enroll && "$mode" != prepare ) || "$stack_role" != *"does not exist"* ]]; then
  die "CloudFormation could not verify the administrator stack."
fi

if [[ "$mode" == remove || "$mode" == plan-removal ]]; then
  physical=$(member cloudformation describe-stack-resource --stack-name "$stack" --logical-resource-id FenceDenyPolicy     --query StackResourceDetail.PhysicalResourceId --output text)
  [[ "$physical" == "$policy_arn" ]] || die "The administrator stack does not own the expected policy."
  if identity=$(member iam get-policy --policy-arn "$policy_arn" --query Policy.PolicyId --output text 2>&1); then
    [[ "$identity" =~ ^ANPA[A-Z0-9]+$ ]] || die "The policy identity could not be read."
    used=false
    for usage in PermissionsPolicy PermissionsBoundary; do
      kinds=(Role User)
      if [[ "$usage" == PermissionsPolicy ]]; then kinds+=(Group); fi
      for kind in "${kinds[@]}"; do
        kind_lower=$(printf '%s' "$kind" | LC_ALL=C tr '[:upper:]' '[:lower:]')
        names=$(member iam list-entities-for-policy --policy-arn "$policy_arn" --policy-usage-filter "$usage"           --entity-filter "$kind" --query "not_null(Policy${kind}s, \`[]\`)[].[ ${kind}Name ]" --output text)
        while IFS=$'\t' read -r name; do
          [[ -z "$name" ]] && continue
          [[ "$name" =~ ^[A-Za-z0-9_+=,.@-]{1,128}$ ]] || die "The policy attachment could not be read."
          printf '%s %s stays fenced by %s until an administrator releases it.\n' "$kind" "$name" "$policy_name"
          if [[ "$usage" == PermissionsBoundary ]]; then
            printf 'Release with [ "$(aws --profile %q iam get-%s --%s-name %q --query %q --output text)" = %q ] && aws --profile %q iam delete-%s-permissions-boundary --%s-name %q\n' \
              "$member_profile" "$kind_lower" "$kind_lower" "$name" "$kind.PermissionsBoundary.PermissionsBoundaryArn" "$policy_arn" \
              "$member_profile" "$kind_lower" "$kind_lower" "$name"
          else
            printf 'Release with aws --profile %q iam detach-%s-policy --%s-name %q --policy-arn %q\n' "$member_profile" "$kind_lower" "$kind_lower" "$name" "$policy_arn"
          fi
          used=true
        done <<< "$names"
      done
    done
    if [[ "$used" == false ]]; then
      still_unused=$(member iam get-policy --policy-arn "$policy_arn"       --query "Policy.PolicyId=='$identity' && Policy.AttachmentCount==\`0\` && Policy.PermissionsBoundaryUsageCount==\`0\`" --output json)
      [[ "$still_unused" == true ]] || die "The policy identity or its attachments changed. Read the removal again."
    fi
    if [[ "$used" == true ]]; then
      printf 'After releasing every attachment, remove the former install policy with aws --profile %q iam delete-policy --policy-arn %q\n' "$member_profile" "$policy_arn"
      if [[ "$mode" == plan-removal ]]; then exit 0; fi
    fi
    # Stop while another stack imports the member administrator's resources.
    if imports=$(member cloudformation list-imports --export-name "wardensec-member-fence-admin-policy-arn-$install_id"       --query 'length(Imports)' --output text 2>&1); then
      [[ "$imports" == 0 ]] || die "Remove the member Defend stack before removing its deny policy."
    elif [[ "$imports" != *"is not imported by any stack"* ]]; then
      die "CloudFormation could not verify whether the policy is still in use."
    fi
    if [[ "$mode" == plan-removal ]]; then
      printf 'The member administrator can remove the unused policy %s.\n' "$policy_arn"
      exit 0
    fi
    if [[ "$used" == false ]]; then member iam delete-policy --policy-arn "$policy_arn"; fi
  elif [[ "$identity" != *NoSuchEntity* ]]; then
    die "AWS could not verify the deny policy."
  fi
  if [[ "$mode" == plan-removal ]]; then exit 0; fi
  member cloudformation delete-stack --stack-name "$stack"
  member cloudformation wait stack-delete-complete --stack-name "$stack"
  printf 'Removed the member administrator stack for install %s.\n' "$install_id"
  exit 0
fi

signing_profile=$(stackset_param SigningProfileVersionArn)
[[ "$install_id" =~ ^[a-z2-7]{8}$ && "$signing_profile" == "arn:aws:signer:$region:$hub_account:"* ]] ||
  die "The hub StackSet must name this install and its verified signing profile."
expected_role="Wardensec-MemberExec"
expected_admin="arn:aws:iam::$hub_account:role/Wardensec-MemberAdmin"
expected_boundary="arn:aws:iam::$member_account:policy/Wardensec-Boundary-MemberExec"
exec_role_arn="arn:aws:iam::$member_account:role/$expected_role"
role_check_failed() { die "Account $member_account cannot enroll $expected_role because $1."; }

hub_owner=$(hub cloudformation describe-stack-resource --stack-name wardensec-base \
  --logical-resource-id MemberStackSetAdministrator --query StackResourceDetail.PhysicalResourceId --output text) ||
  role_check_failed "the hub administrator stack ownership could not be read"
[[ "$hub_owner" == Wardensec-MemberAdmin ]] || role_check_failed "the hub administrator stack does not own the expected role"
hub_bound=$(hub iam get-role --role-name "$hub_owner" \
  --query "Role.Arn=='$expected_admin' && Role.PermissionsBoundary.PermissionsBoundaryArn=='arn:aws:iam::$hub_account:policy/Wardensec-Boundary-MemberAdmin' && contains(not_null(Role.Tags[?Key=='wardensec:install'].Value, \`[]\`), '$install_id')" --output json) ||
  role_check_failed "the hub role's install tag and boundary could not be read"
[[ "$hub_bound" == true ]] || role_check_failed "the hub administrator role does not match this install"

stackset_arn=$(hub cloudformation describe-stack-set --stack-set-name "$stackset" --query StackSet.StackSetARN --output text) ||
  role_check_failed "the StackSet ARN could not be read"
[[ "$stackset_arn" == "arn:aws:cloudformation:$region:$hub_account:stackset/$stackset:"* ]] ||
  role_check_failed "the StackSet ARN is outside the hub"
gate_check=$(hub iam simulate-principal-policy --policy-source-arn "arn:aws:iam::$hub_account:role/Wardensec-Gate"   --resource-arns "$stackset_arn" --action-names cloudformation:UpdateStackInstances   --query "length(EvaluationResults)==\`1\` && EvaluationResults[0].EvalDecision!='allowed'" --output json) ||
  role_check_failed "the hub Gate admission check could not be read"
[[ "$gate_check" == true ]] || role_check_failed "the hub Gate can still update an unadmitted StackSet"

if [[ "$mode" == prepare ]]; then
  admission=$(hub cloudformation describe-stack-set --stack-set-name "$stackset"     --query "contains(not_null(StackSet.Tags[?Key=='wardensec:member-executor'].Value, \`[]\`), '$install_id')" --output json) ||
    role_check_failed "the StackSet admission tag could not be read"
  [[ "$admission" == false ]] || role_check_failed "the administrator must clear the admission tag before preparing legacy instances"
fi

if [[ "$mode" == enroll ]]; then
  actual_role=$(hub cloudformation describe-stack-set --stack-set-name "$stackset" --query StackSet.ExecutionRoleName --output text) ||
    role_check_failed "the StackSet execution role could not be read"
  [[ "$actual_role" == "$expected_role" ]] || role_check_failed "the StackSet uses $actual_role instead"
  supported=$(hub cloudformation describe-stack-set --stack-set-name "$stackset"     --query "StackSet.Status=='ACTIVE' && StackSet.PermissionModel=='SELF_MANAGED' && StackSet.AdministrationRoleARN=='$expected_admin' && contains(StackSet.Parameters[].ParameterKey, 'MemberExecutionRoleName') && contains(StackSet.Tags[?Key=='wardensec:member-executor'].Value, '$install_id')"     --output json) || role_check_failed "the StackSet admission settings could not be read"
  [[ "$supported" == true ]] || role_check_failed "the StackSet lacks its administrator role, admission tag or current template"

  target_context=("ContextKeyName=aws:ResourceTag/wardensec:member-executor,ContextKeyValues=$install_id,ContextKeyType=string" "ContextKeyName=cloudformation:TargetRegion,ContextKeyValues=$region,ContextKeyType=stringList")
  gate_denied=$(hub iam simulate-principal-policy \
    --policy-source-arn "arn:aws:iam::$hub_account:role/Wardensec-Gate" --resource-arns "$stackset_arn" \
    --action-names cloudformation:UpdateStackInstances --context-entries "${target_context[@]}" \
    --query "length(EvaluationResults)==\`1\` && EvaluationResults[0].EvalDecision!='allowed'" --output json) ||
    role_check_failed "Gate's lack of StackSet authority could not be checked"
  [[ "$gate_denied" == true ]] || role_check_failed "Gate can change an admitted StackSet"
  applier_admitted=$(hub iam simulate-principal-policy \
    --policy-source-arn "arn:aws:iam::$hub_account:role/Wardensec-Applier" --resource-arns "$stackset_arn" \
    --action-names cloudformation:UpdateStackInstances --context-entries "${target_context[@]}" \
    --query "length(EvaluationResults)==\`1\` && EvaluationResults[0].EvalDecision=='allowed'" --output json) ||
    role_check_failed "the independent applier's admission could not be checked"
  [[ "$applier_admitted" == true ]] || role_check_failed "the independent applier cannot apply approved instance changes"
  fence_key=$(stackset_param FenceWriterSignedKey)
  fence_version=$(stackset_param FenceWriterSignedVersion)
  fence_hash=$(stackset_param FenceWriterCodeSha256)
  [[ "$fence_key" =~ ^member-code/[0-9a-f]{64}$ && "$fence_version" =~ ^[A-Za-z0-9._+/=@~-]+$ && ${#fence_version} -le 1024 && "$fence_version" != null && "$fence_hash" =~ ^[A-Za-z0-9+/]{43}=$ ]] ||
    role_check_failed "the member fence archive isn't pinned by key, version and digest"
  archive=$(hub s3api head-object --bucket "wardensec-templates-$hub_account-$region-$install_id" \
    --key "$fence_key" --version-id "$fence_version" --expected-bucket-owner "$hub_account" --checksum-mode ENABLED \
    --query "VersionId=='$fence_version' && ChecksumSHA256=='$fence_hash'" --output json) ||
    role_check_failed "the protected fence archive could not be read"
  [[ "$archive" == true ]] || role_check_failed "the protected fence archive version or digest differs"

  # Text output appends a newline. The sentinel preserves the template's own trailing bytes.
  release_template="$template_dir/wardensec-member-defend.yaml"
  [[ -r "$release_template" ]] || die "The verified member Defend template is missing from the release directory."
  expected=$(cat -- "$release_template" && printf '\n.')
  actual=$(hub cloudformation describe-stack-set --stack-set-name "$stackset" --query StackSet.TemplateBody --output text && printf '.')
  [[ "$actual" == "$expected" ]] || die "Update the administrator's member Defend StackSet to the exact verified release template first."
fi

member cloudformation deploy --stack-name "$stack" --template-file "$template_dir/wardensec-member-fence-admin.yaml"   --parameter-overrides "HubAccountId=$hub_account" "HubRegion=$region" "InstallId=$install_id" "SigningProfileVersionArn=$signing_profile"   --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset
owned_role=$(member cloudformation describe-stack-resource --stack-name "$stack" --logical-resource-id MemberExecutionRole   --query StackResourceDetail.PhysicalResourceId --output text) || role_check_failed "the administrator stack role could not be read"
[[ "$owned_role" == "$expected_role" ]] || role_check_failed "the administrator stack owns a different role"
role_bound=$(member iam get-role --role-name "$expected_role" --query "Role.PermissionsBoundary.PermissionsBoundaryArn=='$expected_boundary' && contains(not_null(Role.Tags[?Key=='wardensec:install'].Value, \`[]\`), '$install_id')" --output json) ||
  role_check_failed "the permissions boundary and install tag could not be read"
[[ "$role_bound" == true ]] || role_check_failed "the expected permissions boundary or install tag is missing"
admin_stack_arn=$(member cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackId' --output text) ||
  role_check_failed "the administrator stack ARN could not be read"
[[ "$admin_stack_arn" == "arn:aws:cloudformation:$region:$member_account:stack/$stack/"* ]] ||
  role_check_failed "the administrator stack ARN is outside this account"

prove_denied() {
  local target=$1 verdict
  shift
  local total=$#
  verdict=$(member iam simulate-principal-policy --policy-source-arn "$exec_role_arn"     --resource-arns "$target" --action-names "$@"     --query "length(EvaluationResults)==\`$total\` && length(EvaluationResults[?EvalDecision=='explicitDeny'])==\`$total\`"     --output json) || role_check_failed "the IAM simulation could not be read for $target"
  [[ "$verdict" == true ]] || role_check_failed "IAM did not explicitly deny every custody mutation on $target"
}
prove_denied "$policy_arn" iam:CreatePolicyVersion iam:SetDefaultPolicyVersion iam:DeletePolicy iam:DeletePolicyVersion
prove_denied "$admin_stack_arn" cloudformation:CreateChangeSet cloudformation:ExecuteChangeSet cloudformation:UpdateStack   cloudformation:DeleteStack cloudformation:SetStackPolicy cloudformation:ContinueUpdateRollback cloudformation:RollbackStack   cloudformation:UpdateTerminationProtection cloudformation:CreateStackRefactor cloudformation:ExecuteStackRefactor
prove_denied "$exec_role_arn" iam:PutRolePolicy iam:DeleteRolePolicy iam:AttachRolePolicy iam:DetachRolePolicy \
  iam:PutRolePermissionsBoundary iam:DeleteRolePermissionsBoundary iam:DeleteRole iam:UpdateAssumeRolePolicy
prove_denied "$expected_boundary" iam:CreatePolicyVersion iam:SetDefaultPolicyVersion iam:DeletePolicy iam:DeletePolicyVersion
physical=$(member cloudformation describe-stack-resource --stack-name "$stack" --logical-resource-id FenceDenyPolicy   --query StackResourceDetail.PhysicalResourceId --output text)
[[ "$physical" == "$policy_arn" ]] || die "The administrator stack did not return the expected deny policy."
version=$(member iam get-policy --policy-arn "$policy_arn" --query Policy.DefaultVersionId --output text)
valid=$(member iam get-policy-version --policy-arn "$policy_arn" --version-id "$version"   --query "PolicyVersion.Document | length(keys(@))==\`2\` && Version=='2012-10-17' && length(Statement)==\`1\` && length(keys(Statement[0]))==\`3\` && Statement[0].Effect=='Deny' && Statement[0].Action=='*' && Statement[0].Resource=='*'" --output json)
[[ "$valid" == true ]] || die "The default version does not contain Warden's fixed deny."

if [[ "$mode" == prepare ]]; then
  printf 'Account %s verified %s for the administrator to select on the StackSet.\n' "$member_account" "$expected_role"
  exit 0
fi

regions=("$region")
if [[ "$region" != us-east-1 ]]; then regions+=(us-east-1); fi
for target_region in "${regions[@]}"; do
  override=("ParameterKey=FencePolicyArn,ParameterValue=$policy_arn" "ParameterKey=MemberExecutionRoleName,ParameterValue=$expected_role")
  # Enrollment grants no Defend authority. Changes to a previously enrolled instance go through a signed plan.
  instance_query="contains(not_null(StackInstance.ParameterOverrides[?ParameterKey=='FencePolicyArn'].ParameterValue, \`[]\`), '$policy_arn') && contains(not_null(StackInstance.ParameterOverrides[?ParameterKey=='MemberExecutionRoleName'].ParameterValue, \`[]\`), '$expected_role')"
  if existing=$(hub cloudformation describe-stack-instance --stack-set-name "$stackset" --stack-instance-account "$member_account" --stack-instance-region "$target_region" --query "$instance_query" --output json 2>&1); then
    [[ "$existing" == true ]] || die "The existing instance lacks the expected fence enrollment. Use a keeper-approved deployment to change it."
    printf 'Account %s is already enrolled in %s.\n' "$member_account" "$target_region"
    continue
  elif [[ "$existing" == *StackInstanceNotFoundException* ]]; then
    override+=("ParameterKey=DefendEnabled,ParameterValue=no")
    operation=create-stack-instances
  else
    die "CloudFormation could not verify the existing member instance."
  fi
  operation_id=$(hub cloudformation "$operation" --stack-set-name "$stackset" --accounts "$member_account"   --regions "$target_region" --parameter-overrides "${override[@]}" --query OperationId --output text)
  for ((tries=0; tries<120; tries++)); do
    status=$(hub cloudformation describe-stack-set-operation --stack-set-name "$stackset" --operation-id "$operation_id"       --query StackSetOperation.Status --output text)
    case "$status" in
      SUCCEEDED) break ;;
      RUNNING|QUEUED) sleep 5 ;;
      *) die "CloudFormation did not enroll account $member_account in $target_region: $status." ;;
    esac
  done
  [[ "$status" == SUCCEEDED ]] || die "Member enrollment is still running: $operation_id."
  account_status=$(hub cloudformation list-stack-set-operation-results --stack-set-name "$stackset" --operation-id "$operation_id"     --query "Summaries[?Account=='$member_account' && Region=='$target_region'].Status | [0]" --output text)
  [[ "$account_status" == SUCCEEDED ]] || die "CloudFormation could not verify enrollment of $member_account in $target_region."
  printf 'CloudFormation verified member enrollment for %s in %s as operation %s.\n' "$member_account" "$target_region" "$operation_id"
done
