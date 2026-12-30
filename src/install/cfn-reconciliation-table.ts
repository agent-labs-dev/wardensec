/** Recovery evidence is scoped to the saved request and the original resource identity. */
export const CFN_RECONCILIATION = {
  ExecuteChangeSet: {
    sender: "production",
    receipt: "exact-change-set-and-stack-arns-with-request-token",
    evidence: "stack-event-token",
    resend: "same-token",
  },
  CreateChangeSet: {
    sender: "production",
    receipt: "scoped-proposal-name-token-and-request",
    evidence: "proposal-origin",
    resend: "same-token",
  },
  ApplierVacantCreateChangeSet: {
    sender: "production",
    action: "CreateChangeSet",
    receipt: "write-once-proposal-request",
    evidence: "proposal-origin",
    resend: "never",
  },
  CreateStack: {
    sender: "production",
    receipt: "account-region-name-and-request-token",
    evidence: "stack-event-token",
    resend: "same-token",
  },
  UpdateStack: {
    sender: "not sent by this release",
    receipt: "exact-stack-arn-and-request-token",
    evidence: "stack-event-token",
    resend: "same-token",
  },
  DeleteStack: {
    sender: "production",
    receipt: "original-stack-arn-and-request-token",
    evidence: "stack-event-token",
    resend: "same-token",
  },
  ContinueUpdateRollback: {
    sender: "production",
    receipt: "original-stack-arn-token-and-skip-list",
    evidence: "stack-event-token",
    resend: "never",
  },
  DeleteChangeSet: {
    sender: "production",
    receipt: "exact-change-set-and-stack-arns",
    evidence: "exact-proposal-absence",
    resend: "exact-state",
  },
  SetStackPolicy: {
    sender: "production",
    receipt: "exact-stack-arn-and-policy",
    evidence: "exact-stack-policy",
    resend: "exact-state",
  },
  UpdateTerminationProtection: {
    sender: "production",
    receipt: "exact-stack-arn-and-protection-setting",
    evidence: "exact-stack-protection",
    resend: "exact-state",
  },
  UpdateStackInstances: {
    sender: "production",
    receipt: "stack-set-id-operation-id-targets-and-overrides",
    evidence: "stack-set-operation-id",
    resend: "same-token",
  },
} as const;

export const CFN_OUTCOME_READS = 4;
export const CFN_OUTCOME_DELAY_MS = 1_000;

/** A read reissues its exact query with the original continuation token. */
export const CFN_GUARDED_READS = new Set([
  "DescribeChangeSet",
  "DescribeEvents",
  "DescribeStackEvents",
  "DescribeStackInstance",
  "DescribeStackResource",
  "DescribeStackResources",
  "DescribeStacks",
  "DescribeStackSet",
  "DescribeStackSetOperation",
  "GetStackPolicy",
  "GetTemplate",
  "GetTemplateSummary",
  "ListChangeSets",
  "ListStackInstances",
  "ListStackResources",
  "ListStacks",
  "ListStackSetOperationResults",
]);

// The explicit CloudFormation adapters whose calls are inventoried in addition to their transport sends.
export const CFN_SEND_WRAPPERS = {
  applyMemberInstances: "UpdateStackInstances",
  resendSavedProposal: "CreateChangeSet",
  submitBootstrapChange: "CreateChangeSet",
  submitProposal: "CreateChangeSet",
  deleteReceiptedChangeSet: "DeleteChangeSet",
  deleteStack: "DeleteStack",
} as const;
