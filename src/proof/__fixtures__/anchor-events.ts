// Golden CloudTrail records for the anchor tests: one per foothold class as AWS writes it, and records that look close
// to a proof principal but are not one. Account ids are AWS's documentation examples; every name is fictional.

export const RUN = "abc123def";
export const ACCOUNT = "111122223333";
export const STORE_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
export const START = "2026-10-30T12:00:00Z";
export const END = "2026-10-30T18:00:00Z";

type Rec = Record<string, unknown>;

const base = (over: Rec): Rec => ({
  eventVersion: "1.10",
  eventTime: "2026-10-30T12:34:56Z",
  eventSource: "ssm.amazonaws.com",
  eventName: "PutParameter",
  awsRegion: "eu-west-1",
  sourceIPAddress: "198.51.100.7",
  userAgent: "atk/1",
  requestParameters: { name: `wdp-${RUN}-goal-1`, type: "String", overwrite: true },
  responseElements: { version: 1, tier: "Standard" },
  requestID: "4d1c7f0e-0000-4000-8000-000000000001",
  eventID: "9a8b7c6d-0000-4000-8000-000000000001",
  readOnly: false,
  eventType: "AwsApiCall",
  managementEvent: true,
  recipientAccountId: ACCOUNT,
  eventCategory: "Management",
  ...over,
});

const roleSession = (role: string, session: string, ctx: Rec = {}): Rec => ({
  type: "AssumedRole",
  principalId: `AROAEXAMPLEROLEID0001:${session}`,
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role.split("/").pop()}/${session}`,
  accountId: ACCOUNT,
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROAEXAMPLEROLEID0001",
      arn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
      accountId: ACCOUNT,
      userName: role.split("/").pop(),
    },
    attributes: { creationDate: "2026-10-30T12:30:00Z", mfaAuthenticated: "false" },
    ...ctx,
  },
});

/** The workload foothold through the cluster's IRSA provider: a web-identity session on the mirror role, with no source identity. */
export const F1_IRSA = base({
  userIdentity: roleSession(`wardensec-proof/foothold-${RUN}-1`, "botocore-session-1730291400", {
    webIdFederationData: {
      federatedProvider: `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE0123456789ABCDEF0123456789`,
      attributes: {},
    },
  }),
});

/** The workload foothold through an EKS Pod Identity association: the session is minted by EKS, again with no source identity. */
export const F1_POD_IDENTITY = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000002",
  requestID: "4d1c7f0e-0000-4000-8000-000000000002",
  userIdentity: roleSession(`wardensec-proof/foothold-${RUN}-1`, "eks-proofclust-foothold--0a1b2c3d-4e5f"),
});

/** The human foothold: the executor assumed the mirror of a human role with the run's source identity. */
export const F2_HUMAN = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000003",
  requestID: "4d1c7f0e-0000-4000-8000-000000000003",
  eventSource: "iam.amazonaws.com",
  eventName: "CreateRole",
  awsRegion: "us-east-1",
  requestParameters: { roleName: `wdp-${RUN}-flag-role-2`, path: "/wardensec-proof/" },
  responseElements: null,
  userIdentity: roleSession(`wardensec-proof/foothold-${RUN}-2`, `wdp-${RUN}-c07`, {
    sourceIdentity: `wdp-${RUN}-c07`,
  }),
});

/** The pipeline foothold: a mirror reached through the run's own OIDC issuer, carrying the run's source identity. */
export const F3_PIPELINE = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000004",
  requestID: "4d1c7f0e-0000-4000-8000-000000000004",
  eventSource: "lambda.amazonaws.com",
  eventName: "UpdateFunctionCode20150331v2",
  requestParameters: { functionName: `wdp-${RUN}-goal-3` },
  userIdentity: roleSession(`wardensec-proof/foothold-${RUN}-3`, "pipeline", {
    sourceIdentity: `wdp-${RUN}-c11`,
    webIdFederationData: {
      federatedProvider: `arn:aws:iam::${ACCOUNT}:oidc-provider/wdp-${RUN}-issuer.s3.eu-west-1.amazonaws.com`,
      attributes: {},
    },
  }),
});

/** The leaked-key foothold: the proof user's own key. An IAM user's call carries no session issuer and no source identity. */
export const F4_LEAKED_KEY = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000005",
  requestID: "4d1c7f0e-0000-4000-8000-000000000005",
  eventSource: "sqs.amazonaws.com",
  eventName: "SetQueueAttributes",
  requestParameters: { queueUrl: `https://sqs.eu-west-1.amazonaws.com/${ACCOUNT}/wdp-${RUN}-goal-4` },
  responseElements: null,
  userIdentity: {
    type: "IAMUser",
    principalId: "AIDAEXAMPLEUSERID0001",
    arn: `arn:aws:iam::${ACCOUNT}:user/wardensec-proof/foothold-${RUN}-f4`,
    accountId: ACCOUNT,
    userName: `foothold-${RUN}-f4`,
  },
});

export const PROOF_GOLDENS = { F1_IRSA, F1_POD_IDENTITY, F2_HUMAN, F3_PIPELINE, F4_LEAKED_KEY } as const;

/** A real workload's role session: the plainest non-proof principal. */
export const NON_PROOF = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000010",
  requestID: "4d1c7f0e-0000-4000-8000-000000000010",
  requestParameters: { name: "/payments/feature-flag", type: "String", overwrite: true },
  userIdentity: roleSession("app-deployer", "deploy-42", { sourceIdentity: "deploy-bot" }),
});

/** Names one character away from a proof principal, each of which must match nothing. */
export const LOOKALIKES = {
  rootPathRole: base({ userIdentity: roleSession("wardensec-proof-lookalike", "s1") }),
  otherPath: base({ userIdentity: roleSession("wardensec-proofs/foothold-x", "s2") }),
  otherRunSource: base({ userIdentity: roleSession("app-deployer", "s3", { sourceIdentity: "wdp-zzz999zzz-c01" }) }),
  userOutsidePath: base({
    userIdentity: {
      type: "IAMUser",
      principalId: "AIDAEXAMPLEUSERID0002",
      arn: `arn:aws:iam::${ACCOUNT}:user/foothold-${RUN}-f4`,
      accountId: ACCOUNT,
      userName: `foothold-${RUN}-f4`,
    },
  }),
  sessionNamedLikeRun: base({ userIdentity: roleSession("app-deployer", `wdp-${RUN}-c01`) }),
} as const;

/** A Defend act during the run: in the anchor query (it is how a containment shows), never a sentinel hit. */
export const DEFEND_ACT = base({
  eventID: "9a8b7c6d-0000-4000-8000-000000000020",
  requestID: "4d1c7f0e-0000-4000-8000-000000000020",
  eventSource: "iam.amazonaws.com",
  eventName: "PutRolePolicy",
  awsRegion: "us-east-1",
  userIdentity: roleSession("Wardensec-Defend-Act", "act", {
    sourceIdentity: `wd-defend-${"0123456789abcdef".repeat(2)}`,
  }),
});

/** EventBridge's envelope around a CloudTrail record, as the default bus delivers it. */
export const envelope = (record: Rec): Rec => ({
  version: "0",
  id: "6f3e2d1c-0000-4000-8000-0000000000aa",
  "detail-type": "AWS API Call via CloudTrail",
  source: `aws.${String(record.eventSource).split(".")[0]}`,
  account: ACCOUNT,
  time: record.eventTime,
  region: record.awsRegion,
  resources: [],
  detail: record,
});
