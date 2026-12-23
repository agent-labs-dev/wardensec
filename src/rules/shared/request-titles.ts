export const cognitoRequestResources = {
  "cognito-idp:AdminCreateUser": { type: "userpool", noun: "user pool" },
  "cognito-idp:ListUsers": { type: "userpool", noun: "user pool" },
  "cognito-idp:CreateUserPoolClient": { type: "userpool", noun: "user pool", target: "app client" },
  "cognito-idp:UpdateUserPoolClient": { type: "userpool", noun: "user pool", target: "app client" },
  "cognito-idp:DeleteUserPoolClient": { type: "userpool", noun: "user pool", target: "app client" },
  "cognito-idp:UpdateUserPool": { type: "userpool", noun: "user pool" },
  "cognito-idp:DeleteUserPool": { type: "userpool", noun: "user pool" },
  // SignUp uses an app client, and IAM does not authorize the call. See the SignUp API reference for the user pool.
  "cognito-idp:SignUp": { type: "userpool", noun: "user pool" },
  "cognito-identity:DescribeIdentityPool": { type: "identitypool", noun: "identity pool" },
} as const;

export function cognitoResource(action: keyof typeof cognitoRequestResources, sentenceStart = false) {
  const noun = cognitoRequestResources[action].noun;
  return sentenceStart ? noun.charAt(0).toUpperCase() + noun.slice(1) : noun;
}

export const cognitoTitles = {
  ADMIN_CREATED: `${cognitoResource("cognito-idp:AdminCreateUser", true)} accounts created outside sign-up`,
  POOL_LISTED: `${cognitoResource("cognito-idp:ListUsers", true)} users listed at volume`,
  SIGNUP_BURST: `Sign-ups to the ${cognitoResource("cognito-idp:SignUp")} from one network at volume`,
  POOL_CONFIG_CHANGED: `${cognitoResource("cognito-idp:UpdateUserPool", true)} configuration changed`,
  RULE: `${cognitoResource("cognito-idp:AdminCreateUser", true)} abuse`,
} as const;

export const requestTitles = {
  "V-002": "A request to change audit logging or detection was refused",
  "V-005": "Unusual signing or public key requests included refused calls",
  "V-018": "Unusual requests for secret data or listings included refused calls",
  "V-020a": `A burst of ${cognitoResource("cognito-idp:SignUp")} sign-up requests included refused calls`,
  "V-022": "An IAM user console sign-in request was refused",
  "V-043": "A burst of identity listing requests included refused calls",
  "V-045": "A request involving a decoy was refused",
} as const;

// Refused console sign-ins of one user in the window: one is graded low, repeated refusals medium, many high.
export const REFUSED_SIGN_IN_REPEATED = 2;
export const REFUSED_SIGN_IN_MANY = 5;
export const SIGN_IN_OUTCOME_UNKNOWN = "An IAM user console sign-in outcome was not recorded";

export const REFUSED_TITLES = {
  GPU_LAUNCH_NEW: "Accelerated instances requested and refused",
  FLEET_REQUEST_NEW: "Spot or fleet capacity requested and refused",
  ML_COMPUTE_NEW: "ML or batch compute creation requested and refused",
  MODEL_ACCESS_NEW: "Foundation-model access requested and refused",
  AI_CONTROLS_REMOVED: "Removal of model invocation logging or a guardrail requested and refused",
  MAIL_SENDING_NEW: "Mail sending or identity change requested and refused",
} as const;
