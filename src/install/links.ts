import { ALLOWED_ACTION_HOSTS, SITE_HOST } from "./checks/types.js";
import { quickCreateUrl, strictEncode } from "./urls.js";

// Every link the setup page can put in front of an operator: an AWS console page, the AWS switch-role page, GitHub,
// Slack's app page, Cognito's managed login, or the console itself.

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const STACK_ID = /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f-]{36}$/;
const STACK_SET_NAME = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
const USER_POOL_ID = /^[a-z0-9-]+_[A-Za-z0-9]+$/;
const CLUSTER = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const NODEGROUP = /^[0-9A-Za-z][A-Za-z0-9_-]{0,62}$/;
const ZONE_ID = /^Z[A-Z0-9]{1,32}$/;
const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;
const TOPIC_ARN = /^arn:aws:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$/;
const ACCOUNT = /^[0-9]{12}$/;
const CONSOLE_HOST = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CONSOLE_PATH = /^\/[a-z0-9/-]{0,64}$/;
const GITHUB_OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const GITHUB_REPO = /^[A-Za-z0-9._-]{1,100}$/;

function need(ok: boolean, what: string): void {
  if (!ok) throw new Error(`not a link value: ${what}`);
}

// https only, no credentials or port, and a host the page may send an operator to.
export function linkAllowed(url: string, consoleHostname: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || parsed.port !== "") {
    return false;
  }
  return parsed.hostname === consoleHostname || ALLOWED_ACTION_HOSTS.some((re) => re.test(parsed.hostname));
}

export function consolePageUrl(consoleHostname: string, path: string): string {
  need(CONSOLE_HOST.test(consoleHostname), "console hostname");
  need(CONSOLE_PATH.test(path), "console path");
  return `https://${consoleHostname}${path}`;
}

// ---- GitHub ----

export interface GithubRepo {
  owner: string;
  name: string;
}

// The repository a GitHub OIDC subject names: repo:<owner>/<name>:<anything>.
export function repoFromOidcSub(sub: string): GithubRepo | null {
  const match = /^repo:([^/:]+)\/([^/:]+):/.exec(sub);
  const owner = match?.[1];
  const name = match?.[2];
  if (owner === undefined || name === undefined) return null;
  if (!GITHUB_OWNER.test(owner) || !GITHUB_REPO.test(name) || name === "." || name === "..") return null;
  return { owner, name };
}

// The repository a RepositoryUrl parameter names: https://github.com/<owner>/<name>, with or without a trailing slash
// or a .git suffix.
export function repoFromUrl(url: string): GithubRepo | null {
  const match = /^https:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/.exec(url.trim());
  const owner = match?.[1];
  const name = match?.[2];
  if (owner === undefined || name === undefined) return null;
  if (!GITHUB_OWNER.test(owner) || !GITHUB_REPO.test(name) || name === "." || name === "..") return null;
  return { owner, name };
}

// GitHub's heading anchors: lower case, punctuation dropped, each space a hyphen ("Step 6 — The roles" is
// step-6--the-roles).
export function githubSlug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N} _-]/gu, "")
    .replace(/ /g, "-");
}

const DOC_PATH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/;

// One document in the repository's default branch, at a heading when one is named.
export function repoDocUrl(repo: GithubRepo, path: string, heading?: string): string {
  need(DOC_PATH.test(path) && !path.includes(".."), "document path");
  const anchor = heading === undefined ? "" : `#${githubSlug(heading)}`;
  return `https://github.com/${repo.owner}/${repo.name}/blob/HEAD/${path}${anchor}`;
}

// The install's guided steps are documented on the website, not in a repository the installer may never have cloned; a
// check links the step it is about by that heading's anchor.
export const SITE_ORIGIN = `https://${SITE_HOST}`;
export const INSTALL_STEPS_PAGE = "/docs/install-checks";
const SITE_PAGE = /^\/[a-z0-9-]+(?:\/[a-z0-9-]+)*$/;

export function siteDocUrl(page: string, heading?: string): string {
  need(SITE_PAGE.test(page), "website page");
  const anchor = heading === undefined ? "" : `#${githubSlug(heading)}`;
  return `${SITE_ORIGIN}${page}${anchor}`;
}

export function installDocUrl(heading: string): string {
  return siteDocUrl(INSTALL_STEPS_PAGE, heading);
}

export function connectWorkflowUrl(repo: GithubRepo): string {
  return `https://github.com/${repo.owner}/${repo.name}/actions/workflows/connect-console.yml`;
}

// ---- AWS console ----

function cloudFormation(region: string, fragment: string): string {
  need(REGION.test(region), "region");
  return `https://${region}.console.aws.amazon.com/cloudformation/home?region=${region}#${fragment}`;
}

export function stackDetailUrl(p: { region: string; stackId: string }): string {
  need(STACK_ID.test(p.stackId), "stackId");
  return cloudFormation(p.region, `/stacks/stackinfo?stackId=${strictEncode(p.stackId)}`);
}

export function stackDriftUrl(p: { region: string; stackId: string }): string {
  need(STACK_ID.test(p.stackId), "stackId");
  return cloudFormation(p.region, `/stacks/drifts?stackId=${strictEncode(p.stackId)}`);
}

export function stackSetUrl(p: { region: string; name: string }): string {
  need(STACK_SET_NAME.test(p.name), "StackSet name");
  return cloudFormation(p.region, `/stacksets/${strictEncode(p.name)}/stacks?permissions=self`);
}

// AWS's own sample template for the StackSet execution role, launched in the member account the operator switched to.
export const EXECUTION_ROLE_TEMPLATE_URL =
  "https://cloudformation-stackset-sample-templates-us-east-1.s3.us-east-1.amazonaws.com/AWSCloudFormationStackSetExecutionRole.yml";

export function executionRoleQuickCreateUrl(p: { region: string; administratorAccount: string }): string {
  need(ACCOUNT.test(p.administratorAccount), "administrator account");
  return quickCreateUrl({
    region: p.region,
    templateUrl: EXECUTION_ROLE_TEMPLATE_URL,
    stackName: "stackset-exec-role",
    parameters: { AdministratorAccountId: p.administratorAccount },
    spec: [{ name: "AdministratorAccountId", type: "String" }],
  });
}

export function cognitoUsersUrl(p: { region: string; userPoolId: string }): string {
  need(REGION.test(p.region), "region");
  need(USER_POOL_ID.test(p.userPoolId), "user pool id");
  return `https://${p.region}.console.aws.amazon.com/cognito/v2/idp/user-pools/${p.userPoolId}/user-management/users?region=${p.region}`;
}

export function cognitoSignInSettingsUrl(p: { region: string; userPoolId: string }): string {
  need(REGION.test(p.region), "region");
  need(USER_POOL_ID.test(p.userPoolId), "user pool id");
  return `https://${p.region}.console.aws.amazon.com/cognito/v2/idp/user-pools/${p.userPoolId}/authentication/sign-in?region=${p.region}`;
}

export function eksAddonsUrl(p: { region: string; cluster: string }): string {
  need(REGION.test(p.region), "region");
  need(CLUSTER.test(p.cluster), "cluster");
  return `https://${p.region}.console.aws.amazon.com/eks/clusters/${p.cluster}?region=${p.region}&selectedTab=cluster-add-ons-tab`;
}

export function eksComputeUrl(p: { region: string; cluster: string }): string {
  need(REGION.test(p.region), "region");
  need(CLUSTER.test(p.cluster), "cluster");
  return `https://${p.region}.console.aws.amazon.com/eks/clusters/${p.cluster}?region=${p.region}&selectedTab=cluster-compute-tab`;
}

export function eksNodegroupUrl(p: { region: string; cluster: string; nodegroup: string }): string {
  need(REGION.test(p.region), "region");
  need(CLUSTER.test(p.cluster), "cluster");
  need(NODEGROUP.test(p.nodegroup), "node group");
  return `https://${p.region}.console.aws.amazon.com/eks/clusters/${p.cluster}/node-groups/${p.nodegroup}?region=${p.region}`;
}

export function iamOidcProvidersUrl(): string {
  return "https://console.aws.amazon.com/iam/home#/identity_providers";
}

export function iamRoleUrl(roleName: string): string {
  need(ROLE_NAME.test(roleName), "role name");
  return `https://console.aws.amazon.com/iam/home#/roles/details/${strictEncode(roleName)}`;
}

export function route53ZoneUrl(zoneId: string): string {
  need(ZONE_ID.test(zoneId), "hosted zone id");
  return `https://console.aws.amazon.com/route53/v2/hostedzones#ListRecordSets/${zoneId}`;
}

export function vpcEndpointsUrl(p: { region: string; vpcId: string }): string {
  need(REGION.test(p.region), "region");
  need(VPC_ID.test(p.vpcId), "VPC id");
  return `https://${p.region}.console.aws.amazon.com/vpcconsole/home?region=${p.region}#Endpoints:vpcId=${p.vpcId}`;
}

export function snsTopicUrl(topicArn: string): string {
  const region = /^arn:aws:sns:([a-z0-9-]+):/.exec(topicArn)?.[1] ?? "";
  need(TOPIC_ARN.test(topicArn) && REGION.test(region), "topic ARN");
  return `https://${region}.console.aws.amazon.com/sns/v3/home?region=${region}#/topic/${strictEncode(topicArn)}`;
}
