import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import type { ParameterSpec } from "./contract.js";

// The links the install hands an operator: each opens an AWS, Cognito or Secrets Manager page under the operator's own
// identity, never a Warden form.

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const STACK_NAME = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
const STACK_ID = /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f-]{36}$/;
const PARAMETER_NAME = /^[A-Za-z0-9]{1,255}$/;
const S3_URL =
  /^https:\/\/(?:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3\.[a-z0-9-]+\.amazonaws\.com|s3\.[a-z0-9-]+\.amazonaws\.com\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\/[A-Za-z0-9!_.*'()/-]+(?:\?[A-Za-z0-9%&=._~-]*)?$/;
const CONSOLE_URL = /^https:\/\/(?:[a-z0-9-]+\.)?console\.aws\.amazon\.com\/[A-Za-z0-9/._~%?&=#:+-]*$/;
const ACCOUNT = /^[0-9]{12}$/;
const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const SECRET_NAME = /^[A-Za-z0-9/_+=.@-]{1,512}$/;
const COGNITO_DOMAIN = /^wardensec-edge-[a-z2-7]{8}\.auth\.[a-z0-9-]+\.amazoncognito\.com$/;
const CLIENT_ID = /^[a-z0-9]{1,128}$/;
const CONSOLE_PATH = /^\/[a-z0-9/-]{0,64}$/;
const PARAMETER_VALUE_MAX_BYTES = 4096;

// The console's sign-out landing page, served by the load balancer's fixed response (rule 1).
export const SIGNED_OUT_PATH = "/signed-out";

export function strictEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function need(ok: boolean, what: string): void {
  if (!ok) throw new Error(`not a link value: ${what}`);
}

export interface QuickCreateInput {
  region: string;
  // An S3 URL (https://<bucket>.s3.<region>.amazonaws.com/<key> or the path style), presigned or not.
  templateUrl: string;
  stackName: string;
  // In link order.
  parameters: Readonly<Record<string, string>>;
  // The template's parameters: a name outside them is refused, a NoEcho one is left out.
  spec: readonly ParameterSpec[];
}

export function quickCreateUrl(p: QuickCreateInput): string {
  need(REGION.test(p.region), "region");
  need(S3_URL.test(p.templateUrl), "templateURL");
  need(STACK_NAME.test(p.stackName), "stackName");
  const specs = new Map(p.spec.map((s) => [s.name, s]));
  let params = "";
  for (const [name, value] of Object.entries(p.parameters)) {
    need(PARAMETER_NAME.test(name), "parameter name");
    const spec = specs.get(name);
    if (spec === undefined) throw new Error(`not a link value: ${name} is not a parameter of this template`);
    // A typed parameter is refused rather than dropped. Dropping it silently would leave a link that looks like it
    // carries the value, and whoever built it would never learn that the human still has to type it.
    if (spec.typed === true) throw new Error(`not a link value: ${name} is typed by the operator, never prefilled`);
    if (spec.noEcho === true) continue;
    need(Buffer.byteLength(value) <= PARAMETER_VALUE_MAX_BYTES, `${name} is over 4,096 bytes`);
    params += `&param_${name}=${strictEncode(value)}`;
  }
  return `https://${p.region}.console.aws.amazon.com/cloudformation/home?region=${p.region}#/stacks/create/review?templateURL=${strictEncode(p.templateUrl)}&stackName=${strictEncode(p.stackName)}${params}`;
}

// The update wizard for one stack. The console does not prefill parameters on update, so the page names the ones to
// change beside the link.
export function updateStackUrl(p: { region: string; stackId: string; templateUrl?: string }): string {
  need(REGION.test(p.region), "region");
  need(STACK_ID.test(p.stackId), "stackId");
  let url = `https://${p.region}.console.aws.amazon.com/cloudformation/home?region=${p.region}#/stacks/update/template?stackId=${strictEncode(p.stackId)}`;
  if (p.templateUrl !== undefined) {
    need(S3_URL.test(p.templateUrl), "templateURL");
    url += `&templateURL=${strictEncode(p.templateUrl)}`;
  }
  return url;
}

export function switchRoleUrl(p: {
  account: string;
  roleName: string;
  displayName?: string;
  redirectUri?: string;
}): string {
  need(ACCOUNT.test(p.account), "account");
  need(ROLE_NAME.test(p.roleName), "roleName");
  const displayName = p.displayName ?? p.roleName;
  need(ROLE_NAME.test(displayName), "displayName");
  let url = `https://signin.aws.amazon.com/switchrole?account=${p.account}&roleName=${strictEncode(p.roleName)}&displayName=${strictEncode(displayName)}`;
  if (p.redirectUri !== undefined) {
    need(CONSOLE_URL.test(p.redirectUri), "redirect_uri");
    url += `&redirect_uri=${strictEncode(p.redirectUri)}`;
  }
  return url;
}

export function secretsManagerSecretUrl(p: { region: string; name: string }): string {
  need(REGION.test(p.region), "region");
  need(SECRET_NAME.test(p.name), "secret name");
  return `https://${p.region}.console.aws.amazon.com/secretsmanager/secret?name=${strictEncode(p.name)}&region=${p.region}`;
}

// Cognito's logout endpoint, returning to the load balancer's signed-out page on the console host.
export function cognitoLogoutUrl(p: { cognitoDomain: string; clientId: string; consoleHostname: string }): string {
  need(COGNITO_DOMAIN.test(p.cognitoDomain), "Cognito domain");
  need(CLIENT_ID.test(p.clientId), "client id");
  need(HOSTNAME_PATTERN.test(p.consoleHostname), "console hostname");
  return `https://${p.cognitoDomain}/logout?client_id=${strictEncode(p.clientId)}&logout_uri=${strictEncode(`https://${p.consoleHostname}${SIGNED_OUT_PATH}`)}`;
}

// Managed login's page for adding a sign-in passkey (optional; decisions use the signing passkey instead).
export function cognitoPasskeysAddUrl(p: {
  cognitoDomain: string;
  clientId: string;
  consoleHostname: string;
  path: string;
}): string {
  need(COGNITO_DOMAIN.test(p.cognitoDomain), "Cognito domain");
  need(CLIENT_ID.test(p.clientId), "client id");
  need(HOSTNAME_PATTERN.test(p.consoleHostname), "console hostname");
  need(CONSOLE_PATH.test(p.path), "path");
  return `https://${p.cognitoDomain}/passkeys/add?client_id=${strictEncode(p.clientId)}&redirect_uri=${strictEncode(`https://${p.consoleHostname}${p.path}`)}`;
}
