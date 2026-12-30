import { stayText } from "../footprint/uninstall-plan.js";

export const EDGE_CONSOLE_CLOSED =
  "The console is closed. The signing page stays reachable so reopening can be signed.";

export const signerAdministratorSteps = (host: string): string =>
  `To close signing too, the account administrator signs in to AWS, follows the Alb resource in the wardensec-edge CloudFormation stack to its HTTPS listener, and adds a priority 19 rule for the exact host ${host} returning a fixed HTTP 503. To reopen signing, the administrator deletes that rule.`;

/** The way to close the console without a signed switch. The endpoint's own rules use priorities 1 to 3 and from 10. */
export const consoleAdministratorSteps = (host: string | undefined): string =>
  `To close the console at once, the account administrator signs in to AWS, follows the Alb resource in the wardensec-edge CloudFormation stack to its HTTPS listener, and adds a priority 4 rule for the exact host ${host ?? "of the console"} returning a fixed HTTP 503. The administrator deletes that rule after the signed switch is applied.`;

export const EDGE_RECORDS_UNREAD =
  "The install inventory or the AWS resources it names could not be read. For a permission refusal, use a hub administrator session, run `warden footprint --uninstall-plan`, then retry removal.";
export const EDGE_ADDRESS_UNREAD =
  "The console address settings could not be read. Check wardensec-address in CloudFormation, then retry removal.";

export const edgeLogsKept = (bucket: string): string =>
  stayText({ name: bucket, kind: "AWS::S3::Bucket", reason: "access_logs" });

export const ADDRESS_NO_APPROVAL =
  "wardensec-address is absent. This machine holds no record of the approved zone. Check Route 53 hosted zones for the console's address and review its records.";
export const ADDRESS_ZONE_UNREAD =
  "The approved address zone could not be confirmed. Check wardensec-address and its zone in Route 53.";
export const zoneStillPresent = (name: string, id: string, extra: boolean) =>
  `The approved zone for ${name} (${id}) still exists. ${extra ? "It contains DNS records outside the approval." : "Route 53 has not removed it."} Check its records before removing it.`;
export const zoneUnread = (name: string, id: string, code: string) =>
  `Could not confirm that the approved zone for ${name} (${id}) is absent (${code}). Check Route 53 with a hub administrator session.`;
