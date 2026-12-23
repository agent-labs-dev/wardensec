import type { Ec2Client } from "../../../../src/awslite/svc/ec2.js";
import type { IamClient } from "../../../../src/awslite/svc/iam.js";

// An entry for tools/lambda-grants.test.ts. The handler reaches quarantine and isolate; `unreached` names a call no
// path from the handler reaches, so a role need not (and, in equality mode, must not) allow it.

export interface Clients {
  readonly iam: IamClient;
  readonly ec2: Ec2Client;
}

async function quarantine(c: Clients, role: string, policy: string): Promise<void> {
  await c.iam.attachRolePolicy(role, policy);
}

async function isolate(c: Clients, instance: string): Promise<void> {
  await c.ec2.createTags([instance], [{ key: "wardensec:isolated", value: "0123456789ab" }]);
}

export async function unreached(c: Clients, instance: string): Promise<void> {
  await c.ec2.modifyInstanceMetadataOptions(instance, { httpEndpoint: "disabled" });
}

export async function handler(c: Clients): Promise<void> {
  await quarantine(c, "app-backend", "arn:aws:iam::111122223333:policy/wardensec/Wardensec-Defend-DenyAll");
  await isolate(c, "i-0abc1234def567890");
}
