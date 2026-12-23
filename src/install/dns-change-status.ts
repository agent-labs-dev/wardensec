import { z } from "zod";
import type { AwsCaller } from "./aws-call.js";
import { DnsChangeId, DnsChangeUnverified } from "./dns-records.js";

export const RecordChange = z.object({
  ChangeInfo: z.object({ Id: DnsChangeId, Status: z.enum(["PENDING", "INSYNC"]) }),
});

export class DnsChangePending extends DnsChangeUnverified {}

export async function waitForRecordChange(
  aws: AwsCaller,
  id: string,
  sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  defer = false,
) {
  for (let attempt = 0; attempt < 60; attempt++) {
    const { ChangeInfo } = await aws.call("route53", "GetChange", { Id: id }, RecordChange);
    if (ChangeInfo.Id !== id) throw new DnsChangeUnverified("Route 53 returned a different change ID.");
    if (ChangeInfo.Status === "INSYNC") return;
    if (defer) throw new DnsChangePending("The recorded Route 53 change is still pending.");
    if (attempt < 59) await sleep(2000);
  }
  throw new DnsChangeUnverified("Route 53 has not confirmed the record change as INSYNC.");
}
