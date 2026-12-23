import { PublishCommand, type PublishCommandInput } from "@aws-sdk/client-sns";
import { pagerSubject } from "../awslite/pager-subject.js";

export function pagerPublishCommand(input: PublishCommandInput): PublishCommand {
  return new PublishCommand({ ...input, Subject: pagerSubject(input.Subject) });
}
