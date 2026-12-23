import { BUILD_KIND } from "./build-kind.js";

// SNS mails a publish that has no subject under this one; Warden never sends it.
export const SNS_DEFAULT_SUBJECT = "AWS Notification Message";

export function isWardenSubject(subject: unknown): subject is string {
  return typeof subject === "string" && subject.trim() !== "" && subject.trim() !== SNS_DEFAULT_SUBJECT;
}

// Every SNS publish passes here (tools/pager-publish.test.ts), so one without its own subject is refused unsent.
export function pagerSubject(subject: string | undefined): string {
  if (!isWardenSubject(subject)) throw new Error("an SNS publish needs its own subject");
  return `${{ commercial: "", community: "Warden community: ", test: "TEST BUILD: " }[BUILD_KIND]}${subject}`;
}
