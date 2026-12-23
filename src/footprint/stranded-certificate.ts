// A console certificate CloudFormation could not delete: the deploy role deletes only certificates carrying the
// install tag, so one requested but never tagged outlives its stack. It is named with the command that removes it.

const CERTIFICATE = "AWS::CertificateManager::Certificate";
const ACM_ARN = /^arn:aws[a-z-]*:acm:([a-z0-9-]+):[0-9]{12}:certificate\/[0-9a-f-]{36}$/;

/** One stack event or resource row: its type, the physical id CloudFormation recorded, its status. */
export interface CertificateTrace {
  readonly type: string;
  readonly physicalId?: string | undefined;
  readonly status: string;
}

/** The certificates whose last recorded state, oldest first, is a failure: created or not, CloudFormation left them. */
export function strandedCertificates(trace: readonly CertificateTrace[]): string[] {
  const last = new Map<string, string>();
  for (const t of trace)
    if (t.type === CERTIFICATE && t.physicalId !== undefined && ACM_ARN.test(t.physicalId))
      last.set(t.physicalId, t.status);
  return [...last].filter(([, status]) => status.endsWith("_FAILED")).map(([arn]) => arn);
}

/** What an operator reads about one: where it is and the command that deletes it once nothing uses it. */
export function strandedCertificateLines(arns: readonly string[]): string[] {
  return arns.flatMap((arn) => [
    `Certificate ${arn} is left from this attempt: CloudFormation could not delete it and Warden will not.`,
    "Once nothing uses it, delete it yourself:",
    `  aws acm delete-certificate --certificate-arn ${arn} --region ${ACM_ARN.exec(arn)?.[1] ?? ""}`,
  ]);
}
