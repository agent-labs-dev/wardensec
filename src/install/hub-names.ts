// How the base and hub stacks' outputs name an install's records, read one way by the gate (gate-docs.ts) and the
// launcher's reader config (setup/reader.ts). It imports nothing, so the setup tree may carry it.

export const INSTALL_ID_SHAPE = /^[a-z2-7]{8}$/;
export const STATE_BUCKET_SHAPE = /^wardensec-state-[0-9]{12}-[a-z2-7]{8}$/;
export const LEDGER_LOG_GROUP_SHAPE = /^\/wardensec\/ledger(\/[a-z2-7]{8})?$/;

export function ledgerLogGroupOf(arn: string): string | undefined {
  return /^arn:aws[a-z-]*:logs:[a-z0-9-]+:[0-9]{12}:log-group:([A-Za-z0-9_/.#-]{1,512})(:\*)?$/.exec(arn)?.[1];
}

export function authorityGenerationOf(bucket: string): number | undefined {
  const m = /^wardensec-authority-[0-9]{12}-[a-z2-7]{8}-g([0-9]{2})$/.exec(bucket);
  return m === null ? undefined : Number(m[1]);
}

/** Organization-wide Watch was configured only when the approved hub names a valid organization. */
export function hubWatchOrganization(
  params: readonly { stack: string; name: string; shown: string | null }[],
): boolean {
  const id = params.find((p) => (p.stack === "hub" || p.stack === "wardensec-hub") && p.name === "OrgId")?.shown;
  return /^o-[a-z0-9]{10,32}$/.test(id ?? "");
}
