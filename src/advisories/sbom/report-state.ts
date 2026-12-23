export const SBOM_REPORT_STATE_KEY = "sbom/report-state.json";
export const SBOM_REPORT_ID = /^[A-Za-z0-9-]{1,128}$/;

export type SbomReportResult =
  | { readonly state: "failed"; readonly at: string }
  | { readonly state: "started"; readonly reportId: string };

export type SbomReportState = SbomReportResult | { readonly state: "submitting"; readonly startedAt?: string };

function timestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

export function readSbomReportState(bytes: Uint8Array): SbomReportState {
  const value = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown> | null;
  // Older reservations have no timestamp. Their lease starts at the stored object's last modification.
  if (value?.state === "submitting" && Object.keys(value).length === 1) return { state: "submitting" };
  if (value?.state === "submitting" && timestamp(value.startedAt) && Object.keys(value).length === 2)
    return { state: "submitting", startedAt: value.startedAt };
  if (value?.state === "failed" && timestamp(value.at) && Object.keys(value).length === 2)
    return { state: "failed", at: value.at };
  if (
    value?.state === "started" &&
    typeof value.reportId === "string" &&
    SBOM_REPORT_ID.test(value.reportId) &&
    Object.keys(value).length === 2
  )
    return { state: "started", reportId: value.reportId };
  throw new Error("The SBOM report state is unreadable.");
}

/** null means Inspector confirmed absence. An unread status does not settle a report. */
export const sbomReportSettled = (status: string | null | undefined): boolean =>
  status === null || status === "SUCCEEDED" || status === "FAILED" || status === "CANCELLED";
