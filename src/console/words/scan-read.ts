// What one full scan read, in the one set of words Now, Runs, the run's page, Install and Settings print.

const n = (k: number, one: string, many: string): string => `${k} ${k === 1 ? one : many}`;

export const SCAN_READ_WORDS = Object.freeze({
  where: (accounts: number, regions: number, whole: number, clusters: number): string => {
    const r = `${n(regions, "region", "regions")}${whole < regions ? ` (${whole} read in full)` : ""}`;
    const parts = [
      n(accounts, "account", "accounts"),
      r,
      ...(clusters > 0 ? [n(clusters, "cluster", "clusters")] : []),
    ];
    return `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
  },
  noAttempts: "recorded no reads",
  attempts: (made: string, tried: string): string => `completed ${made} of ${tried} reads`,
  blocked: (accounts: number, scopes: number): string =>
    `AWS refused Warden's read role in ${n(accounts, "account", "accounts")}, which blocked ${n(scopes, "service check", "service checks")}`,
  whole: (tried: string, where: string): string => `made all ${tried} of its reads in ${where}`,
  // A service the scan could not use in some Regions, beside the reads: the clause, then the scopes it left open.
  unreadWithScopes: (clause: string, scopes: string | null): string =>
    scopes === null ? clause : `${clause}, so ${scopes}`,
  scopes: (completed: number, planned: number): string => `${completed} of ${planned} service checks completed`,
  unreadService: (names: string, regions: string, cause: "not_open" | "unresolved"): string =>
    cause === "unresolved"
      ? `AWS does not offer ${names} in ${regions}`
      : `Coverage incomplete: the egress proxy refused the regional host of ${names} in ${regions}`,
  partly: (made: string, tried: string, where: string, failed: string, gaps: string): string =>
    `made ${made} of ${tried} reads in ${where}; ${failed} did not complete: ${gaps}`,
  concise: (made: string, tried: string, incomplete: string, accounts: number, regions: number): string =>
    `${made} of ${tried} reads completed in ${n(accounts, "account", "accounts")} and ${n(regions, "region", "regions")} · ${incomplete} incomplete`,
  gap: (what: string, where: string, cluster: string | null): string =>
    `${what} in ${where}${cluster === null ? "" : `, cluster ‹${cluster}›`}`,
  more: (k: number): string => `${k} more`,
  sentence: (when: string, counts: string): string => `The full scan of ${when} ${counts}.`,
  /** What every count of reads counts, on every page that prints one. */
  basis:
    "One read is one data source in one place: an account and Region, an account's global services, or one cluster. Reads the signed scope or the run's kind leaves out are counted apart, never as incomplete.",
  /** Install's Reads tile. */
  tile: (made: string, tried: string): string => `${made} of ${tried} reads made`,
});
