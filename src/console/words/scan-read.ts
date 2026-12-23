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
  noAttempts: "recorded no attempted collector reads",
  attempts: (made: string, tried: string): string => `completed ${made} of ${tried} attempted collector reads`,
  blocked: (accounts: number, scopes: number): string =>
    `AssumeRole AccessDenied in ${n(accounts, "account", "accounts")} blocked ${n(scopes, "planned scope", "planned scopes")}`,
  whole: (tried: string, where: string): string => `made all ${tried} of its reads in ${where}`,
  // A service the scan could not use in some Regions, beside the reads: the clause, then the scopes it left open.
  unreadWithScopes: (clause: string, scopes: string | null): string =>
    scopes === null ? clause : `${clause}, so ${scopes}`,
  scopes: (completed: number, planned: number): string => `${completed} of ${planned} planned scopes completed`,
  unreadService: (names: string, regions: string, cause: "not_open" | "unresolved"): string =>
    `Coverage incomplete · Review service availability by Region — ${names} was not read in ${regions}: ${cause === "unresolved" ? "AWS does not offer it there" : "the egress proxy refused its regional host"}`,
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
  tile: (made: string, tried: string): string => `${made} of ${tried} collector reads made`,
});
