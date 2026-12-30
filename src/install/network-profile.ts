// How far this machine is from the account's Region, from reads the run makes anyway. Setup's budgets grow with it.
// Never written to the journal, the plan or their hashes.

// One slow answer must not move the estimate.
const MEDIAN_OF = 5;
// Budgets narrow only after this many reads without a slow spell.
const RECENT = 25;
const FLOOR_MS = 40;
const CEILING_MS = 1500;

// Small both ways: the time is the network's, not the service's.
const SMALL_READS: ReadonlySet<string> = new Set([
  "sts:GetCallerIdentity",
  "iam:GetRole",
  "iam:GetPolicy",
  "iam:ListRoleTags",
  "s3:GetBucketVersioning",
  "s3:HeadBucket",
]);

const samples: number[] = [];

export const measuresNetwork = (pair: string): boolean => SMALL_READS.has(pair);

/** Only on a connection already open: a first call also pays for DNS and TLS. */
export function recordRoundTrip(ms: number): void {
  if (!Number.isFinite(ms) || ms < 0) return;
  samples.push(ms);
  if (samples.length > RECENT) samples.shift();
}

/** The slowest median among the recent reads, or null until five have been timed. */
export function networkRoundTripMs(): number | null {
  if (samples.length < MEDIAN_OF) return null;
  let slowest = FLOOR_MS;
  for (let end = MEDIAN_OF; end <= samples.length; end++) {
    const five = samples.slice(end - MEDIAN_OF, end).sort((a, b) => a - b);
    slowest = Math.max(slowest, five[Math.floor(MEDIAN_OF / 2)] ?? FLOOR_MS);
  }
  return Math.min(CEILING_MS, slowest);
}

/** Test-only. */
export function forgetRoundTrips(): void {
  samples.length = 0;
}
