// THE CATALOGUE OF RECORD. tools/acts/index.ts holds the built catalogue to this table exactly: every `act` and
// `legacy` entry is there, in this order, and nothing else is.

export type RecordStatus = "act" | "reserved" | "legacy";

export interface RecordEntry {
  readonly id: string;
  readonly title: string;
  readonly status: RecordStatus;
  // For reserved and legacy entries: what is missing, or what retires it. Empty for an act.
  readonly why: string;
}

const act = (id: string, title: string): RecordEntry => ({ id, title, status: "act", why: "" });
const reserved = (id: string, title: string, why: string): RecordEntry => ({ id, title, status: "reserved", why });
const legacy = (id: string, title: string, why: string): RecordEntry => ({ id, title, status: "legacy", why });

export const ECS_CLOSE = "A11e close";

export const ACT_RECORD: readonly RecordEntry[] = Object.freeze([
  act("A00", "Preflight"),
  act("A01", "The release"),
  act("A02", "Base and gate"),
  act("A03", "Load"),
  act("A04", "What Warden may do"),
  act("A05", "Cluster readiness"),
  // ECS hosting's A05: Warden's own network, cluster and roles, as stack wardensec-ecs with Workload=off. An `e` act
  // stands in for the act before it on ECS and is never offered on EKS (src/setup/hosting-view.ts).
  act("A05e", "Warden's ECS network"),
  act("A06", "The hub"),
  act("A06b", "A new setup code"),
  // (wiring audit 2, B2, B12): the gate's AuthorityBucket and the bootstrap stacks' NodeRoleArn, once A06 made the hub.
  // Not a `b`: it follows A06's second act, and it is its own act with its own card and verifier.
  act("A06c", "The install service learns the hub"),
  act("A07", "The global watchers"),
  legacy(
    "A07b",
    "The accounts to read",
    "the watched account roles are a hand-off the organization administrator deploys with warden handoff org",
  ),
  act("A08", "Your address"),
  act("A09", "Delegate your domain"),
  act("A10", "The console endpoint"),
  act("A10b", "Protect the console load balancer"),
  act("A11", "Deploy the scanner"),
  legacy(
    "A11b",
    "Slack notifications",
    "Slack is a channel the console adds by a signed change; this step summary goes when channels are sealed at the first signature",
  ),
  // ECS hosting's A11: the same stack with Workload=on, which starts the tasks and the scan schedule. After A11b, which
  // stays straight after the act it belongs beside.
  act("A11e", "Start Warden on ECS"),
  act(ECS_CLOSE, "Close the install service's bootstrap window"),
  reserved("A12", "Narrow the install service", "no step is needed: Warden installs no separate install service"),
  act("A13", "First signature"),
  reserved(
    "A13b",
    "Seal the install service",
    "no step is needed: once a first signature exists the install service's own reconcile trigger sets its GenesisHash from position 0",
  ),
  reserved("A14", "Decoys", "decoys are created separately with warden embers create and approved in Settings"),
  act("A15", "Organization"),
  reserved(
    "A15b",
    "Watchdog",
    "no step is needed: Warden installs no Watchdog stacks, and the assurance panel shows none as posture, never as a refusal",
  ),
  act("A16", "The first run"),
  act("A17", "Verifier and containment"),
  act("A17b", "Defend's executor"),
  act("A17c", "Defend in each cluster"),
  act("A18", "A new approver set"),
  reserved("A19", "Cluster reader", "lands with the cluster reader, once per remote cluster"),
]);

// The ids sentences in setup use, so a renumbering is one edit here and a compile error everywhere it matters.
export const ACT = Object.freeze({
  preflight: "A00",
  release: "A01",
  bootstrap: "A02",
  stock: "A03",
  capabilities: "A04",
  cluster: "A05",
  ecsNetwork: "A05e",
  hub: "A06",
  newCode: "A06b",
  gateLearnsHub: "A06c",
  watchers: "A07",
  address: "A08",
  frontDoor: "A10",
  deploy: "A11",
  ecsDeploy: "A11e",
  genesis: "A13",
  organisation: "A15",
  firstRun: "A16",
  defend: "A17",
  defendHands: "A17b",
  defendClusters: "A17c",
  newGeneration: "A18",
} as const);

/** Keep the established approved-plan spelling of the close checkpoint in the release and site catalogues. */
export const catalogueId = (id: string): string => (id === "A11eClose" ? ECS_CLOSE : id);

export function recordEntry(id: string): RecordEntry | undefined {
  return ACT_RECORD.find((e) => e.id === id);
}

export const STEP_LABELS: Readonly<Record<string, string>> = {
  A02: "Install permissions",
  A03: "Copy the release",
  A05: "Prepare the cluster",
  A05e: "Build the network",
  A06: "Set up storage and alerts",
  A06c: "Connect the installer",
  A07: "Set up monitoring",
  A08: "Set up console DNS",
  A09: "Check DNS delegation",
  A10: "Set up console sign-in",
  A10b: "Protect the load balancer",
  A11: "Start Warden on EKS",
  A11e: "Start Warden on Fargate",
  "A11 close": "Close setup access",
  [ECS_CLOSE]: "Close setup access",
};
