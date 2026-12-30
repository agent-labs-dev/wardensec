import type { FoldState } from "../../authority/kernel/fold.js";
import type { Transport } from "../../awslite/http.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { WindowWorld } from "./deploy-window.js";
import type { UninstallWrite } from "./uninstall-writes.js";

export interface UninstallEstate {
  readonly inventory: InstallInventory;
  readonly stacks: Set<string>;
  readonly protectedOn: Set<string>;
  readonly buckets: Map<string, number>;
  readonly repositories: Map<string, number>;
  readonly kube: Set<string>;
  readonly kms: Set<string>;
  readonly logs: Set<string>;
  readonly zones: Set<string>;
  /** The user pools in the account (the front door's pool is kept by its stack and deleted by its own step). */
  readonly pools: Set<string>;
  /** Every delete, in the order the estate saw it, with who did it. */
  readonly deletes: string[];
  readonly manifest: () => string | null;
  readonly progress: string[];
  readonly attemptVersions: string[];
  /** A stack's status while it stands (DELETE_IN_PROGRESS, DELETE_FAILED or STANDS); undefined once it is gone. */
  stackStatus(name: string): string | undefined;
  readonly mails: string[];
  readonly uninstallCalls: Record<string, unknown>[];
  /** Each preview the retirement service was asked to publish for the console's first removal signature. */
  readonly previews: { at: number; targets: string; release: string }[];
  readonly receipts: Map<string, string>;
  readonly kubeUids: Map<string, string>;
  readonly kubePolicies: string[];
  readonly retireCalls: Record<string, unknown>[];
  /** ECS: every task definition revision by ARN, with its status (ACTIVE, INACTIVE, DELETE_IN_PROGRESS). */
  readonly taskDefinitions: Map<string, string>;
  /** ECS: how many interfaces each read of the ECS VPC found. */
  readonly interfaceReads: number[];
  readonly decommissionRef: string | undefined;
  readonly stackIdOf: (name: string) => string;
  readonly otherWrites: UninstallWrite[];
  readonly initialStackIds: ReadonlySet<string>;
  readonly initialKube: ReadonlySet<string>;
  readonly ownedRevisions: ReadonlySet<string>;
  readonly retiringChange: string;
  readonly recordGateSubmission: (name: string) => void;
  readonly completeDeletion: (name: string) => void;
  readonly guard: {
    attached: boolean;
    hub: boolean;
    noData: boolean;
    replaced: boolean;
    unread: boolean | "resource" | "left";
  };
  /** Role Wardensec-Deploy's deploy window: its tags and attached policies. */
  readonly windows: WindowWorld;
  readonly loader: (pkg: string) => Promise<unknown>;
  readonly transport: Transport;
  readonly calls: { service: string; action: string; input: Record<string, unknown> }[];
  /** The fold with a decommission in force (or none, with `decommission: false`). */
  clock: () => number;
  readonly fold: () => Promise<{ state: FoldState }>;
}
