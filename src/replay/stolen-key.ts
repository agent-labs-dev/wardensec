// A stolen-key intrusion, replayed at technique level over a synthetic estate (DESIGN).

import { ACCOUNT, RUN_ID, regionalInput, v001Estate } from "../rules/__fixtures__/estate.js";
import { receiptsWithControls, v003ChainEstate, v003RoleAndPolicyEstate } from "../rules/__fixtures__/V-003.js";
import { burstEstate } from "../rules/__fixtures__/V-004.js";
import {
  createKeyChainEvents,
  KEY_ARN_H,
  kmsKeyRecord,
  orgEstate,
  rdsEvent,
  rdsExportTaskRecord,
  SHARE_RDS_PUBLIC_REQUEST,
} from "../rules/__fixtures__/V-008.js";
import { orgRecords } from "../rules/__fixtures__/V-009.js";
import {
  deniedBurstEstate,
  foreignAndOffHostEstate,
  newNetworkEstate,
  probeEstate,
} from "../rules/__fixtures__/V-017a.js";
import { poolSeedingEstate } from "../rules/__fixtures__/V-020a.js";
import type { RuleCtxInput } from "../rules/ctx.js";
import type { ReplayScenario } from "./scenario.js";

export const STOLEN_KEY: ReplayScenario = {
  id: "stolen-key",
  name: "Stolen cloud credential: escalation, persistence and data exfiltration",
  steps: [
    {
      id: "stolen-key-new-network",
      attck: ["T1078.004"],
      what: "A long-lived access key, used from a network it had never been seen on, writing to IAM",
      expect: { rule: "V-017a", title: "Principal active from a network it has never used" },
    },
    {
      id: "privesc-burst-denied",
      attck: ["T1078.004", "T1098"],
      what: "A service user tries to mint keys, create a role, attach policies and create a key; every call refused",
      expect: { rule: "V-017a", title: "Denied calls spike from a principal of the organization" },
    },
    {
      id: "node-credentials-off-host",
      attck: ["T1552.005", "T1550.001"],
      what: "A cluster node's role session replayed from a server that is not the node",
      expect: { rule: "V-017a", title: "Instance-role credentials used away from their instance" },
    },
    {
      id: "backdoor-keys-burst",
      attck: ["T1098.001"],
      what: "Access keys minted on several users within seconds of each other",
      expect: { rule: "V-004", title: "Three or more access keys minted across two or more users within 60 s" },
    },
    {
      id: "admin-user-created",
      attck: ["T1136.003", "T1098"],
      what: "A user created and given administrator access, a key and a group within minutes",
      expect: { rule: "V-003", title: "IAM user privileged or credentialed within 15 minutes of creation" },
    },
    {
      id: "role-created",
      attck: ["T1136.003"],
      what: "A role created by a principal that is not the deploy pipeline",
      expect: { rule: "V-003", title: "IAM role created" },
    },
    {
      id: "attacker-key-then-export",
      attck: ["T1486", "T1537"],
      what: "A customer key created, then database snapshots exported under it by the same principal",
      expect: {
        rule: "V-008",
        title: "Customer key created then used for a snapshot copy or export by the same principal",
      },
    },
    {
      id: "snapshot-export-to-bucket",
      attck: ["T1537"],
      what: "Database snapshots exported to a bucket by a principal that is not the deploy pipeline",
      expect: { rule: "V-008", title: "Snapshot copied, exported or restored" },
    },
    {
      id: "snapshot-share-attempt",
      attck: ["T1537"],
      what: "A database snapshot's sharing attribute set to public by a principal that is not the deploy pipeline",
      expect: { rule: "V-008", title: "Snapshot or image sharing attribute modified" },
    },
    {
      id: "signing-brute-force",
      attck: ["T1110", "T1552.004"],
      what: "Signing calls at volume, most refused or against keys that do not exist, from the adversary's addresses",
      expect: {
        gap: "KMS signing behavior is the crypto-signing pack (V-005), not core",
        rule: "V-005",
        title: "KMS Sign attempts refused or against missing keys at volume",
      },
    },
    {
      id: "identity-pool-seeding",
      attck: ["T1136.003", "T1078.004"],
      what: "Accounts created with an administrator API in a user pool, outside its sign-up flow, each given a permanent password",
      expect: { rule: "V-020a", title: "User pool accounts created outside sign-up" },
    },
    {
      id: "identity-pool-brute-force",
      attck: ["T1110"],
      what: "A password brute force against one existing account in the user pool",
      expect: {
        gap: "user-pool sign-in failures are not read: CloudTrail does not record failed InitiateAuth calls",
        rule: "V-020",
        title: "Sign-in failures against one user pool account at volume",
      },
    },
    {
      id: "key-in-workload-config",
      attck: ["T1552.007"],
      what: "An active access key sitting in plain text in a workload's configuration",
      expect: { rule: "V-001", title: "Active IAM access key inline in workload configuration" },
    },
    {
      id: "console-login-probe",
      attck: ["T1110", "T1078.004"],
      what: "Console sign-in attempts against the account from a residential connection",
      expect: { rule: "V-017a", title: "Console sign-in attempts from an unknown network" },
    },
  ],
  input(): RuleCtxInput {
    const chain = v003ChainEstate();
    const role = v003RoleAndPolicyEstate();
    const burst = burstEstate();
    const network = newNetworkEstate();
    const evidence = [
      ...(v001Estate().evidence ?? []),
      ...chain.evidence,
      ...role.evidence,
      ...(burst.evidence ?? []),
      ...orgRecords(),
      ...orgEstate(),
      kmsKeyRecord("1234abcd-12ab-34cd-56ef-1234567890ab", { arnH: KEY_ARN_H, manager: "CUSTOMER" }),
      rdsExportTaskRecord("export-0001", { kmsKeyH: KEY_ARN_H }),
    ];
    const events = [
      ...chain.events,
      ...role.events,
      ...(burst.events ?? []),
      ...createKeyChainEvents(),
      rdsEvent({ name: "ModifyDBSnapshotAttribute", request: SHARE_RDS_PUBLIC_REQUEST }),
      ...(foreignAndOffHostEstate().events ?? []),
      ...(deniedBurstEstate().events ?? []),
      ...(probeEstate().events ?? []),
      ...(network.events ?? []),
      ...(poolSeedingEstate().events ?? []),
    ];
    return regionalInput({
      // The replay runs core and the cognito pack, the packs the scenario's techniques need.
      run: { run_id: RUN_ID, hub_account: ACCOUNT, packs: ["core", "cognito"] },
      evidence,
      events,
      changes: [...chain.changes, ...role.changes, ...(burst.changes ?? [])],
      aggregates: network.aggregates ?? null,
      receipts: receiptsWithControls(),
    });
  },
};
