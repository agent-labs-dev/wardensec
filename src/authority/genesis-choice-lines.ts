import { clusterChoiceWords } from "./cluster-choice-words.js";
import type { GenesisFacts } from "./kernel/genesis.js";
import { CARRY_LINES, carriedCriticalHoldS, defendLines } from "./kernel/genesiscarry.js";
import { sha256 } from "./kernel/intrinsics.js";

/** One line per choice genesis carried. Total over GenesisFacts: a field genesis gains must say how it reads back. */
const CARRIED: {
  readonly [K in keyof GenesisFacts]: ((f: GenesisFacts, account: string | undefined) => string) | null;
} = {
  signing_rp_id: (f) => `Signing host: ${f.signing_rp_id}`,
  signing_origin: (f) => `Signing origin: ${f.signing_origin}`,
  console_origin: (f) => `Console origin: ${f.console_origin}`,
  authority_bucket: (f) => `Ledger bucket: ${f.authority_bucket}`,
  release: (f) =>
    `Release: ${f.release.version} (release ${f.release.release_sha256}, kernel ${f.release.kernel_sha256})`,
  hub: (f) =>
    f.hub === null
      ? "Hub: not carried"
      : `Hub: account ${f.hub.account_id}, ${f.hub.home_region}, ${f.hub.cluster_arn === null ? "ECS" : `cluster ${f.hub.cluster_arn}`}, install ${f.hub.install_id}`,
  params: (f) =>
    f.params.length === 0
      ? "Settings: the defaults"
      : `Settings: ${f.params.map((p) => `${p.stack} ${p.name}=${p.shown}`).join(", ")}`,
  accepted_gaps: (f) =>
    f.accepted_gaps.length === 0 ? "Accepted gaps: none" : `Accepted gaps: ${f.accepted_gaps.join(", ")}`,
  people: (f) => `People who may read the console: ${f.people.length}`,
  quorums: (f) =>
    `Approvals needed: quiet ${f.quorums.quiet}, access ${f.quorums.access}, who decides ${f.quorums.root}, Defend ${f.quorums.defend}`,
  recovery_lock_days: (f) => `Recovery waits: ${f.recovery_lock_days} days`,
  recovery_commitment: (f) =>
    f.recovery_commitment === null
      ? "Recovery code: none committed"
      : `Recovery code committed: ${f.recovery_commitment}`,
  notice_hold: (f) => `Hold a change until its notice is delivered: ${f.notice_hold ? "yes" : "no"}`,
  license: (f) =>
    f.license === null ? "Licence: none (the watch is free)" : "Licence: installed at the first signature",
  witness: (f) =>
    f.witness === null
      ? "Watchdog: not carried (a Watchdog bound later must name this first signature first)"
      : `Watchdog: this account, ${f.witness.region}; checkpoint key fingerprint ${spkiFingerprint(f.witness.checkpoint_spki)}`,
  clusters: (f) =>
    f.clusters.length === 0
      ? clusterChoiceWords(f.policy)
      : `Clusters enrolled: ${f.clusters.map((c) => `${c.account}/${c.region}/${c.name} (reader key ${spkiFingerprint(c.spki)})`).join(", ")}`,
  channels: (f) => CARRY_LINES.channels(f.channels),
  assurance: (f) => CARRY_LINES.assurance(f.assurance),
  defend: (f, account) =>
    f.defend === null
      ? "Defend was not requested at the first signature."
      : defendLines(f.defend, carriedCriticalHoldS(f.assurance), account).join("; "),
  egress: (f) => CARRY_LINES.egress(f.egress),
  model: (f) => CARRY_LINES.model(f.model),
  invite: (f) => CARRY_LINES.invite(f.invite),
  policy: (f) => CARRY_LINES.policy(f.policy),
  owner_fp: (f) =>
    f.owner_fp === null
      ? "Owner address: not bound at setup"
      : "Owner address: bound at setup; the first approver's confirmation address is that address",
  // The owner channel is the owner address's line above, derived from it: not a second choice.
  owner_channel: null,
  carry: (f) => CARRY_LINES.carry(f.carry),
  // The commitment is the setup code's, checked by the fold against the hub tag; it is not a choice.
  commitment: null,
};

/** sha256 hex of a base64url SPKI, the fingerprint the readback shows for a key genesis names. */
function spkiFingerprint(spki: string): string {
  return Buffer.from(sha256(Buffer.from(spki, "base64url"))).toString("hex");
}

export function genesisChoiceLines(facts: GenesisFacts, account: string | undefined = facts.hub?.account_id): string[] {
  const carried: string[] = [];
  for (const key of Object.keys(CARRIED) as (keyof GenesisFacts)[]) {
    const line = CARRIED[key];
    if (line !== null && line !== undefined) carried.push(line(facts, account));
  }
  return carried;
}
