import type { DeploymentIntent } from "../../install/deployment-intent.js";
import { PROTECTED } from "../../testing/defend-authority.js";

const member = { release_sha256: "a".repeat(64), apply: "c".repeat(64), expiry: null };
const local: DeploymentIntent = {
  v: 2,
  install_id: "wardensec",
  account: "111122223333",
  region: "eu-west-1",
  target: { kind: "stack", name: "wardensec-member-defend" },
  release_sha256: "a".repeat(64),
  template_sha256: "b".repeat(64),
  parameters: { DefendEnabled: "no" },
  code: {},
  before_sha256: "d".repeat(64),
  nonce: "e".repeat(32),
};
export const NIGHT_WATCH_DRAFT_VALUES = {
  order_name: "night-watch",
  order_window: "nightly",
  order_start: "22:00",
  order_end_time: "07:00",
  order_zone: "Europe/Lisbon",
  order_regions: "us-east-1\neu-west-1",
  order_automation: "arn:aws:iam::111122223333:role/rotation",
  order_per_night: "2",
  order_targets: "5",
  order_days: "30",
};
export const DEFEND_DRAFT_CASES = [
  { kind: "defend.enable", variant: "initial choice", values: { defend_class: ["identity", "contain"] } },
  {
    kind: "defend.enable",
    variant: "turn on again",
    values: { defend_class: ["identity", "contain"], protect_remove: PROTECTED[0] ?? "" },
  },
  { kind: "defend.enable", variant: "member deployment", values: { defend_class: "identity" }, member },
  { kind: "defend.disable", variant: "legacy", values: {} },
  { kind: "defend.disable", variant: "local deployment", values: {}, local: [local] },
  { kind: "defend.disable", variant: "member deployment", values: {}, member },
  { kind: "defend.disable", variant: "local and member deployment", values: {}, member, local: [local] },
  { kind: "defend.pause", variant: "pause", values: {} },
  { kind: "defend.pause", variant: "pause again", values: {} },
  { kind: "defend.resume", variant: "resume", values: {} },
  { kind: "defend.settings", variant: "limit", field: "limits", values: { cap_live_acts: "9" } },
  {
    kind: "defend.settings",
    variant: "protect an identity",
    field: "protected_add",
    values: { protect_add: "AROAEXAMPLENEWPROT01" },
  },
  {
    kind: "defend.settings",
    variant: "stop protecting an identity",
    field: "protected_remove",
    values: { protect_remove: PROTECTED[0] ?? "" },
  },
  {
    kind: "defend.settings",
    variant: "break-glass identity",
    field: "breakglass",
    values: { breakglass: "arn:aws:iam::111122223333:role/break-glass AROAEXAMPLEBREAKGL01" },
  },
  {
    kind: "defend.settings",
    variant: "deploy assumer",
    field: "deploy_assumers",
    values: { deploy_assumers: "arn:aws:iam::111122223333:role/ops AROAEXAMPLEDEPLOYR01" },
  },
  { kind: "defend.order", variant: "nightly", values: NIGHT_WATCH_DRAFT_VALUES },
  { kind: "defend.order", variant: "always", values: { ...NIGHT_WATCH_DRAFT_VALUES, order_window: "always" } },
  {
    kind: "defend.order",
    variant: "managed",
    values: { order_template: "T1-fresh-key", order_regions: "us-east-1" },
  },
  { kind: "defend.order_end", variant: "end night watch", values: {} },
  { kind: "defend.order_review", variant: "read completed rehearsal", values: {} },
] as const;

export const RELEASE_DRAFT_CASES = ["ordinary adoption", "adoption with deployment", "repair"] as const;
export const PEOPLE_DRAFT_CASES = [
  {
    kind: "keeper.invite",
    variant: "legacy invitation panel",
    person: "alice",
    values: { email: "new@example.com", display: "New keeper" },
  },
  {
    kind: "keeper.invite",
    variant: "typed invitation",
    person: "alice",
    values: { email: "new@example.com", display: "New keeper" },
  },
  { kind: "keeper.confirm", variant: "confirm the accepted key", person: "bob", values: {} },
  { kind: "credential.freeze", variant: "another keeper's key", person: "alice", values: {} },
  { kind: "credential.freeze", variant: "own spare key", person: "alice", values: {} },
  { kind: "credential.revoke", variant: "own spare key", person: "alice", values: {} },
  { kind: "keeper.remove", variant: "departed keeper", person: "alice", values: { remove_reason: "left" } },
  { kind: "keeper.remove", variant: "lost keys", person: "alice", values: { remove_reason: "lost_keys" } },
  { kind: "keeper.remove", variant: "compromised keeper", person: "alice", values: { remove_reason: "compromised" } },
  {
    kind: "people.set",
    variant: "invite a viewer",
    person: "alice",
    values: { email: "new@example.com", display: "New viewer" },
  },
  { kind: "people.set", variant: "remove a viewer", person: "alice", values: {} },
  { kind: "recovery.set", variant: "recovery wait", person: "alice", values: { lock_days: "14" } },
  {
    kind: "trust.restrict",
    variant: "refuse model",
    person: "alice",
    values: { aaguid: "01234567-abcd-4032-bcde-0123456789ab" },
  },
  { kind: "withdraw", variant: "one waiting record", person: "alice", values: {} },
  { kind: "withdraw", variant: "all waiting records", person: "alice", values: {} },
] as const;

export const SPARE_DRAFT_PAGES = ["/settings", "/passkeys", "legacy Approvers panel"] as const;

export const FINDING_DRAFT_KINDS = ["suppress", "accept_class"] as const;
export const EMBER_DRAFT_KINDS = ["ember.drill", "ember.except"] as const;
export const SUPPRESSION_DRAFT_CASES = ["plain", "contested", "renew", "end"] as const;
export const HARDEN_POLICY_DRAFT_KIND = "policy.change";

export const CASE_DRAFT_CASES = [
  ["case.close", "resolved"],
  ["case.downgrade", "authorised"],
] as const;
export const TEACH_DRAFT_KIND = "baseline.accept";

export const alertDraftCases = (keeper: string, stagedFingerprint: string, stagedAddress: string) =>
  [
    {
      kind: "witness.channels",
      variant: "pager",
      values: { op: "add_email", role: "alarm", address: "ops@example.com" },
    },
    {
      kind: "witness.channels",
      variant: "report",
      values: { op: "add_email", role: "report", address: "ops@example.com" },
    },
    {
      kind: "witness.channels",
      variant: "notice",
      values: { op: "add_email", role: "notice", keeper: keeper, address: "ops@example.com", confirm: "on" },
    },
    { kind: "witness.channels", variant: "slack", values: { op: "add_slack", role: "alarm", fp: stagedFingerprint } },
    {
      kind: "witness.channels",
      variant: "webhook",
      values: { op: "add_webhook", role: "report", fp: stagedFingerprint },
    },
    {
      kind: "witness.channels",
      variant: "replace address",
      values: { op: "restage", channel_id: "C-0000000a", address: "replacement@example.com" },
    },
    { kind: "witness.channels", variant: "replace webhook", values: { op: "restage" } },
    { kind: "witness.channels", variant: "confirm notice address", values: { op: "confirm" } },
    { kind: "witness.channels", variant: "remove report", values: { op: "remove", channel_id: "C-0000000c" } },
    {
      kind: "witness.channels",
      variant: "verified deployment",
      values: { op: "add_email", role: "alarm", address: "ops@example.com" },
    },
    {
      kind: "secret.stage",
      variant: "stage address",
      values: { op: "stage", secret: "notify_address", format: "chat", value: stagedAddress },
    },
    {
      kind: "secret.stage",
      variant: "stage signed webhook address",
      values: { op: "stage", secret: "notify_address", format: "json", value: "https://hooks.example.com/warden" },
    },
    {
      kind: "secret.stage",
      variant: "stage webhook signing key",
      values: { op: "stage", secret: "webhook_signing_key", value: "fixture-signing-key-".repeat(3) },
    },
    { kind: "witness.test", variant: "pager delivery", values: { alert_test: "pager" } },
    { kind: "witness.test", variant: "notice delivery", values: { alert_test: "notice" } },
  ] as const;

export const PENDING_DRAFT_KINDS = ["approve", "veto", "countermand"] as const;
export const LICENCE_DRAFT_KIND = "license.install";
