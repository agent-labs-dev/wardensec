import type { PostureFacts } from "../assurance.js";

// The baseline install: one account, one keeper with one synced passkey, the Witness in this account, no organisation
// guard, audit logs off by signed choice, one e-mail channel, an AWS-assigned signing address.
export function baselineFacts(over: Partial<PostureFacts> = {}): PostureFacts {
  return {
    signed_on: "2026-10-01",
    keepers: [{ name: "Ana", key_class: "synced", keys: 1 }],
    keepers_at_signed: 1,
    key_class_at_signed: "synced",
    locks: { quiet_h: 12, access_h: 24, defend_h: 24, orders_h: 24, trust_h: 72, critical_min: 15, revert_min: 30 },
    confirmation: { signed: "email", live: "email" },
    floors: { authority: "synced", defend: "synced", defend_critical: "synced" },
    floors_unmet: 0,
    witness: { signed: "this_account", live: "this_account", checks_ok: null },
    guard: { signed: "none", live: "none", member_account: false },
    containment: { signed: "reassertion", live: "reassertion" },
    defend_code: { identities: 2, at_signed: 2 },
    records: { locked: true },
    channels: { email: 1, other: 0, at_signed: 1 },
    signing: { kind: "aws_assigned", host: "sign-abc123.example-aws.com" },
    audit_log: { signed: "off", live: "off" },
    licence: "defend-early",
    node: { signed_dedicated: false, live_dedicated: false },
    installer_mfa: "identity_provider",
    ...over,
  };
}
