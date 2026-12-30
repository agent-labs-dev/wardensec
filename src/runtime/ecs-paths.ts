// What the ECS template sets and the ECS start reads: one list, so neither names what the other lacks.

export const ECS_BOOT_ROOT = "/tmp/wardensec-boot";
export const ECS_EGRESS_CONFIG_PATH = `${ECS_BOOT_ROOT}/egress/egress.json`;
export const ECS_BOOT_ENV = "WARDEN_ECS_BOOT";
export const ECS_SCANNER_SECRET_ENV = "WARDEN_SCANNER_SECRET";
export const ECS_EMBERS_SECRET_ENV = "WARDEN_EMBERS_SECRET";
export const ECS_PUSH_STAGED_ENV = "WARDEN_PUSH_STAGED";
export const ECS_WEBHOOK_PREFIX = "gate/runtime/webhooks/";
export const ECS_INSTALL_ID_ENV = "WARDEN_INSTALL_ID";
export const ECS_RUN_DEADLINE_MS = 3600_000;
/** What the lane and preview workers touch (health-beat.ts), and how old it may be before their check fails. */
export const ECS_HEALTH_FILE = "/tmp/warden-health";
export const ECS_HEALTH_BEAT_MS = 30_000;
export const ECS_HEALTH_STALE_MS = 180_000;
export type EcsBootObject = "config" | "log_config" | "egress";
