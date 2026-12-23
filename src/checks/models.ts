import servingFile from "../authority/kernel/data/model-serving.json" with { type: "json" };
import type { ModelsLock } from "../model/config.js";

// The release's models.lock, as the checks function's zip carries it: the zip holds no file beside its code and no
// schema library, so the lock is compiled in. src/checks/models.test.ts holds it equal to models.lock, so a release
// built from this tree probes exactly the models its lock allows.
export const RELEASE_MODELS_LOCK: ModelsLock = {
  lock_version: 3,
  provider: "bedrock",
  pinned_at: "2026-10-30T00:00:00.000Z",
  prompt_version: "p5",
  schema_version: "s2",
  roles: {
    lead: {
      maker: "anthropic",
      class: "opus",
      allow: ["anthropic.claude-opus-5-5"],
      max_in: 48000,
      max_out: 4000,
    },
    triage: {
      maker: "anthropic",
      class: "haiku",
      allow: ["anthropic.claude-haiku-5-5"],
      max_in: 16000,
      max_out: 1500,
      escalate_to: "lead",
    },
    hunt: {
      maker: "anthropic",
      class: "sonnet",
      allow: ["anthropic.claude-sonnet-5-5", "anthropic.claude-opus-5-5"],
      max_in: 32000,
      max_out: 2500,
    },
    refuter: {
      maker: "not:anthropic",
      allow: ["openai.gpt-oss-120b-1:0", "amazon.nova-pro-v1:0"],
      max_in: 16000,
      max_out: 1200,
    },
    attacker: {
      maker: "anthropic",
      class: "sonnet",
      allow: ["anthropic.claude-sonnet-5-5", "anthropic.claude-opus-5-5"],
      max_in: 32000,
      max_out: 2000,
    },
  },
  // How Bedrock serves each model: the kernel's copy, which src/llm/agent-models.test.ts holds equal to models.lock.
  serving: servingFile as unknown as ModelsLock["serving"],
};
