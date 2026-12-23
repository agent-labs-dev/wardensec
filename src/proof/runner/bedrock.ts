import type { Transport } from "../../awslite/http.js";
import type { JsonObjectInput } from "../../awslite/json.js";
import type { Credentials } from "../../awslite/sigv4.js";
import {
  type BedrockRuntimeClient,
  bedrockRuntimeClient,
  type Message,
  type MessageBlock,
} from "../../awslite/svc/bedrock-runtime.js";
import type { JsonValue } from "../../model/primitives.js";
import type { Block, ConverseMessage, ConverseSeam } from "./swarm.js";

// Track B's model transport: the swarm's Converse seam over src/awslite's Bedrock Runtime client, in the customer's
// own account and Region, signed with the executor task role (R2), whose only model grant is the one attacker model
// the launch names. Nothing here keeps what the model writes: the reply's turn goes back to the swarm, which hands its
// call to the executor and keeps counts only. Token counts come from Bedrock's own usage block.

/** The swarm's message blocks are the client's (a turn's input is plain JSON either way). */
function block(b: Block): MessageBlock {
  if (b.kind === "turn") return { kind: "turn", id: b.id, input: b.input as JsonObjectInput };
  return b;
}

function message(m: ConverseMessage): Message {
  return { role: m.role, content: m.content.map(block) };
}

export function bedrockConverse(client: BedrockRuntimeClient): ConverseSeam {
  return {
    async converse(c) {
      const r = await client.converse({
        modelId: c.modelId,
        mode: c.mode,
        schema: c.schema as JsonObjectInput,
        system: c.system,
        messages: c.messages.map(message),
        maxTokens: c.maxTokens,
      });
      return {
        turn: r.turn as { readonly [key: string]: JsonValue } | null,
        turnStatus: r.turnStatus,
        turnId: r.turnId,
        // The raw string: a refusal is told from every other stop by the swarm, and the record keeps the word.
        stopReason: r.rawStopReason ?? r.stopReason,
        usage: { inputTokens: r.usage.inputTokens, outputTokens: r.usage.outputTokens },
        requestId: r.requestId,
      };
    },
  };
}

export interface BedrockSeamOptions {
  readonly region: string;
  /** The executor task role's credentials (R2), read on every call so a refresh is used at once. */
  readonly credentials: () => Credentials;
  readonly transport?: Transport | undefined;
  readonly now?: (() => Date) | undefined;
}

/** The seam over a fresh client for one Region. */
export function bedrockSeam(o: BedrockSeamOptions): ConverseSeam {
  return bedrockConverse(
    bedrockRuntimeClient({ region: o.region, credentials: o.credentials, transport: o.transport, now: o.now }),
  );
}
