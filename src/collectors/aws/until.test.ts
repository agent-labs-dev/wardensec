import { GetObjectCommand, PutObjectCommand } from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import { clientUntil } from "./until.js";

const at = { Bucket: "b", Key: "k" };

function recorder() {
  const sent: { command: object; abortSignal: AbortSignal | undefined }[] = [];
  const send = (command: object, options?: { abortSignal?: AbortSignal }): Promise<string> => {
    sent.push({ command, abortSignal: options?.abortSignal });
    return Promise.resolve("answer");
  };
  return { client: { send }, sent };
}

describe("a client held to a signal", () => {
  it("sends while the signal stands and nothing after it", async () => {
    const { client, sent } = recorder();
    const stop = new AbortController();
    const held = clientUntil(client, stop.signal);
    expect(await held.send(new GetObjectCommand(at))).toBe("answer");
    stop.abort();
    for (const command of [new GetObjectCommand(at), new PutObjectCommand(at)])
      await expect(held.send(command)).rejects.toMatchObject({ name: "AbortError" });
    expect(sent).toHaveLength(1);
  });

  it("ends a read still out at either signal, and lets a sent put run to its end", async () => {
    const { client, sent } = recorder();
    const stop = new AbortController();
    const own = new AbortController();
    const held = clientUntil(client, stop.signal);
    await held.send(new GetObjectCommand(at), { abortSignal: own.signal });
    await held.send(new GetObjectCommand(at));
    await held.send(new PutObjectCommand(at));
    own.abort();
    expect(sent.map((s) => s.abortSignal?.aborted)).toEqual([true, false, undefined]);
    stop.abort();
    expect(sent.map((s) => s.abortSignal?.aborted)).toEqual([true, true, undefined]);
  });
});
