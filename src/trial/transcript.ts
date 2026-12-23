import { createHash } from "node:crypto";

// The endpoints compare ordered wire frames to detect disagreement. A
// worker can reproduce this digest. It cannot authenticate worker findings.
export class TrialTranscript {
  private readonly hash = createHash("sha512").update("wardensec/trial/frames/v1\0");

  constructor(run: string) {
    this.hash.update(run).update("\0");
  }

  record(direction: "request" | "response", frame: Buffer): Buffer {
    this.hash.update(direction).update(frame);
    return frame;
  }

  digest(): string {
    return this.hash.digest("hex");
  }
}
