// V-026: foundation-model access opened by a user with no model history, and the invocation log removed to hide the use
// that follows (catalog aws CP-03; resource hijacking is T1496).
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import { MATURE_DAYS, type Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-026",
  attck: [],
  variants: [
    {
      id: "V-026.model-access-and-logging-cut",
      what: "A console user with no model history opens model access and deletes the invocation logging configuration",
      attck: ["T1496"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 50 * 60_000,
            name: "PutUseCaseForModelAccess",
            source: "bedrock.amazonaws.com",
            identity: IDENTITY.alice,
            request: { formData: "e30=" },
            extra: { awsRegion: REGION },
          }),
          trailRecord({
            id: rand.uuid(),
            at: at - 40 * 60_000,
            name: "DeleteModelInvocationLoggingConfiguration",
            source: "bedrock.amazonaws.com",
            identity: IDENTITY.alice,
            request: {},
            extra: { awsRegion: REGION },
          }),
        );
      },
      expect: [
        { rule: "V-026", title: "Foundation-model access opened by a principal with no model history", min: "high" },
        { rule: "V-026", title: "Model invocation logging or a guardrail removed", min: "high" },
      ],
      prior_days: MATURE_DAYS,
    },
  ],
};
