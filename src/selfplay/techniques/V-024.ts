// V-024: switch another tool off, or tell it to look away (catalog aws LG-13, PS-03).
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-024",
  attck: [],
  variants: [
    {
      id: "V-024.recorder-stopped",
      what: "A console user stops the Config recorder in the home region",
      attck: [],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 50 * 60_000,
            name: "StopConfigurationRecorder",
            source: "config.amazonaws.com",
            identity: IDENTITY.alice,
            request: { configurationRecorderName: "default" },
            extra: { awsRegion: REGION },
          }),
        );
      },
      expect: [
        { rule: "V-024", title: "Another security tool's alarm switched off or told to look away", min: "high" },
      ],
    },
  ],
};
