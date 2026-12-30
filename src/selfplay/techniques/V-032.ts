// V-032: a shell on a host through the cloud's own API (catalog aws PS-05).
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-032",
  attck: [],
  variants: [
    {
      id: "V-032.ssm-run-command",
      what: "A console user runs a shell script on two instances through SSM Run Command",
      attck: ["T1651"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 40 * 60_000,
            name: "SendCommand",
            source: "ssm.amazonaws.com",
            identity: IDENTITY.alice,
            request: {
              instanceIds: ["i-0selfplayhost00001", "i-0selfplayhost00002"],
              documentName: "AWS-RunShellScript",
              parameters: { commands: ["id"] },
            },
            extra: { awsRegion: REGION },
          }),
        );
      },
      expect: [{ rule: "V-032", title: "Command run on hosts through SSM", min: "high" }],
    },
  ],
};
