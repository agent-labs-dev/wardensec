import type { AreaRows, CapabilityArea } from "./index.js";

// The console and the signing page behind it: the two keys of the state bucket's console prefix it writes, the notary
// it hands policy records to, the checks function its Check buttons invoke, the signing-key host its proxy admits, and
// the two addresses the load balancer forwards to it.
export const CONSOLE_AREA: CapabilityArea = {
  area: "console",
  who: ["console"],
  dial: ["console_proxy"],
  rows: ({ facts, defend }): AreaRows => {
    const on = facts.consoleEnabled;
    const auth = facts.provider ?? "none";
    const prefix = `s3://${facts.stateBucket}/wardensec/${facts.instance}/console`;
    return {
      write: on
        ? [
            { who: "console", where: `${prefix}/runs/*` },
            { who: "console", where: `${prefix}/install-checks/*/slot-*.json` },
            { who: "console", where: `${prefix}/intent-key.json` },
            // with Defend on, the plan requests, act requests and keeper signatures the console files where the
            // verifier reads them, the hub template's ConsoleWrite DefendOn resource.
            ...(defend ? [{ who: "console", where: `${prefix}/defend/*` }] : []),
            // The notary writes the authority bucket on the console's behalf, and only a record it would accept. It is
            // listed because a reader of this manifest must see every place a release can send bytes that are kept.
            { who: "console", where: "lambda:wardensec-authority-notary:live" },
            // and 6: the console's one new row. A Check button invokes the checks function, whose input is a check id
            // from a fixed list; the function reads with its own role, never the console's.
            { who: "console", where: "lambda:wardensec-checks:live" },
            // Check now on the Vulnerabilities page and Settings invokes the advisory fetch function, which takes no
            // input but whether a person asked; it reads the feed with its own role.
            { who: "console", where: "lambda:wardensec-advisories:live" },
          ]
        : [],
      dial: { console_proxy: facts.dial.console_proxy },
      receive: [
        ...(on && facts.consoleHostname !== undefined
          ? [{ host: facts.consoleHostname, auth, to: "wardensec-console:8080" }]
          : []),
        ...(on && facts.signingHostname !== undefined
          ? // the signing page is the signer function's live alias, behind the same sign-in.
            [{ host: facts.signingHostname, auth, to: "lambda:wardensec-signer:live" }]
          : []),
      ],
    };
  },
};
