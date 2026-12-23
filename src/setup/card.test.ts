import { describe, expect, it } from "vitest";
import { signInMilestoneHtml } from "../console/html.js";
import { SIGN_IN_MILESTONE_CLAUSE, signInReadyWords } from "../model/signin-words.js";
import { ACCOUNT, hubAct, JOURNAL_CONTEXT, REGION } from "./__fixtures__/acts.js";
import {
  aboutMinutes,
  type CardInput,
  closingScreenLines,
  FIRST_SIGN_IN_WAIT,
  finalCard,
  RECOVERY_COMMANDS,
  renderCard,
  shortSha,
} from "./card.js";

const input = (overrides: Partial<CardInput> = {}): CardInput => ({
  act: hubAct(),
  total: 20,
  actor: JOURNAL_CONTEXT.actor,
  sessionNote: "expiring in 3 h 41 min",
  release: "v0.4.1",
  capabilitiesSha256: JOURNAL_CONTEXT.capabilitiesSha256,
  actsSha256: JOURNAL_CONTEXT.actsSha256,
  ...overrides,
});

describe("the step summary the operator reads before approving one step", () => {
  it("says what it creates, modifies, removes, retains, costs and cannot undo — in that order", () => {
    const card = renderCard(input());
    const order = ["CREATES", "MODIFIES", "REMOVES", "RETAINS", "COSTS", "IRREVERSIBLE", "IF IT FAILS", "WILL USE"];
    let at = -1;
    for (const heading of order) {
      const found = card.indexOf(heading);
      expect(found, heading).toBeGreaterThan(at);
      at = found;
    }
  });

  it("gives what a step takes away its own heading, naming each thing and what stops working", () => {
    // Closing setup deletes a secret and a role, and the card that carried it had no heading for either: its prose
    // described what the act CREATES, on an act whose entire purpose is removal. An operator reading it would have
    // approved the deletion of the first operator's one-time code without a sentence saying so anywhere.
    expect(renderCard(input())).toContain("REMOVES    nothing: this step takes nothing away.");
    const closing = renderCard(
      input({
        act: hubAct({
          disclosure: {
            ...hubAct().disclosure,
            removes: [
              {
                logicalId: "BootstrapSecret",
                type: "AWS::SecretsManager::Secret",
                name: "",
                sentence: "the first operator's one-time code, which you have already read once and cannot read again",
              },
            ],
            changes: [
              ...hubAct().disclosure.changes,
              { logicalId: "BootstrapSecret", type: "AWS::SecretsManager::Secret", action: "Remove" },
            ],
          },
        }),
      }),
    );
    expect(closing).toContain("REMOVES    these stop existing");
    expect(closing.replace(/\n {2,}(?![ ·])/g, " ")).toContain(
      "  · BootstrapSecret (AWS::SecretsManager::Secret): the first operator's one-time code, which you have already read once and cannot read again",
    );
  });

  it("prints what this environment says about the headings, between the step and what is submitted with it", () => {
    // The seven headings are built from the template, which describes a first install on every estate and knows nothing
    // about the account it is about to land in. A resource behind a condition whose parameter is read from the estate
    // is under CREATES whether or not this estate will get it — which is how a hub shipped with two trail alarms listed
    // as created and neither one created. The note is not a warning: the answer is a sentence either way, so it prints
    // with the act rather than above the prompt.
    const plain = renderCard(input());
    expect(plain).not.toContain("SELF-WATCH");
    const card = renderCard({
      act: hubAct(),
      total: 20,
      actor: JOURNAL_CONTEXT.actor,
      sessionNote: "expiring in 3 h 41 min",
      release: "v0.4.1",
      capabilitiesSha256: JOURNAL_CONTEXT.capabilitiesSha256,
      actsSha256: JOURNAL_CONTEXT.actsSha256,
      estateNotes: ["SELF-WATCH   this step creates NO alarm on Warden's own sessions."],
      parameters: { TrailLogGroupInAccount: "false" },
    });
    expect(card).toContain("SELF-WATCH   this step creates NO alarm on Warden's own sessions.");
    // Between IF IT FAILS and PARAMETERS: the value the note was read into is printed immediately below it.
    expect(card.indexOf("SELF-WATCH")).toBeGreaterThan(card.indexOf("IF IT FAILS"));
    expect(card.indexOf("SELF-WATCH")).toBeLessThan(card.indexOf("PARAMETERS"));
  });

  it("names the account, the region and the stack, so a step cannot land somewhere unread", () => {
    expect(renderCard(input())).toContain(`in account ${ACCOUNT}, ${REGION}, as stack wardensec-hub`);
  });

  it("prints the month's total and every line behind it, with the read beside a measured one", () => {
    const card = renderCard(input());
    expect(card).toContain("COSTS      ~$3.10 / month");
    expect(card).toContain("MEASURED: accessanalyzer:ListAnalyzers found an analyzer in this account already");
    expect(card).toContain("an analyzer someone deletes later is billed again");
    expect(card).toContain("2 × key");
  });

  it("says plainly when nothing that already exists is touched", () => {
    expect(renderCard(input())).toContain("MODIFIES   nothing that already exists.");
  });

  it("names what a delete keeps, because the operator's findings are in it", () => {
    const card = renderCard(input());
    expect(card).toContain(
      "RETAINS    on delete: the state bucket (DeletionPolicy), /wardensec/ledger (DeletionPolicy)",
    );
    expect(card).toContain("Deleting this stack does not delete what is listed there.");
  });

  it("says what cannot be undone as its own heading, not buried in a resource list", () => {
    expect(renderCard(input()).replace(/\n {2,}(?![ ·])/g, " ")).toContain(
      "  · the state bucket's Object Lock retention (StateRetentionDays = 400) cannot be shortened, ever",
    );
  });

  it("names the actions it will use and whose session spends them", () => {
    const card = renderCard(input());
    expect(card.replace(/\n +/g, " ")).toContain("cloudformation:CreateChangeSet, cloudformation:DescribeChangeSet");
    expect(card.replace(/\n +/g, " ")).toContain(`as ${JOURNAL_CONTEXT.actor}, expiring in 3 h 41 min`);
  });

  // The words on this card are built from the templates, so the hash that covers them is reviewed exactly as the hash
  // that covers the powers is.
  it("footers the release and both hashes", () => {
    expect(renderCard(input())).toContain(
      `release v0.4.1 · capabilities ${shortSha(JOURNAL_CONTEXT.capabilitiesSha256)} · steps ${shortSha(JOURNAL_CONTEXT.actsSha256)}`,
    );
  });

  it("ends by asking for the step id and nothing shorter", () => {
    const card = renderCard(input());
    expect(card.trimEnd().endsWith("To do this, type the step id:  A11")).toBe(true);
    expect(card).not.toMatch(/\[y\/N\]|\(y\/n\)/i);
  });

  it("shortens a long list and says how to see the rest, and --long shows them all", () => {
    const act = hubAct();
    const many = Array.from({ length: 12 }, (_, i) => ({
      logicalId: `Alarm${i}`,
      type: "AWS::CloudWatch::Alarm",
      name: `alarm ${i}`,
      sentence: `an alarm numbered ${i}`,
    }));
    const wide = {
      ...act,
      disclosure: {
        ...act.disclosure,
        creates: [...act.disclosure.creates, ...many],
        changes: [
          ...act.disclosure.changes,
          ...many.map((m) => ({ logicalId: m.logicalId, type: m.type, action: "Add" as const })),
        ],
      },
    };
    expect(renderCard(input({ act: wide }))).toContain("… 10 more, listed in full with --long");
    expect(renderCard(input({ act: wide, long: true }))).toContain("an alarm numbered 11");
    expect(renderCard(input({ act: wide, long: true }))).not.toContain("listed in full with --long");
  });

  it("says out loud when a step has no dry run", () => {
    const act = hubAct();
    const noDryRun = { ...act, stack: { ...act.stack, noDryRun: true } as typeof act.stack };
    expect(renderCard(input({ act: noDryRun }))).toContain("NO DRY RUN");
    expect(renderCard(input())).not.toContain("NO DRY RUN");
  });

  it("wraps card facts and starts inline policy JSON on its own line", () => {
    const elb = "arn:aws:elasticloadbalancing:eu-central-1:111122223333";
    const statement = JSON.stringify({
      Sid: "KeepOffWardensecEdge",
      Effect: "Deny",
      Action: ["elasticloadbalancing:ModifyListener", "elasticloadbalancing:DeleteLoadBalancer"],
      Resource: [`${elb}:loadbalancer/app/wardensec-*/*`, `${elb}:listener/app/wardensec-*/*/*`],
    });
    for (const columns of [60, 80, 120, undefined]) {
      const lines = renderCard(
        input({
          estateNotes: [`Policy statement ${statement}`],
          sessionWarning: "! Session may be expired. Refresh your AWS sign-in, then retry.",
          columns,
        }),
      ).split("\n");
      const rule = lines.findIndex((line) => line.startsWith("─"));
      expect(lines[rule + 1]).toMatch(/^! Session may be expired/);
      const at = lines.indexOf("Policy statement");
      const rows = lines.slice(
        at + 1,
        lines.findIndex((line, index) => index > at && !line.startsWith("    ")),
      );
      expect(rows[0]).toMatch(/^ {4}\{"Sid":/);
      // Rows break only after a comma between members, so the statement reads back byte for byte.
      expect(rows.map((row) => row.slice(4)).join("")).toBe(statement);
      expect(rows.every((row) => /[,}]$/.test(row))).toBe(true);
      // Only one word or one JSON member longer than the row may run past it, and it is never split.
      const long = lines.filter((line) => line.length > Math.min(columns ?? 100, 96));
      expect(long.filter((line) => /\S \S/.test(line.trim()))).toEqual([]);
    }
  });

  it("keeps structured resource targets readable and preserves each value", () => {
    const arn = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
    const value = JSON.stringify([{ PolicyArn: arn, AccessScope: { Type: "cluster" } }]);
    const card = renderCard(input({ estateNotes: [`AccessPolicies=${JSON.stringify(value)}`] }));
    const lines = card.split("\n");
    const field = lines.indexOf("AccessPolicies=");
    expect(field).toBeGreaterThan(0);
    expect(
      lines
        .slice(field + 1, field + 3)
        .map((line) => line.trim())
        .join(""),
    ).toBe(value);
    expect(lines.slice(field, field + 3).every((line) => line.length <= 96)).toBe(true);
  });

  it("lists every submitted parameter on A06 and A10 default cards, and claims no hash it does not show", () => {
    const baseStack = hubAct().stack;
    if (baseStack === undefined) throw new Error("hubAct missing stack");
    const cases: readonly { act: ReturnType<typeof hubAct>; parameters: Record<string, string> }[] = [
      {
        act: hubAct({ id: "A06", title: "The hub" }),
        parameters: {
          AlertEmail: "ops@example.test",
          ClusterName: "prod-eks",
          ConsoleEnabled: "yes",
          EndpointIngressCidr: "10.0.0.0/16",
          EndpointSubnetIds: "subnet-1,subnet-2",
          Hosting: "eks",
          InstallId: "abcd1234",
          OrgId: "o-example123",
          RetentionDays: "365",
          VpcId: "vpc-0abc1234",
        },
      },
      {
        act: hubAct({
          id: "A10",
          title: "The console front door",
          stack: { ...baseStack, name: "wardensec-edge", templateFile: "wardensec-edge.yaml" },
        }),
        parameters: {
          AlertEmail: "ops@example.test",
          AllowedCidrs: "203.0.113.0/24",
          ConsoleHostname: "console.example.test",
          FirstOperatorEmail: "owner@example.test",
          Hosting: "eks",
          InstallId: "abcd1234",
          InternetGatewayId: "igw-0abc1234",
          SigningHostname: "sign.example.test",
          VpcId: "vpc-0abc1234",
          ZoneId: "Z1234567890",
        },
      },
    ];
    for (const { act, parameters } of cases) {
      for (const card of [renderCard(input({ act, parameters })), renderCard(input({ act, parameters, long: true }))]) {
        for (const [name, value] of Object.entries(parameters)) {
          expect(card, `${act.id} ${name}`).toMatch(
            new RegExp(`${name} +${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`),
          );
        }
        expect(card, act.id).not.toMatch(/more, listed in full/);
        expect(card, act.id).not.toContain("hash covers");
      }
    }
  });

  it("shows every change to an existing resource whole on the default card, past the CREATES list's cut", () => {
    const own = Array.from({ length: 6 }, (_, i) => ({
      logicalId: `Own${i}`,
      type: "AWS::SNS::Topic",
      retains: false,
      targets: {},
    }));
    const shared = [
      {
        logicalId: "NodeAccess",
        type: "AWS::EKS::AccessEntry",
        retains: false,
        targets: {
          ClusterName: "prod",
          PrincipalArn: "arn:aws:iam::123456789012:role/wardensec-node",
          KubernetesGroups: '["wardensec-readers"]',
        },
      },
      {
        logicalId: "ProbeIngress",
        type: "AWS::EC2::SecurityGroupIngress",
        retains: false,
        targets: {
          GroupId: "sg-0abc",
          IpProtocol: "tcp",
          FromPort: "443",
          ToPort: "443",
          SourceSecurityGroupId: "sg-0def",
        },
      },
      {
        logicalId: "PeerRoute",
        type: "AWS::EC2::Route",
        retains: false,
        targets: { RouteTableId: "rtb-0abc", VpcPeeringConnectionId: "pcx-0abc", DestinationCidrBlock: "10.9.0.0/16" },
      },
      {
        logicalId: "Probe",
        type: "AWS::EKS::Addon",
        retains: false,
        targets: { ClusterName: "prod", AddonName: "eks-pod-identity-agent" },
      },
    ];
    const card = renderCard(input({ creation: [...own, ...shared], columns: 100 }));
    const modifies = card.slice(card.indexOf("MODIFIES existing resources"));
    expect(card).toContain("more, listed in full with --long");
    const flat = modifies.replace(/\s+/g, " ");
    for (const row of shared) {
      expect(flat).toContain(`${row.logicalId} (${row.type})`);
      for (const [key, value] of Object.entries(row.targets)) {
        expect(flat).toContain(`${key}=`);
        expect(flat.replaceAll('\\"', '"')).toContain(value);
      }
    }
  });

  it("wraps a long warning to the card's width", () => {
    const warning = Array.from({ length: 30 }, (_, i) => `word${i} of a long warning`).join(" ");
    const card = renderCard(input({ warnings: [warning], columns: 100 }));
    expect(card.split("\n").every((line) => line.length <= 96)).toBe(true);
    expect(card.replace(/\s+/g, " ")).toContain(warning);
  });

  it("ends setup with every alert route's readback, on the card and on the screen", () => {
    const alertRoutes = ["wardensec-pager: 1 confirmed email subscription, 0 awaiting confirmation."];
    const at = { consoleHostname: "console.example.test", ownerEmail: "owner@example.test", alertRoutes };
    for (const lines of [finalCard(at), closingScreenLines(at)]) {
      const text = lines.join("\n");
      expect(text).toContain("Alert routes:");
      expect(text).toContain(alertRoutes[0]);
    }
  });

  it("prints a warning above the prompt, never instead of it", () => {
    const card = renderCard(input({ warnings: ["Your session expires in 6 minutes. Refresh first."] }));
    expect(card.indexOf("expires in 6 minutes")).toBeLessThan(card.indexOf("type the step id"));
  });

  it("puts a time on the step in words a person uses", () => {
    expect(aboutMinutes(360_000)).toBe("about 6 minutes");
    expect(aboutMinutes(50_000)).toBe("about a minute");
    expect(aboutMinutes(5_400_000)).toBe("about 1.5 hours");
  });

  it("says when a hash is not published rather than printing four zeroes", () => {
    expect(shortSha(null)).toBe("not published");
  });

  // An absent hash laid out beside a real one — `capabilities 9f3c…aa · acts not published` — reads as a review
  // that happened. There is no acts.json in this build and no release publishes one, so the field is not printed.
  it("prints no steps provenance at all when the release publishes no acts.json", () => {
    const card = renderCard(input({ actsSha256: null }));
    expect(card).not.toContain("steps not published");
    expect(card).not.toMatch(/· steps /);
    expect(card).toContain("this release publishes no acts.json");
  });

  // The two headings print even when nothing is under them. An operator cannot tell
  // "nothing here is irreversible" from "this card forgot to say" by an absence.
  it("prints IRREVERSIBLE and IF IT FAILS even when the disclosure names neither", () => {
    const bare = hubAct();
    const emptied = { ...bare, disclosure: { ...bare.disclosure, irreversible: [], onFailure: [] } };
    const card = renderCard(input({ act: emptied }));
    expect(card).toContain("IRREVERSIBLE  nothing here is irreversible.");
    expect(card).toContain("IF IT FAILS  Warden will print what it found and stop.");
  });

  // A one-way change the person must make before the step (A00's access-mode switch) is irreversible too; the card
  // names it as theirs, never as Warden's, and never says "nothing here is irreversible" above it.
  it("lists the person's one-way changes under IRREVERSIBLE, apart from Warden's", () => {
    const bare = hubAct();
    const none = { ...bare, disclosure: { ...bare.disclosure, irreversible: [] } };
    const theirs = "Access entries on: a cluster never goes back to CONFIG_MAP.";
    const yours = renderCard(input({ act: none, yoursIrreversible: [theirs] }));
    expect(yours).not.toContain("nothing here is irreversible");
    expect(yours).toContain(`IRREVERSIBLE\n  you make this change, not Warden:\n  · ${theirs}\n`);

    const both = renderCard(
      input({
        act: { ...bare, disclosure: { ...bare.disclosure, irreversible: ["Warden's own"] } },
        yoursIrreversible: [theirs, "another"],
      }),
    );
    expect(both).toContain(
      `IRREVERSIBLE\n  · Warden's own\n  you make these changes, not Warden:\n  · ${theirs}\n  · another\n`,
    );
    expect(renderCard(input({ act: none, yoursIrreversible: [] }))).toContain(
      "IRREVERSIBLE  nothing here is irreversible.",
    );
  });

  // The approval binds to the plan hash and the parameter map; a card that shows neither binds the typed id to
  // nothing, and the same `A11` would approve any parameters at all.
  it("shows the parameters it will submit and the full plan hash the approval binds to", () => {
    const planSha256 = "b".repeat(64);
    const card = renderCard(
      input({
        planSha256,
        parameters: {
          ClusterName: "wardensec-dev",
          ExternalId: { noEcho: true, sha256: "c".repeat(64) },
        },
      }),
    );
    expect(card).toContain("PARAMETERS   submitted with this step");
    expect(card).toContain("wardensec-dev");
    expect(card).toContain(`(NoEcho) sha256 ${"c".repeat(16)}`);
    // The full digest, not a row shape. `"ExternalId … c".repeat(64)` applied the repeat to the whole literal, so it
    // asserted the absence of a string the card could never contain and passed whatever the renderer printed — a
    // renderer that printed all 64 characters satisfied it and the line above together.
    expect(card).not.toContain("c".repeat(64));
    expect(card).not.toContain("c".repeat(17));
    expect(card).toContain(`plan ${planSha256}`);
  });

  // The digest names a release file; the URL names the object CloudFormation actually fetches. Both are inside the
  // plan hash, so both are on the card — an operator who approved only the digest approved a release, not an object.
  it("shows the template URL beside its digest", () => {
    const url = "https://wardensec-release.s3.eu-central-1.amazonaws.com/releases/v0.4.1/wardensec-hub.yaml";
    const card = renderCard(input({ templateUrl: url, templateSha256: "a".repeat(64) }));
    expect(card.replace(/\n +/g, " ")).toContain(`template ${url}`);
    expect(card).toContain(`sha256 ${"a".repeat(64)}`);
  });
});

// (section 3): setup ends on one card. The console address, the setup words, "Open the console to finish", and the two
// recovery commands behind Details; an --expert choice is listed as carried at genesis.
describe("the final step summary", () => {
  it("identify the invitation and sign-in host", () => {
    const text = closingScreenLines({
      consoleHostname: "console.wardensec.example.com",
      ownerEmail: "you@example.com",
      signInHost: "wardensec-edge-example.auth.us-east-1.amazoncognito.com",
    }).join("\n");
    expect(text).toContain("sent by Amazon Cognito");
    expect(text).toContain("Warden console: your first sign-in");
    expect(text).toContain("Sign in as you@example.com");
    expect(text).toContain("valid for 7 days");
    expect(text).toContain("a new 16-character password");
    expect(text.indexOf("authenticator app")).toBeLessThan(text.indexOf("make your first signature"));
    expect(text).toContain("Sign-in host: wardensec-edge-example.auth.us-east-1.amazoncognito.com");
  });

  it("names the console, the words, the one next step and the two recovery commands behind Details", () => {
    const text = finalCard({ consoleHostname: "console.wardensec.example.com", ownerEmail: "you@example.com" }).join(
      "\n",
    );
    expect(text).toContain("https://console.wardensec.example.com");
    expect(text).toContain("setup words");
    // True for the walk and for `go`, which draw the words themselves, and for a set `warden setup code` drew later.
    expect(text).toContain("private file setup saved at approval");
    expect(text).toContain("sign with any passkey");
    expect(text).not.toContain("showed you");
    expect(text).toContain("Open https://console.wardensec.example.com to finish setup.");
    const details = text.slice(text.indexOf("Details"));
    expect(text.indexOf("Details")).toBeGreaterThan(
      text.indexOf("Open https://console.wardensec.example.com to finish setup."),
    );
    expect(details).toContain("warden refresh");
    expect(details).toContain("warden door reissue you@example.com");
    expect(RECOVERY_COMMANDS).toEqual(["warden refresh", "warden door reissue <e-mail>"]);
    // Onboarding owns these now; setup does not ask or name them.
    expect(text).not.toMatch(/Bedrock|Defend|scope|agents|values file|kubectl|git/i);
    expect(text).not.toContain("Carried at the first signature");
  });

  it("ends with the first full scan's deadline and where to look", () => {
    const lines = finalCard({
      consoleHostname: "console.wardensec.example.com",
      ownerEmail: "you@example.com",
      firstFullScanDue: Date.parse("2026-11-19T14:30:00Z"),
    });
    expect(lines.at(-2)?.trim()).toBe(
      "The first full scan has a deadline of 2026-11-19 14:30 UTC. Open Runs in the console for its progress.",
    );
  });

  it("gives the recovery action for missing or exposed setup words", () => {
    const text = finalCard({ consoleHostname: "console.wardensec.example.com", ownerEmail: "you@example.com" }).join(
      "\n",
    );
    expect(text).toContain(
      "If the words were lost or shared, run warden uninstall before signing, then start setup again.",
    );
    expect(text).not.toContain("commitment");
    expect(text).not.toContain("warden setup code");
  });

  it("lists an --expert choice as carried at the first signature", () => {
    const text = finalCard({
      consoleHostname: "console.wardensec.example.com",
      ownerEmail: "you@example.com",
      carried: [{ key: "nodeGroupName", value: "sentinel" }],
    }).join("\n");
    expect(text).toContain("Carried at the first signature");
    expect(text).toMatch(/nodeGroupName\s+sentinel/);
  });

  it("includes the four-item Have ready checklist in both closing screen lines and final card", () => {
    const at = { consoleHostname: "console.wardensec.example.com", ownerEmail: "you@example.com" };
    for (const lines of [closingScreenLines(at), finalCard(at)]) {
      const text = lines.join("\n");
      expect(text).toContain("Have ready:");
      expect(text).toContain("7 days");
      expect(text).toContain("16");
      expect(text).toContain("authenticator app");
      expect(text).toContain("27 setup words");
      expect(text).toContain("passkey");
    }
    expect(FIRST_SIGN_IN_WAIT).toContain("once setup prints that the console is ready to open.");
    expect(FIRST_SIGN_IN_WAIT).not.toContain("once setup finishes");
  });

  it("shares one verified sign-in readiness milestone across setup card, closing screen, invitation helper, and console header", () => {
    const cardText = finalCard({
      consoleHostname: "console.wardensec.example.com",
      ownerEmail: "you@example.com",
    }).join("\n");
    const closingText = closingScreenLines({
      consoleHostname: "console.wardensec.example.com",
      ownerEmail: "you@example.com",
    }).join("\n");
    const inviteMail = signInReadyWords("invitation_mail");
    const consoleNotice = signInMilestoneHtml("pre_sign_in");

    expect(cardText).toContain(signInReadyWords("console_ready"));
    expect(closingText).toContain(signInReadyWords("console_ready"));
    expect(inviteMail).toContain(SIGN_IN_MILESTONE_CLAUSE);
    expect(consoleNotice).toContain(signInReadyWords("pre_sign_in"));
    for (const surface of [cardText, closingText]) {
      expect(surface).toContain("The console is ready to open. Sign in now.");
      expect(surface).not.toContain(SIGN_IN_MILESTONE_CLAUSE);
    }
    for (const surface of [inviteMail, consoleNotice, signInReadyWords("invitation_sent")]) {
      expect(surface).toContain(SIGN_IN_MILESTONE_CLAUSE);
    }
  });
});

it("names the private setup words file on both closing cards", () => {
  const wordsFile = "/estate/setup-words-0123456789abcdef.txt";
  for (const card of [closingScreenLines, finalCard]) {
    const text = card({ consoleHostname: "console.example.test", ownerEmail: "you@example.test", wordsFile }).join(
      "\n",
    );
    expect(text).toContain(`Your 27 setup words are in ${wordsFile} on this machine.`);
    expect(text).toContain("paste line 2 of that file");
    expect(text).toContain("sign with any passkey");
    expect(text).not.toMatch(/shown earlier|you saved/);
  }
});
