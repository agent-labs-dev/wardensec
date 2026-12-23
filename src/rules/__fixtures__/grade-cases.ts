import { loadRuleFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ACCOUNT, baseInput, OTHER_ACCOUNT, REGION, REGION2, receipt, regionalInput, resetCounters } from "./estate.js";
import { boundaryRows } from "./grade-boundaries.js";
import { thresholdRows } from "./grade-thresholds.js";
import { v003DiffEstate, v003RoleAndPolicyEstate } from "./V-003.js";
import { FUNDS_KEY_H, kms, PLAIN_KEY_H, probeEstate, takeoverEstate } from "./V-005.js";
import { admin } from "./V-006.js";
import { EXTERNAL_ACCOUNT, orgRecords, updateTrustEvent } from "./V-009.js";
import { roleRecord, SECRETS_READ } from "./V-012.js";
import { sweepEvents } from "./V-017.js";
import { ALICE_H, flowEstate, probeEstate as loginProbes, NEW_NET, newNetworkEstate } from "./V-017a.js";
import { configChangeEstate, walkAndBurstEstate } from "./V-020a.js";
import { ALICE_ARN_H, consoleLogin, T_MINUS } from "./V-022.js";
import { deleteConfigRuleBySlr, selfInput, call as v024Call, minutesAgo as v024MinutesAgo } from "./V-024.js";
import { call, computeHistory, runInstances, warmCompute } from "./V-026.js";
import { ownLeaseInput } from "./V-029.js";
import {
  bucketRecord,
  cdnStatement,
  gapEstate,
  minutesAgo,
  objectCall,
  roleArn,
  rootArn,
  sessionArn,
  userArn,
  v037Input,
  writeStatement,
} from "./V-037.js";
import { maliciousPackage } from "./V-047.js";
import { group, v051Receipts } from "./V-051.js";

const rules = RULES.filter((rule) => ["high", "critical"].includes(rule.band[1]));
const cases = rules.flatMap((rule) =>
  rule.fixtures.positive.map((path) => ({
    rule,
    name: path.split("/").pop() ?? path,
    input: () => loadRuleFixture(path).input,
  })),
);

const additional = [
  ...thresholdRows,
  ...boundaryRows,
  {
    id: "V-003",
    name: "an install role appears within the lookup window without a creation event",
    input: () => {
      const estate = v003RoleAndPolicyEstate();
      const role = estate.evidence.find((r) => r.kind === "iam.role");
      if (!role) throw Error("missing role");
      return baseInput({
        ...estate,
        events: [],
        receipts: v003DiffEstate().receipts,
        run: { ...baseInput().run, self_principals_h: [String(role.material.Arn_h)] },
      });
    },
  },
  {
    id: "V-047",
    name: "a running malicious artefact with a likely match stays critical",
    input: () => {
      const input = maliciousPackage();
      if (input.vulns) for (const item of input.vulns.items) item.match.confidence = "likely";
      return input;
    },
  },

  {
    id: "V-012",
    name: "the installed gate role can read secrets",
    input: () => {
      const rec = roleRecord("installed-gate", { rules: [SECRETS_READ] });
      return baseInput({ evidence: [{ ...rec, volatile: { ...rec.volatile, chart_gate_role: true } }] });
    },
  },
  {
    id: "V-017a",
    name: "a hostile network scans public ports",
    input: () =>
      baseInput({
        receipts: [...(baseInput().receipts ?? []), receipt("flowlogs")],
        evidence: (flowEstate().evidence ?? []).map((r) => ({
          ...r,
          material: { ...r.material, src_class: "tor_exit" },
        })),
      }),
  },
  ...[false, true].map((hostile) => ({
    id: "V-017a",
    name: hostile ? "a hostile address makes one failed login" : "failed logins remain unanswered",
    input: () => {
      const events = loginProbes({ answered: false }).events ?? [];
      return baseInput({
        events: hostile
          ? events.slice(-1).map((e) => ({ ...e, src: { ...e.src, ip_class: "tor_exit" as const } }))
          : events,
      });
    },
  })),
  {
    id: "V-017a",
    name: "two other callers already use the new network",
    input: () => {
      const input = newNetworkEstate();
      for (const day of Object.values(input.aggregates?.daily ?? {})) {
        const networks = day.principal_net;
        if (!networks) continue;
        for (const key of Object.keys(networks)) {
          const [p] = key.split("|");
          if (p !== ALICE_H) networks[`${p}|${NEW_NET}`] = 1;
        }
      }
      return regionalInput(input);
    },
  },

  {
    id: "V-005",
    name: "root participates in a signing split on a plain key",
    input: () => {
      const input = takeoverEstate();
      return baseInput({
        ...input,
        events: input.events
          .filter((e) => e.resources.some((r) => r.arn_h === PLAIN_KEY_H))
          .map((e) => ({ ...e, principal: { ...e.principal, type: "Root" as const } })),
      });
    },
  },
  {
    id: "V-006",
    name: "root imports material into a plain key",
    input: () => baseInput({ events: [admin("ImportKeyMaterial", PLAIN_KEY_H, { type: "Root" })] }),
  },
  {
    id: "V-005",
    name: "a refused funds-key read accompanies successful public key enumeration",
    input: () =>
      baseInput({
        evidence: takeoverEstate().evidence,
        events: [
          ...probeEstate().events.filter((e) => e.event_name === "GetPublicKey"),
          kms("GetPublicKey", FUNDS_KEY_H, {
            tid: "t/00000501-1234-4abc-8def-0123456789ab",
            error_code: "AccessDenied",
          }),
        ],
      }),
  },
  {
    id: "V-026",
    name: "a successful root fleet request in a learning Region and a mature refusal",
    input: () => {
      const { [`${ACCOUNT}|${REGION}`]: _, ...history } = computeHistory(REGION2);
      return baseInput({
        events: [
          call("ec2", "RequestSpotFleet", { type: "Root" }),
          call("ec2", "RequestSpotFleet", { region: REGION2, error_code: "AccessDenied" }),
        ],
        scoped_history: history,
        regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
        receipts: [...(baseInput().receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
      });
    },
  },
  {
    id: "V-037",
    name: "an unconditional Deny covers every public write",
    input: () => {
      const allow = writeStatement("any");
      return v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, { ...allow, Effect: "Deny" }] })]);
    },
  },
  ...(
    [
      ["the account, its role and the session", true, true],
      ["its role and the account only", true, false],
      ["the session only", false, true],
    ] as const
  ).map(([named, account, session]) => ({
    id: "V-037",
    name: `a write granted to an outside role session a NotPrincipal Deny names with ${named}`,
    input: () => {
      const allow = { ...writeStatement({ account: OTHER_ACCOUNT }), Principal: { AWS: [sessionArn(OTHER_ACCOUNT)] } };
      const except = [
        ...(account ? [rootArn(OTHER_ACCOUNT), roleArn(OTHER_ACCOUNT)] : []),
        ...(session ? [sessionArn(OTHER_ACCOUNT)] : []),
      ];
      const deny = { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: except } };
      return v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, deny] })]);
    },
  })),
  {
    id: "V-024",
    name: "an outside stack update makes a service-linked role remove a configuration rule",
    input: () => {
      const cause = v024Call("cloudformation.amazonaws.com", "UpdateStack", v024MinutesAgo(12), {
        in_org: false,
        principal_account: OTHER_ACCOUNT,
      });
      return selfInput([deleteConfigRuleBySlr(v024MinutesAgo(10), cause.tid), cause]);
    },
  },
  {
    id: "V-037",
    name: "a write granted to an outside user a NotPrincipal Deny excepts with its account",
    input: () => {
      const allow = { ...writeStatement({ account: OTHER_ACCOUNT }), Principal: { AWS: [userArn(OTHER_ACCOUNT)] } };
      const deny = {
        Effect: "Deny",
        Action: ["s3:*"],
        Resource: ["*"],
        NotPrincipal: { AWS: [userArn(OTHER_ACCOUNT), rootArn(OTHER_ACCOUNT)] },
      };
      return v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, deny] })]);
    },
  },
  ...["account-deny", "except-role", "except-role-documented", "except-other", "conditional-second"].map(
    (scenario) => ({
      id: "V-037",
      name: `a role write grant with ${scenario}`,
      input: () => {
        const allow = writeStatement({ account: OTHER_ACCOUNT });
        const role = { ...allow, Principal: { AWS: [roleArn(OTHER_ACCOUNT)] } };
        const deny = { ...allow, Effect: "Deny" };
        // The documented form names the account, the role and its session (AWS's NotPrincipal reference).
        const documented = {
          Principal: { AWS: [rootArn(OTHER_ACCOUNT), roleArn(OTHER_ACCOUNT), sessionArn(OTHER_ACCOUNT)] },
        };
        const except =
          scenario === "except-other"
            ? writeStatement({ account: ACCOUNT })
            : scenario === "except-role-documented"
              ? documented
              : role;
        const statements = [
          cdnStatement(),
          role,
          scenario.startsWith("except")
            ? { Effect: "Deny", NotPrincipal: except.Principal ?? {}, Resource: ["*"], Action: ["s3:*"] }
            : deny,
        ];
        if (scenario === "conditional-second")
          statements.push(
            writeStatement({ account: EXTERNAL_ACCOUNT }, [
              { op: "IpAddress", key: "aws:SourceIp", values: ["address-range"] },
            ]),
          );
        return v037Input([bucketRecord("site", { statements })]);
      },
    }),
  ),
  ...["Principal", "NotPrincipal"].map((field) => ({
    id: "V-037",
    name: `an account write grant whose Deny uses ${field} with one role from the account`,
    input: () => {
      const allow = writeStatement({ account: OTHER_ACCOUNT });
      const deny = {
        Effect: "Deny",
        Action: ["s3:*"],
        Resource: ["*"],
        // A NotPrincipal Deny excepts the role in the form AWS documents: the account, the role and its session.
        [field]: {
          AWS:
            field === "NotPrincipal"
              ? [rootArn(OTHER_ACCOUNT), roleArn(OTHER_ACCOUNT), sessionArn(OTHER_ACCOUNT)]
              : [roleArn(OTHER_ACCOUNT)],
        },
      };
      return v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, deny] })]);
    },
  })),
  ...["s3:GetObject", "s3:PutObject"].map((exception) => ({
    id: "V-037",
    name: `external origin writes with a Deny except ${exception}`,
    input: () => {
      const allow = writeStatement({ account: OTHER_ACCOUNT });
      const deny = { ...allow, Effect: "Deny", NotAction: [exception] };
      delete (deny as typeof allow).Action;
      return v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, deny] })]);
    },
  })),
  ...[true, false].map((successIsRoot) => ({
    id: "V-026",
    name: successIsRoot
      ? "a successful root fleet request and a refusal"
      : "a successful GPU launch and a refused root launch",
    input: () => {
      const opts = { region: REGION2, error_code: "AccessDenied" };
      const events = successIsRoot
        ? [call("ec2", "RequestSpotFleet", { type: "Root" }), call("ec2", "RequestSpotFleet", opts)]
        : [
            runInstances("g5.xlarge"),
            runInstances("g5.xlarge", { ...opts, tid: "t/00002601-1234-4abc-8def-0123456789ab", type: "Root" }),
          ];
      return baseInput({
        events,
        aggregates: warmCompute(10),
        scoped_history: computeHistory(REGION2),
        regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
        receipts: [...(baseInput().receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
      });
    },
  })),

  {
    id: "V-009",
    name: "a trust change impersonates a reserved name",
    input: () => {
      const change = updateTrustEvent({ principalAny: false });
      return baseInput({
        evidence: orgRecords(),
        events: [{ ...change, request: { ...change.request, "roleName.form": "reserved_lookalike" } }],
      });
    },
  },
  {
    id: "V-017",
    name: "a sweep writes in five Regions",
    input: () => baseInput({ events: sweepEvents({ writes: 5 }) }),
  },
  {
    id: "V-017",
    name: "a sweep comes from a Tor exit",
    input: () => baseInput({ events: sweepEvents({ ip_class: "tor_exit" }) }),
  },
  {
    id: "V-020a",
    name: "a pool listing and configuration change come from a hostile address",
    input: () =>
      baseInput({
        events: [...(walkAndBurstEstate().events ?? []), ...(configChangeEstate().events ?? [])].map((e) => ({
          ...e,
          src: { ...e.src, ip_class: "known_bad" as const },
        })),
      }),
  },
  {
    id: "V-026",
    name: "a fleet request comes from a hostile address",
    input: () =>
      baseInput({
        aggregates: warmCompute(10),
        events: [call("ec2", "RequestSpotFleet", { ip_class: "tor_exit" })],
      }),
  },
  { id: "V-029", name: "the install renews its own namespace lease", input: ownLeaseInput },
  {
    id: "V-051",
    name: "an unused default group has an outbound rule",
    input: () =>
      baseInput({ evidence: [group("default", [], { isDefault: true, egress: 1 })], receipts: v051Receipts() }),
  },
  {
    id: "V-005",
    name: "root enumerates public keys",
    input: () => {
      const probe = probeEstate();
      return baseInput({
        ...probe,
        events: probe.events
          .filter((e) => e.event_name === "GetPublicKey")
          .map((e) => ({ ...e, principal: { ...e.principal, type: "Root" as const } })),
      });
    },
  },
  {
    id: "V-026",
    name: "a fleet is requested in two Regions",
    input: () =>
      baseInput({
        aggregates: warmCompute(10),
        scoped_history: computeHistory(REGION2),
        regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
        receipts: [...(baseInput().receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
        events: [call("ec2", "RequestSpotFleet"), call("ec2", "RequestSpotFleet", { region: REGION2 })],
      }),
  },
  {
    id: "V-026",
    name: "a refused request in a second Region leaves the fleet at high",
    input: () =>
      baseInput({
        aggregates: warmCompute(10),
        scoped_history: computeHistory(REGION2),
        regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
        receipts: [...(baseInput().receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
        events: [
          call("ec2", "RequestSpotFleet"),
          call("ec2", "RequestSpotFleet", {
            region: REGION2,
            tid: "t/00002602-1234-4abc-8def-0123456789ab",
            error_code: "AccessDenied",
          }),
        ],
      }),
  },
  ...[1, 2, 5].map((n) => ({
    id: "V-022",
    name: `${n} refused IAM user console sign-in${n === 1 ? "" : "s"} without MFA`,
    input: () =>
      baseInput({
        events: Array.from({ length: n }, (_, i) =>
          consoleLogin({ principal_h: ALICE_ARN_H, mfa: false, result: "Failure", time: T_MINUS(300 - i) }),
        ),
      }),
  })),
  {
    id: "V-037",
    name: "root writes a CDN origin",
    input: () =>
      v037Input(gapEstate(), { events: [objectCall("PutObject", minutesAgo(5), "site-unscoped", { type: "Root" })] }),
  },
];

export const gradeCases = [
  ...cases,
  ...additional.map(({ id, name, input }) => {
    const rule = rules.find((r) => r.id === id);
    if (!rule) throw Error(id);
    return {
      rule,
      name,
      input: () => {
        resetCounters();
        return input();
      },
    };
  }),
];
