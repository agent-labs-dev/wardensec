import { describe, expect, it } from "vitest";
import { extractPolicyDocuments, findPolicyDoc } from "./cfn.js";
import { type Policy as IamPolicy, evaluate as iamEvaluate } from "./defend-iam.js";
import {
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  placeholderDoc,
  TEMPLATES,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

// Reading a log group encrypted with a customer key makes CloudWatch Logs decrypt as the caller, so each reader of the
// run ledger group needs Decrypt on the ledger key, for that group's context, through CloudWatch Logs only. The Defend
// checks list the undo ledger by version under defend/, so the read roles need that listing and no other.
describe("the ledger key and the undo ledger listing, by the rendered hub documents", () => {
  const hubAcct = INSTALL_VALUES.HUB_ACCT as string;
  const region = INSTALL_VALUES.REGION as string;
  const install = INSTALL_VALUES.INSTALL_ID as string;
  const stateBucket = INSTALL_VALUES.STATE_BUCKET as string;
  const ledgerKey = `arn:aws:kms:${region}:${hubAcct}:key/${INSTALL_VALUES.LEDGER_KEY_ID as string}`;
  const ledgerGroup = `arn:aws:logs:${region}:${hubAcct}:log-group:/wardensec/ledger/${install}`;
  const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as (typeof TEMPLATES)[number]);
  const docs = [
    ...extractPolicyDocuments(hub),
    ...TEMPLATES.filter((t) => t.name === "boundaries" || t.name === "base").flatMap((t) =>
      extractPolicyDocuments(loadTemplate(t)),
    ),
  ];
  const render =
    (defendOn: boolean) =>
    (id: string, path = "PolicyDocument") =>
      renderJson(
        placeholderDoc(findPolicyDoc(docs, id, path), {
          ...HUB_TEMPLATE_MAP,
          conditions: {
            ...HUB_TEMPLATE_MAP.conditions,
            CreateConsole: true,
            HasNotary: true,
            DefendOn: defendOn,
            IncludesDefend: defendOn,
          },
        }),
        INSTALL_VALUES,
        { strict: true },
      ) as IamPolicy;
  const roles = (defendOn: boolean) => {
    const doc = render(defendOn);
    return {
      "Wardensec-Hub-ReadOnly": {
        identity: [doc("ReadExtras"), doc("ReadLedger"), doc("DenySecrets"), doc("DenyDataPlane")],
        boundary: doc("Boundary"),
      },
      "Wardensec-Console": {
        identity: [doc("ConsoleRole", "Policies[0].PolicyDocument")],
        boundary: doc("ConsoleBoundary"),
      },
      "Wardensec-Authority-Notary": {
        identity: [doc("NotaryRole", "Policies[0].PolicyDocument")],
        boundary: doc("NotaryBoundary"),
      },
      "Wardensec-Checks": {
        identity: [doc("ChecksRole", "Policies[0].PolicyDocument")],
        boundary: doc("ChecksBoundary"),
      },
      "Wardensec-Advisories-Fetch": {
        identity: [doc("AdvisoriesRole", "Policies[0].PolicyDocument")],
        boundary: doc("AdvisoriesBoundary"),
      },
    } as const;
  };
  const READERS = ["Wardensec-Hub-ReadOnly", "Wardensec-Console", "Wardensec-Authority-Notary"];
  const key = render(true)("LedgerKey", "KeyPolicy");
  const full: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const org = (name: "scp" | "rcp") => renderJson(loadOrgJson(name), INSTALL_VALUES, { strict: true }) as IamPolicy;
  const rcpFull: IamPolicy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
  };
  const layers = { scps: [[full, org("scp")]], rcps: [[rcpFull, org("rcp")]] };

  it("limits optional object probes to the install's approved prefixes during activation", () => {
    const current = roles(false);
    const console = current["Wardensec-Console"];
    const allowed = (bucket: string, prefix?: string) =>
      iamEvaluate(
        { identity: [...console.identity], boundary: console.boundary, ...layers },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Console`,
          action: "s3:ListBucket",
          resource: `arn:aws:s3:::${bucket}`,
          context: {
            "aws:SecureTransport": "true",
            "aws:SourceVpce": String((INSTALL_VALUES.VPCE_IDS as string[])[0]),
            "aws:ViaAWSService": "false",
            ...(prefix === undefined ? {} : { "s3:prefix": prefix }),
          },
        },
      ).verdict;
    const apply = `wardensec-apply-${hubAcct}-${region}-${install}`;
    const advisories = `wardensec-advisories-${hubAcct}-${install}`;
    for (const [bucket, prefix] of [
      [apply, "claims/applied/outcome/example/unsent.json"],
      [advisories, "status/fetch"],
      [`wardensec-release-${hubAcct}-${install}`, "gate/derived/defend-review/a/b/1.json"],
    ] as const) {
      expect(allowed(bucket, prefix), bucket).toBe("allow");
      expect(allowed(bucket)).not.toBe("allow");
      expect(allowed(bucket, "")).not.toBe("allow");
      expect(allowed(`${bucket}-other`, prefix)).not.toBe("allow");
    }
    expect(allowed(apply, "claims/applied/outcome-attempt/example/")).not.toBe("allow");
    expect(allowed(advisories, "status/fetch.old")).not.toBe("allow");
    const checks = current["Wardensec-Checks"];
    expect(
      iamEvaluate(
        { identity: [...checks.identity], boundary: checks.boundary, ...layers },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Checks`,
          action: "ec2:DescribeSubnets",
          resource: "*",
          context: {},
        },
      ).verdict,
    ).toBe("allow");
  });

  const decrypt = (role: string, ctx: Record<string, string>, resource = ledgerKey, defendOn = true) => {
    const r = roles(defendOn)[role as keyof ReturnType<typeof roles>];
    return iamEvaluate(
      { identity: [...r.identity], boundary: r.boundary, resource: key, ...layers },
      { principal: `arn:aws:iam::${hubAcct}:role/${role}`, action: "kms:Decrypt", resource, context: ctx },
    ).verdict;
  };
  const viaLogs = (group: string) => ({
    "aws:ViaAWSService": "true",
    "kms:ViaService": `logs.${region}.amazonaws.com`,
    "kms:EncryptionContext:aws:logs:arn": group,
  });

  it("lets each reader of the run ledger group decrypt it through CloudWatch Logs, and nobody else", () => {
    for (const role of Object.keys(roles(true))) {
      expect(decrypt(role, viaLogs(ledgerGroup)), role).toBe(READERS.includes(role) ? "allow" : "implicit deny");
    }
  });

  it("refuses the same readers any other group's context, a direct call, or another key", () => {
    const other = `arn:aws:logs:${region}:${hubAcct}:log-group:/wardensec/ledger/stuvwxyz`;
    for (const role of READERS) {
      expect(decrypt(role, viaLogs(other)), role).not.toBe("allow");
      expect(decrypt(role, viaLogs(`${ledgerGroup}:*`)), role).not.toBe("allow");
      expect(
        decrypt(role, {
          "aws:ViaAWSService": "false",
          "kms:EncryptionContext:aws:logs:arn": ledgerGroup,
        }),
        role,
      ).not.toBe("allow");
      expect(decrypt(role, { ...viaLogs(ledgerGroup), "kms:ViaService": `s3.${region}.amazonaws.com` }), role).not.toBe(
        "allow",
      );
      expect(decrypt(role, viaLogs(ledgerGroup), `arn:aws:kms:${region}:${hubAcct}:key/other`), role).not.toBe("allow");
    }
  });

  it("keeps the read role's explicit decrypt deny for every other context", () => {
    const r = roles(true)["Wardensec-Hub-ReadOnly"];
    const ask = (ctx: Record<string, string>) =>
      iamEvaluate(
        { identity: [full, ...r.identity], boundary: r.boundary },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
          action: "kms:Decrypt",
          resource: ledgerKey,
          context: ctx,
        },
      ).verdict;
    expect(
      ask({ ...viaLogs(`arn:aws:logs:${region}:${hubAcct}:log-group:/aws/lambda/x`), "aws:ViaAWSService": "true" }),
    ).toBe("explicit deny");
    expect(
      ask({ "kms:EncryptionContext:aws:s3:arn": `arn:aws:s3:::${stateBucket}/x`, "aws:ViaAWSService": "true" }),
    ).toBe("explicit deny");
  });

  it("lets the organization's decrypt RCP admit this install's ledger group alone", () => {
    const ask = (group: string) =>
      iamEvaluate(
        { identity: [full], ...layers },
        {
          principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
          action: "kms:Decrypt",
          resource: ledgerKey,
          context: viaLogs(group),
        },
      ).verdict;
    expect(ask(ledgerGroup)).toBe("allow");
    expect(ask(`arn:aws:logs:${region}:${hubAcct}:log-group:/wardensec/ledger/stuvwxyz`)).toBe("explicit deny");
    expect(ask(`arn:aws:logs:${region}:111111111111:log-group:/wardensec/ledger/${install}`)).toBe("explicit deny");
    expect(ask(`arn:aws:logs:${region}:${hubAcct}:log-group:/aws/lambda/x`)).toBe("explicit deny");
  });

  // The ledger exception holds only through CloudWatch Logs in the hub's region: the read role's deny and the
  // organization's RCP each refuse the same context sent directly or through another region.
  it("refuses the ledger context outside CloudWatch Logs in the hub region, in the deny and in the RCP", () => {
    const r = roles(true)["Wardensec-Hub-ReadOnly"];
    const other = region === "eu-west-1" ? "us-east-1" : "eu-west-1";
    const cases = [
      [{ "aws:ViaAWSService": "true" }, "explicit deny"],
      [{ "aws:ViaAWSService": "true", "kms:EncryptionContext:aws:logs:arn": ledgerGroup }, "explicit deny"],
      [viaLogs(ledgerGroup), "allow"],
      [{ ...viaLogs(ledgerGroup), "kms:ViaService": `logs.${other}.amazonaws.com` }, "explicit deny"],
    ] as const;
    for (const [context, verdict] of cases) {
      const req = {
        principal: `arn:aws:iam::${hubAcct}:role/Wardensec-Hub-ReadOnly`,
        action: "kms:Decrypt",
        resource: ledgerKey,
        context,
      };
      const deny = iamEvaluate({ identity: [full, render(true)("DenySecrets")], boundary: r.boundary }, req).verdict;
      expect(deny, `deny ${JSON.stringify(context)}`).toBe(verdict);
      expect(iamEvaluate({ identity: [full], ...layers }, req).verdict, `rcp ${JSON.stringify(context)}`).toBe(verdict);
    }
  });

  const list = (role: string, prefix: string | null, defendOn: boolean) => {
    const r = roles(defendOn)[role as keyof ReturnType<typeof roles>];
    return iamEvaluate(
      { identity: [...r.identity], boundary: r.boundary, resource: render(defendOn)("StateBucketPolicy"), ...layers },
      {
        principal: `arn:aws:iam::${hubAcct}:role/${role}`,
        action: "s3:ListBucketVersions",
        resource: `arn:aws:s3:::${stateBucket}`,
        context: {
          "aws:SecureTransport": "true",
          "aws:SourceVpce": String((INSTALL_VALUES.VPCE_IDS as string[])[0]),
          "aws:ViaAWSService": "false",
          ...(prefix === null ? {} : { "s3:prefix": prefix }),
        },
      },
    ).verdict;
  };

  it.each([false, true])(
    "limits console and scanner version listing to the undo ledger and head (hub DefendOn=%s)",
    (on) => {
      const at = (rel: string) => `wardensec/${install}/${rel}`;
      for (const role of ["Wardensec-Hub-ReadOnly", "Wardensec-Console"]) {
        expect(list(role, at("defend/ledger/"), on), role).toBe("allow");
        expect(list(role, at("defend/ledger/00000000000000000007.json"), on), role).toBe("allow");
        expect(list(role, at("defend/head.json"), on), role).toBe("allow");
        for (const wider of [
          null,
          "",
          at("defend/"),
          at("defend/ledger"),
          at("defend/head.json.old"),
          at("defend/plans/"),
          at("console/"),
          "wardensec/",
          "wardensec/other/defend/ledger/",
          "wardensec/other/defend/head.json",
        ]) {
          expect(list(role, wider, on), `${role} ${wider}`).not.toBe("allow");
        }
      }
      expect(list("Wardensec-Authority-Notary", at("defend/ledger/"), on)).not.toBe("allow");
    },
  );
});
