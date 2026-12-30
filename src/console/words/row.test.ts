import { describe, expect, it } from "vitest";
import { sentenceHtml, sentenceText } from "../model/cases.js";
import {
  aboutOf,
  alertType,
  gapSentence,
  hiddenNameWords,
  hiddenThingWords,
  namelessWhat,
  nameOf,
  type RowFinding,
  reasonOf,
  rowSentence,
} from "./row.js";

const role = (name?: string) => ({
  type: "AWS::IAM::Role",
  handle: "role-01",
  ...(name === undefined ? {} : { name }),
});
const finding = (over: Partial<RowFinding> = {}): RowFinding => ({
  rule_id: "V-015",
  title: "Bucket readable by anyone",
  account: { id: "111122223333" },
  resources: [{ type: "AWS::S3::Bucket", handle: "bucket-01", name: "press-kit" }],
  ...over,
});
// What a person reads: the marks around a name are for screen readers only.
const said = (f: RowFinding, accounts?: number) => sentenceText(rowSentence(f, accounts)).replace(/[‹›]/g, "");
const who = (resources: RowFinding["resources"], over: Partial<RowFinding> = {}) =>
  said(finding({ resources, ...over })).replace(/: anyone on the internet can read this bucket\.$/, "");
const HIDDEN = "wd-withheld-secret-abcdefghijklmnopabcdefghijklmnop-0";

describe("the one sentence of a finding", () => {
  it("names the thing first, then says what is wrong in the check's plain words", () => {
    expect(said(finding())).toBe("press-kit: anyone on the internet can read this bucket.");
  });

  it("shortens an ARN to the name a person knows", () => {
    const arn = "arn:aws:iam::111122223333";
    expect(who([role(`${arn}:role/ci-deploy`)])).toBe("ci-deploy");
    expect(who([role("arn:aws:sts::111122223333:assumed-role/ci-deploy/build-7")])).toBe("ci-deploy/build-7");
    expect(
      who([{ type: "AWS::RDS::DBInstance", handle: "db-01", name: "arn:aws:rds:eu-west-1:111122223333:db:orders" }]),
    ).toBe("orders");
    const entry = "arn:aws:eks:eu-west-1:111122223333:access-entry/prod/role/111122223333/admins/a1b2c3d4";
    expect(who([{ type: "AWS::EKS::AccessEntry", handle: "entry-01", name: entry }])).toBe("admins");
  });

  it("leaves out the folders AWS puts before a role's name, and keeps a folder of your own", () => {
    const path = (at: string) => who([role(`arn:aws:iam::111122223333:role/${at}`)]);
    expect(path("service-role/orders-export")).toBe("orders-export");
    expect(path("aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport")).toBe("AWSServiceRoleForSupport");
    expect(path("aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_ReadOnly_0a1b2c3d")).toBe(
      "AWSReservedSSO_ReadOnly_0a1b2c3d",
    );
    expect(path("payments/deploy")).toBe("payments/deploy");
  });

  it("keeps both ends of a name that is too long, so two of a series stay apart", () => {
    const series = (region: string) =>
      `arn:aws:iam::111122223333:role/cdk-example0-image-publishing-role-111122223333-${region}`;
    expect(who([role(series("eu-west-1"))])).toBe("cdk-example0-image-pub...111122223333-eu-west-1");
    expect(who([role(series("eu-west-1")), role(series("eu-west-2"))])).toBe(
      "cdk-example0-image-pub...111122223333-eu-west-1 and cdk-example0-image-pub...111122223333-eu-west-2",
    );
    // Two long names that only differ in the middle are still two things.
    const long = (middle: string) => role(`${"a".repeat(24)}${middle}${"b".repeat(24)}`);
    expect(who([long("one"), long("two"), long("ten")])).toMatch(/^3 roles: /);
  });

  it("names an access key by its last four characters, an account by its last four digits and a Region as a Region", () => {
    expect(who([{ type: "AWS::IAM::AccessKey", handle: "key-01", name: "Access key ending in V2KD" }])).toBe(
      "Access key ending in V2KD",
    );
    expect(who([{ type: "AWS::Organizations::Account", handle: "acct-A", name: "111122223333" }])).toBe(
      "Account ending 3333",
    );
    expect(who([{ type: "aws_region", handle: "region-01", name: "eu-west-1" }])).toBe("Region eu-west-1");
  });

  it("counts a longer list and gives two names, never plus so many more", () => {
    expect(who([role("a"), role("b")])).toBe("a and b");
    expect(who([role("a"), role("b"), role("c")])).toBe("3 roles: a, b and 1 other");
    expect(who([role("a"), role("b"), role("c")], { resources_total: 8 })).toBe("8 roles: a, b and 6 others");
    expect(who([role("a"), { type: "AWS::S3::Bucket", handle: "bucket-01", name: "b" }, role("c")])).toBe(
      "3 resources: a, b and 1 other",
    );
  });

  it("counts two things of the same name as two", () => {
    const server = (n: number) => ({ type: "AWS::EC2::Instance", handle: `res-${n}`, name: "web" });
    expect(who([server(1), server(2)])).toBe("2 servers: web and 1 other");
    expect(who([server(1), server(1)])).toBe("web");
  });

  it("names what the finding is about, not what stands around it, and counts one thing once", () => {
    const user = (name: string) => ({ type: "AWS::IAM::User", handle: "user-01", name });
    const report = { type: "credential_report_row", handle: "res-09", name: "mia" };
    const policy = { type: "AWS::IAM::Policy", handle: "policy-01", name: "AdministratorAccess" };
    expect(who([user("mia"), report, { type: "AWS::IAM::Group", handle: "group-01", name: "admins" }, policy])).toBe(
      "mia",
    );
    expect(who([user("mia"), policy, report])).toBe("mia");
    expect(who([user("mia"), user("mia")])).toBe("mia");
    expect(who([user("mia"), user("noah"), policy])).toBe("mia and noah");
    const servers = ["i-1", "i-2"].map((name) => ({ type: "AWS::EC2::Instance", handle: name, name }));
    const organization = { type: "AWS::Organizations::Organization", handle: "org-1", name: "o-example0001" };
    expect(who([organization, ...servers], { resources_total: 131 })).toBe("o-example0001");
    expect(who([{ type: "AWS::IAM::AccessKey", handle: "key-01", name: HIDDEN }, user("mia")])).toBe(
      "An access key with a hidden name",
    );
  });

  it("says that a name is hidden, and never prints the mark or the value", () => {
    expect(who([role(HIDDEN)])).toBe("A role with a hidden name");
    expect(who([{ type: "AWS::IAM::AccessKey", handle: "key-01" }])).toBe("An access key with a hidden name");
    expect(who([role(HIDDEN), role()])).toBe("2 roles with hidden names");
    expect(who([role(HIDDEN), role("b")])).toBe("2 roles: b and 1 other");
    expect(who([{ type: "AWS::IAM::User", handle: "user-01" }])).toBe("A user with a hidden name");
    expect(who([{ type: "AWS::KMS::Key", handle: "key-01" }])).toBe("A KMS key with a hidden name");
    expect(who([{ type: "AWS::SNS::Topic", handle: "topic-01" }])).toBe("A topic with a hidden name");
  });

  it("says where the problem is when it is about no one thing", () => {
    expect(who([])).toBe("This account");
    expect(who([], { region: "global" })).toBe("This account");
    expect(who([], { region: "eu-west-1" })).toBe("Region eu-west-1");
    expect(who([], { region: "eu-west-1", cluster: "prod" })).toBe("Cluster prod");
    const nowhere = finding({
      rule_id: "V-100",
      title: "Account password policy is weaker than the usual baseline",
      resources: [],
    });
    expect(said(nowhere, 2)).toBe("Account ending 3333: the account password policy is short or forgetful.");
    expect(said({ ...nowhere, account: { id: "111122223333", alias: "prod" } }, 2)).toMatch(/^Account prod: /);
  });

  it("says the place a setting holds in, never Warden's own label for the setting", () => {
    const setting = (type: string, name: string) => [{ type, handle: "res-01", name }];
    const at = { region: "eu-west-1" };
    expect(who(setting("AWS::EC2::EbsEncryptionByDefault", "ebs-encryption-by-default"), at)).toBe("Region eu-west-1");
    expect(who(setting("Wardensec::AccessAnalyzer::Inventory", "analyzers-1"), at)).toBe("Region eu-west-1");
    expect(who(setting("AWS::GuardDuty::Detector", "0a1b2c3d4e5f60718293a4b5c6d7e8f9"), at)).toBe("Region eu-west-1");
    const policy = finding({
      rule_id: "V-100",
      title: "Account password policy is weaker than the usual baseline",
      resources: setting("AWS::IAM::PasswordPolicy", "password-policy"),
      ...at,
    });
    expect(said(policy)).toBe("This account: the account password policy is short or forgetful.");
    const block = finding({
      rule_id: "V-015a",
      title: "Account public access block not fully enabled",
      resources: setting("AWS::S3::AccountPublicAccessBlock", "account-public-access-block"),
      ...at,
    });
    expect(said(block)).toBe("This account does not block every way a bucket can be made public.");
    expect(said(block, 2)).toBe(
      "Account ending 3333: this account does not block every way a bucket can be made public.",
    );
    // A thing beside the setting is still what the finding is about.
    const bucket = { type: "AWS::S3::Bucket", handle: "bucket-01", name: "press-kit" };
    expect(aboutOf({ ...block, resources: [...block.resources, bucket] }).things).toEqual([bucket]);
  });

  it("says a hidden cluster as hidden, and never prints the words that stand in for its name", () => {
    expect(who([], { region: "eu-west-1", cluster: HIDDEN })).toBe("A cluster with a hidden name");
  });

  it("gives a page that has room the whole name, or why there is none", () => {
    const long = `${"a".repeat(40)}${"b".repeat(40)}`;
    expect(nameOf(role(`arn:aws:iam::111122223333:role/${long}`))).toEqual({ estate: long });
    expect(hiddenThingWords(role(long))).toBeNull();
    expect(nameOf(role(HIDDEN))).toBeNull();
    expect(hiddenThingWords(role(HIDDEN))).toBe("The name looks like a secret, so Warden hides it.");
    expect(hiddenThingWords(role())).toBe("This scan did not read the name.");
  });

  it("says that a GuardDuty row is GuardDuty's word, in plain words and without its codes", () => {
    const alert = { type: "AWS::GuardDuty::Finding", handle: "gd-01", name: "Backdoor:EC2/Example" };
    const server = { type: "AWS::EC2::Instance", handle: "i-01", name: "i-0123456789abcdef0" };
    const row = (type: string) =>
      said(
        finding({
          rule_id: "V-019",
          title: `GuardDuty finding of high or critical severity to triage · ${type} (a1b2c3d4)`,
          resources: [server, alert],
        }),
      );
    expect(row("Backdoor:EC2/Example")).toBe(
      "i-0123456789abcdef0: GuardDuty says it talks to an address known for attacks.",
    );
    expect(row("NewPurpose:EC2/Example")).toBe("i-0123456789abcdef0: GuardDuty says that something is wrong here.");
  });

  it("says what kind of thing an alert is about when it names none that this scan read", () => {
    const row = (type: string, over: Partial<RowFinding> = {}) =>
      said(
        finding({
          rule_id: "V-019",
          title: `GuardDuty finding of high or critical severity to triage${type}`,
          resources: [{ type: "AWS::GuardDuty::Finding", handle: "gd-01" }],
          region: "eu-west-1",
          ...over,
        }),
      );
    expect(row(" · UnauthorizedAccess:EC2/Example")).toBe(
      "A server in eu-west-1: GuardDuty says someone used it in a way that looks stolen.",
    );
    expect(row(" · AttackSequence:EKS/Example")).toMatch(/^A cluster in eu-west-1: /);
    expect(row(" · Execution:Kubernetes/Example", { cluster: "prod" })).toMatch(/^Cluster prod: /);
    // A type this release does not know, and one the scan did not keep, say the place alone.
    expect(row(" · Backdoor:NewThing/Example")).toMatch(/^Region eu-west-1: /);
    expect(row("")).toBe("Region eu-west-1: GuardDuty says that something is wrong here.");
  });

  it("reads GuardDuty's type from the title, with or without the code an older board put after it", () => {
    const title = "GuardDuty finding of high or critical severity to triage";
    const type = (over: Partial<RowFinding>) => alertType(finding({ rule_id: "V-019", ...over }));
    expect(type({ title: `${title} · Backdoor:EC2/C&CActivity.B!DNS` })).toBe("Backdoor:EC2/C&CActivity.B!DNS");
    expect(type({ title: `${title} · Backdoor:EC2/C&CActivity.B!DNS (a1b2c3d4)` })).toBe(
      "Backdoor:EC2/C&CActivity.B!DNS",
    );
    for (const none of [title, `${title} · unknown`, `${title} · unknown (a1b2c3d4)`])
      expect(type({ title: none }), none).toBeNull();
    expect(alertType(finding())).toBeNull();
  });

  it("says Warden's own GuardDuty checks as Warden's, and a heading as a clause", () => {
    const own = (rule_id: string, title: string) => said(finding({ rule_id, title }));
    expect(own("V-019", "Severe GuardDuty finding archived")).toBe(
      "press-kit: a severe GuardDuty finding is archived.",
    );
    expect(own("V-019", "Severe GuardDuty finding archived by hand")).toBe(
      "press-kit: someone archived a severe GuardDuty finding.",
    );
    expect(own("V-014b", "Direct NodePort path not re-checked")).toBe(
      "press-kit: direct reachability of a Kubernetes NodePort is unknown.",
    );
  });

  it("says why no name shows, and nothing when one does", () => {
    const words = (resources: RowFinding["resources"]) => hiddenNameWords(finding({ resources }));
    expect(words([role(HIDDEN)])).toBe("The name looks like a secret, so Warden hides it.");
    expect(words([role()])).toBe("This scan did not read the name.");
    expect(words([role(HIDDEN), role("b")])).toBeNull();
    expect(words([role(HIDDEN), { type: "AWS::IAM::Policy", handle: "policy-01", name: "ReadOnly" }])).toBe(
      "The name looks like a secret, so Warden hides it.",
    );
    expect(words([])).toBeNull();
  });

  it("escapes a name as markup", () => {
    expect(sentenceHtml(rowSentence(finding({ resources: [role("<b>x</b>")] })))).not.toContain("<b>");
  });
});

describe("what is wrong, where no name may stand", () => {
  const what = (rule_id: string, title: string) => namelessWhat({ rule_id, title });

  it("says the check's plain words, and nothing for a title that Warden did not write", () => {
    expect(what("V-015", "Bucket readable by anyone")).toBe("anyone on the internet can read this bucket");
    expect(what("V-900", "Door open on vault-seven")).toBeNull();
  });

  it("says what GuardDuty says of a kind of thing", () => {
    const alert = (type: string) => what("V-019", `GuardDuty finding of high or critical severity to triage · ${type}`);
    expect(alert("CryptoCurrency:EC2/BitcoinTool.B")).toBe("GuardDuty says a server may be mining cryptocurrency");
    expect(alert("UnauthorizedAccess:IAMUser/ConsoleLogin")).toBe(
      "GuardDuty says someone used an identity in a way that looks stolen",
    );
    expect(alert("Trojan:Runtime/DropPoint")).toBe(
      "GuardDuty says a server or container behaves as if a harmful program runs on it",
    );
    expect(alert("Backdoor:Elsewhere/New")).toBe("GuardDuty says something talks to an address known for attacks");
    expect(alert("web-1")).toBe("GuardDuty says that something is wrong here");
  });
});

describe("why a finding matters", () => {
  it("is empty where the check has no reason and only repeats its plain words", () => {
    const why = (title: string, text?: string) =>
      reasonOf({ rule_id: "V-003", title, ...(text === undefined ? {} : { why: text }) });
    expect(why("IAM role created", "A new IAM role was created.")).toBe("");
    expect(why("IAM role created")).toBe("");
    expect(why("IAM role created", " It can be used from anywhere. ")).toBe("It can be used from anywhere.");
  });
});

describe("the sentence of a check Warden could not make", () => {
  const gap = (title: string, over: Partial<RowFinding> = {}) =>
    sentenceText(gapSentence(finding({ title, ...over }))).replace(/[‹›]/g, "");

  it("says what is not known, and never that all is well", () => {
    expect(gap("Bucket public exposure not observed", { resources: [] })).toBe(
      "Warden could not check whether this account's buckets are public.",
    );
    expect(gap("Trail bucket versioning not checked", { rule_id: "V-002" })).toBe(
      "Versioning on the audit log bucket is unknown.",
    );
    expect(gap("Bucket readable by anyone")).toBe(
      "Warden could not check this again. press-kit: anyone on the internet can read this bucket.",
    );
    expect(gap("IAM administrative access key and MFA policy assessment", { rule_id: "V-010" })).toBe(
      "Warden could not check whether a user's access keys need a second factor.",
    );
  });
});
