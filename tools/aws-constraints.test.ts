import { describe, expect, it } from "vitest";
import {
  AWS_STRING_CONSTRAINTS,
  concreteMap,
  constrainedFields,
  fieldIssues,
  renderString,
  stringConstraintIssues,
} from "./aws-constraints.js";
import { loadTemplate, TEMPLATES } from "./policy-docs.js";

// The class of defect this file exists for: a string a template hands AWS that AWS refuses at create time, which
// nothing between writing it and launching it looks at. v0.1.1's wardensec-edge stack shipped one - a semicolon in a web
// ACL description - and CloudFormation reported it only after the stack had built a load balancer, a user pool and a
// firewall, then rolled all three back.

const all = TEMPLATES.map((t) => ({ t, ...constrainedFields(t, loadTemplate(t)) }));

describe("every constrained string in every template", () => {
  it("renders: a field nothing can resolve is reported, never skipped", () => {
    expect(all.flatMap((x) => x.issues)).toEqual([]);
  });

  it("satisfies the pattern and the length AWS publishes for it", () => {
    expect(all.flatMap((x) => x.fields.flatMap(fieldIssues))).toEqual([]);
  });

  it("is what npm run check:iam asserts", () => {
    expect(stringConstraintIssues()).toEqual([]);
  });

  it("covers every name and description the templates actually write", () => {
    const fields = all.flatMap((x) => x.fields);
    expect(fields.length).toBeGreaterThan(120);
    // Each template carries some of them, so a rendering regression cannot empty one template silently.
    for (const { t, fields: mine } of all) {
      if (t.name === "address") {
        expect(Object.values(loadTemplate(t).Resources as Record<string, { Type: string }>).map((r) => r.Type)).toEqual(
          ["AWS::CloudFormation::WaitConditionHandle"],
        );
        expect(mine).toEqual([]);
      } else expect(mine.length, t.name).toBeGreaterThan(0);
    }
    const paths = new Set(fields.map((f) => `${f.type}.${f.path}`));
    for (const [type, constraints] of Object.entries(AWS_STRING_CONSTRAINTS)) {
      for (const path of Object.keys(constraints)) {
        // A constraint nothing exercises is a pattern nobody has ever seen run.
        expect(paths, `${type}.${path}`).toContain(`${type}.${path}`);
      }
    }
  });
});

describe("the shipped defect", () => {
  const webAcl = AWS_STRING_CONSTRAINTS["AWS::WAFv2::WebACL"];
  const description = webAcl?.Description;
  const name = webAcl?.Name;

  it("is the description WAFv2 refused, and the table holds AWS's own pattern for it", () => {
    expect(description).toBeDefined();
    expect(name).toBeDefined();
    if (description === undefined || name === undefined) return;
    // Verbatim from the CreateWebACL reference, and from the 400 the launch came back with.
    expect(description.pattern.source).toBe("^[\\w+=:#@/\\-,.][\\w+=:#@/\\-,.\\s]+[\\w+=:#@/\\-,.]$");
    expect(description.pattern.test("Warden edge firewall; IP reputation, known bad inputs and two rate rules")).toBe(
      false,
    );
    expect(description.pattern.test("Warden edge firewall - IP reputation, known bad inputs and two rate rules")).toBe(
      true,
    );
    // The trailing character class is real: a description may not end in whitespace.
    expect(description.pattern.test("Warden edge firewall ")).toBe(false);
    expect(name.pattern.test("wardensec-wardensec-dev")).toBe(true);
    expect(name.pattern.test("wardensec wardensec dev")).toBe(false);
  });

  it("fails the check wherever it is written, not only where it was found", () => {
    const edge = TEMPLATES.find((t) => t.name === "base-sign-in");
    expect(edge).toBeDefined();
    if (edge === undefined) return;
    const template = loadTemplate(edge);
    const resources = template.Resources as Record<string, { Properties: Record<string, unknown> }>;
    const acl = resources.WebAcl;
    expect(acl).toBeDefined();
    if (acl === undefined) return;
    acl.Properties.Description = "Warden edge firewall; IP reputation, known bad inputs and two rate rules";
    const issues = constrainedFields(edge, template).fields.flatMap(fieldIssues);
    expect(issues).toEqual([
      'base-sign-in/WebAcl.Description: "Warden edge firewall; IP reputation, known bad inputs and two rate rules" is outside wafv2 CreateWebACL\'s ^[\\w+=:#@/\\-,.][\\w+=:#@/\\-,.\\s]+[\\w+=:#@/\\-,.]$',
    ]);
  });
});

// A field whose published rule is more than its character class, checked the way a stack would hand it over: the
// resource's own properties decide. `at` is the resource a template would write, minus everything the rule ignores.
function checkOne(
  type: string,
  path: string,
  properties: Record<string, unknown>,
  root: Record<string, unknown> = {},
): string[] {
  const t = { name: "fixture", file: "", map: { refs: {}, getAtts: {}, conditions: {} } };
  const template = { ...root, Resources: { R: { Type: type, Properties: properties } } };
  const { fields, issues } = constrainedFields(t, template as never);
  expect(issues).toEqual([]);
  return fields.filter((f) => f.path === path).flatMap(fieldIssues);
}

describe("a published rule one character class cannot carry", () => {
  describe("an SNS topic's .fifo suffix, which only a FIFO topic may wear", () => {
    it("accepts orders.fifo when the topic sets FifoTopic", () => {
      expect(checkOne("AWS::SNS::Topic", "TopicName", { TopicName: "orders.fifo", FifoTopic: true })).toEqual([]);
      // CloudFormation's own string form of the same property.
      expect(checkOne("AWS::SNS::Topic", "TopicName", { TopicName: "orders.fifo", FifoTopic: "true" })).toEqual([]);
    });

    it("refuses orders.fifo on a standard topic, and orders on a FIFO one", () => {
      expect(checkOne("AWS::SNS::Topic", "TopicName", { TopicName: "orders.fifo" })).toEqual([
        'fixture/R.TopicName: "orders.fifo" is outside sns CreateTopic\'s ^[A-Za-z0-9\\-_]+$',
        'fixture/R.TopicName: "orders.fifo" ends ".fifo", which sns CreateTopic allows only a FIFO topic',
      ]);
      expect(checkOne("AWS::SNS::Topic", "TopicName", { TopicName: "orders", FifoTopic: true })).toEqual([
        'fixture/R.TopicName: "orders" is a FIFO topic, whose name sns CreateTopic ends ".fifo"',
      ]);
    });

    it("still holds a FIFO name to the class before the suffix", () => {
      expect(checkOne("AWS::SNS::Topic", "TopicName", { TopicName: "or ders.fifo", FifoTopic: true })).toEqual([
        'fixture/R.TopicName: "or ders.fifo" is outside sns CreateTopic\'s ^[A-Za-z0-9\\-_]+\\.fifo$',
      ]);
    });

    it("reports a FifoTopic it cannot resolve instead of assuming either way", () => {
      // Behind a condition this fixture cannot evaluate.
      expect(
        checkOne("AWS::SNS::Topic", "TopicName", {
          TopicName: "orders",
          FifoTopic: { "Fn::If": ["Imaginary", true, false] },
        }),
      ).toEqual([
        "fixture/R.TopicName: FifoTopic does not resolve (unmapped condition Imaginary), so whether sns CreateTopic" +
          ' wants ".fifo" here cannot be decided',
      ]);
      // Or set from a launch parameter, which stands in as a string and so decides nothing.
      expect(
        checkOne(
          "AWS::SNS::Topic",
          "TopicName",
          { TopicName: "orders", FifoTopic: { Ref: "Ordered" } },
          { Parameters: { Ordered: { Type: "String" } } },
        ),
      ).toEqual([
        'fixture/R.TopicName: FifoTopic does not resolve to a boolean ("x"), so whether sns CreateTopic wants ".fifo"' +
          " here cannot be decided",
      ]);
    });
  });

  describe("a KMS alias's prefix", () => {
    it("accepts alias/wardensec-ledger and refuses a bare name", () => {
      expect(checkOne("AWS::KMS::Alias", "AliasName", { AliasName: "alias/wardensec-ledger" })).toEqual([]);
      // The comment's case: one character, which the old class admitted.
      expect(checkOne("AWS::KMS::Alias", "AliasName", { AliasName: "x" })).toEqual([
        'fixture/R.AliasName: "x" is outside kms CreateAlias\'s ^alias\\/[a-zA-Z0-9/_-]+$',
      ]);
      // "must begin with alias/ followed by a name": the prefix alone is not a name.
      expect(checkOne("AWS::KMS::Alias", "AliasName", { AliasName: "alias/" })).toEqual([
        'fixture/R.AliasName: "alias/" is outside kms CreateAlias\'s ^alias\\/[a-zA-Z0-9/_-]+$',
      ]);
    });

    it("refuses the alias/aws/ prefix AWS reserves for its own keys", () => {
      expect(checkOne("AWS::KMS::Alias", "AliasName", { AliasName: "alias/aws/s3" })).toEqual([
        'fixture/R.AliasName: "alias/aws/s3" begins "alias/aws/", which kms CreateAlias reserves',
      ]);
      // Only the reserved prefix, not the word: a customer key may be called this.
      expect(checkOne("AWS::KMS::Alias", "AliasName", { AliasName: "alias/aws-wardensec" })).toEqual([]);
    });
  });

  describe("an S3 bucket name, which is more than its character class", () => {
    it("accepts the names the templates write", () => {
      expect(
        checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "wardensec-state-000000000000-abcdefgh" }),
      ).toEqual([]);
      // Periods are legal; it is two in a row that are not.
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "logs.wardensec.example" })).toEqual([]);
    });

    it("refuses the cases the class admitted: a..b and an IP address", () => {
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "a..b" })).toEqual([
        'fixture/R.BucketName: "a..b" is a bucket name s3 CreateBucket refuses: two adjacent periods',
      ]);
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "192.168.5.4" })).toEqual([
        'fixture/R.BucketName: "192.168.5.4" is a bucket name s3 CreateBucket refuses: formatted as an IP address',
      ]);
      // Not every dotted name is an address: the octets have to be octets.
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "192.168.5.400" })).toEqual([]);
    });

    it("refuses the documented reserved prefixes and suffixes", () => {
      for (const name of ["xn--wardensec-state", "sthree-wardensec-state", "amzn-s3-demo-wardensec"]) {
        expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: name }), name).toHaveLength(1);
      }
      for (const name of [
        "wardensec-s3alias",
        "wardensec--ol-s3",
        "wardensec.mrap",
        "wardensec--x-s3",
        "wardensec--table-s3",
      ]) {
        expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: name }), name).toHaveLength(1);
      }
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "xn--wardensec-state" })).toEqual([
        'fixture/R.BucketName: "xn--wardensec-state" is a bucket name s3 CreateBucket refuses: the reserved prefix "xn--"',
      ]);
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "wardensec.mrap" })).toEqual([
        'fixture/R.BucketName: "wardensec.mrap" is a bucket name s3 CreateBucket refuses: the reserved suffix ".mrap"',
      ]);
      // A name that merely contains them is fine; it is the prefix and the suffix that are reserved.
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "wardensec-xn--mrap-logs" })).toEqual([]);
    });

    it("still holds the length AWS publishes", () => {
      expect(checkOne("AWS::S3::Bucket", "BucketName", { BucketName: "ab" })).toEqual([
        'fixture/R.BucketName: "ab" is outside s3 CreateBucket\'s ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$',
        "fixture/R.BucketName: 2 characters, outside s3 CreateBucket's 3-63",
      ]);
    });
  });
});

describe("rendering a field the way a stack would", () => {
  const edge = TEMPLATES.find((t) => t.name === "edge");
  const template = edge === undefined ? {} : loadTemplate(edge);
  const map = edge === undefined ? undefined : concreteMap(edge, template);

  it("resolves intrinsics and fills the design's placeholders with representative values", () => {
    expect(map).toBeDefined();
    if (map === undefined) return;
    // The load balancer's log bucket, an Fn::Sub over the account and the install's id. (It was the one-time code's
    // secret until that went with the setup plane,.)
    const resources = template.Resources as Record<string, { Properties: Record<string, unknown> }>;
    const name = resources.EdgeLogBucket?.Properties.BucketName;
    expect(name).toBeDefined();
    expect(renderString(name as never, map)).toEqual({ value: "wardensec-edge-logs-000000000000-abcdefgh" });
  });

  it("reports what it cannot resolve instead of passing it", () => {
    expect(map).toBeDefined();
    if (map === undefined) return;
    expect(renderString({ "Fn::GetAtt": ["Nowhere", "Arn"] }, map)).toEqual({ issue: "unmapped GetAtt Nowhere.Arn" });
    expect(renderString({ "Fn::If": ["Imaginary", "a", "b"] }, map)).toEqual({ issue: "unmapped condition Imaginary" });
  });
});
