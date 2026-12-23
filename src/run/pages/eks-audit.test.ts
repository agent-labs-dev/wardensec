import { describe, expect, it } from "vitest";
import type { RawPage } from "../../collectors/aws/types.js";
import { sha256Hex } from "../../model/primitives.js";
import { EksAuditJoin } from "./eks-audit.js";

const ACCOUNT = "123456789012";

function page(api: string, body: Record<string, unknown>, request: Record<string, string | number> = {}): RawPage {
  return {
    collector: "eks-audit",
    source: {
      api,
      account: ACCOUNT,
      region: "us-west-2",
      cluster: "web",
      page: 1,
      response_sha256: sha256Hex(api),
      request,
    },
    observed_at: "2026-09-16T12:00:00.000Z",
    items: 1,
    body: { clusterName: "web", ...body } as RawPage["body"],
  };
}

describe("EksAuditJoin", () => {
  it("maps the probe to stream items, fans a classified row out per class, and passes RBAC and mappings through", () => {
    const join = new EksAuditJoin();
    const streams = join.absorb(
      page("logs:GetQueryResults", {
        query: "probe",
        streams: [
          { stream: "audit", streams: 2, events: 10, bytes: 1000, from: "a", to: "b" },
          { stream: "authenticator", streams: 1, events: 0, bytes: 0, from: "a", to: "b" },
        ],
      }),
    );
    expect(streams.map((i) => [i.kind, i.raw.stream, i.raw.clusterName])).toEqual([
      ["eksaudit.stream", "audit", "web"],
      ["eksaudit.stream", "authenticator", "web"],
    ]);
    const classes = join.absorb(
      page("logs:GetQueryResults", {
        query: "audit_classes",
        rows: [
          {
            classes: ["sensitive_verb", "anonymous", "denied"],
            username: "system:anonymous",
            verb: "create",
            count: 2,
          },
          { classes: ["legacy_token"], username: "system:serviceaccount:a:b", verb: "get", count: 1 },
          { classes: ["not_a_class"], username: "x", verb: "get", count: 1 },
        ],
      }),
    );
    expect(classes.map((i) => i.kind)).toEqual([
      "eksaudit.sensitive_verb",
      "eksaudit.anonymous",
      "eksaudit.denied",
      "eksaudit.legacy_token",
    ]);
    expect(classes[0]?.raw).toEqual({
      clusterName: "web",
      username: "system:anonymous",
      verb: "create",
      count: 2,
    });
    expect(classes[0]?.source.cluster).toBe("web");
    expect(
      join
        .absorb(page("logs:GetQueryResults", { query: "rbac_use", rows: [{ username: "u", binding: "b" }] }))
        .map((i) => i.kind),
    ).toEqual(["eksaudit.rbac_use"]);
    expect(
      join
        .absorb(page("logs:GetQueryResults", { query: "authenticator", rows: [{ arn: "a", groups: [] }] }))
        .map((i) => i.kind),
    ).toEqual(["eksaudit.principal"]);
    // Stream lists and unknown queries carry no kind, and are counted.
    expect(join.absorb(page("logs:DescribeLogStreams", { stream: "audit", streams: 2 }))).toEqual([]);
    expect(join.absorb(page("logs:GetQueryResults", { query: "later", rows: [] }))).toEqual([]);
    expect(join.unmapped).toEqual({ "logs:DescribeLogStreams": 1, "logs:GetQueryResults": 1 });
    expect(join.finish()).toEqual([]);
  });
});
