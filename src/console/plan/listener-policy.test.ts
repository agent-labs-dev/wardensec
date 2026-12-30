import { describe, expect, it } from "vitest";
import { ALB_ACCOUNT } from "../__fixtures__/alb.js";
import { listenerPolicyForm, listenerPolicyHref, listenerPrefill } from "./listener-policy.js";

const ARN = `arn:aws:elasticloadbalancing:eu-west-1:${ALB_ACCOUNT}:listener/app/web/50dc6c495c0c9188/f2f7dc8efc522ab2`;
const POLICY = "ELBSecurityPolicy-2016-08";
const at = (href: string | null) => listenerPrefill(new URL(href ?? "", "https://console.example").searchParams);

describe("the listener form filled in from a link", () => {
  it("carries the listener and its policy, or the policy alone when the record holds no ARN", () => {
    expect(at(listenerPolicyHref(ARN, POLICY))).toEqual({ listener: ARN, current: POLICY });
    expect(at(listenerPolicyHref("a".repeat(64), POLICY))).toEqual({ listener: "", current: POLICY });
    expect(listenerPolicyHref("a".repeat(64), "unknown")).toBeNull();
    const html = listenerPolicyForm("intent", { listener: ARN, current: POLICY });
    expect(html).toContain(`value="${ARN}"`);
    expect(html).toContain(`value="${POLICY}"`);
  });

  it("drops a value the form would not accept, so a link cannot put words on the page", () => {
    const hostile = '"><script>alert(1)</script>';
    const from = listenerPrefill(new URLSearchParams({ listener: hostile, current: hostile }));
    expect(from).toEqual({ listener: "", current: "" });
    expect(listenerPolicyForm("intent", from)).not.toContain("<script>");
  });
});
