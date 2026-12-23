import { describe, expect, it } from "vitest";
import {
  awsError,
  CONSOLE,
  cognitoUserAnswer,
  type EstateOptions,
  estate,
  OPERATOR,
  shapeIssues,
  visibleSigning,
} from "../__fixtures__/estate.js";
import { CONSOLE_CHECKS_SIGNING } from "../context.js";
import { r12People } from "./r12-people.js";

async function r12(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r12People(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  expect(JSON.stringify(result)).not.toMatch(/second operator|two operators|required/i);
  expect(e.aws.calls.map((c) => c.action)).not.toContain("DescribeUserPool");
  return { e, result };
}

const PASSKEYS = `https://${CONSOLE}/passkeys`;

describe("R12 People and passkeys (solo approvals)", () => {
  it("is done when one operator holds one signing passkey", async () => {
    const { result } = await r12({ signing: visibleSigning([{ email: OPERATOR, credentials: 1 }]) });
    expect(result.status).toBe("done");
    expect(result.summary).toBe("operator@example.com can sign decisions with 1 passkey.");
    expect(result.evidence).toEqual([
      { label: OPERATOR, value: "Confirmed, with a second factor" },
      { label: "Other setup operators", value: "None; add people whenever you like" },
      { label: "Operators who can sign", value: "1" },
    ]);
  });

  it("needs a passkey, with the Passkeys link, while no operator holds one", async () => {
    const { result } = await r12({ signing: visibleSigning([{ email: OPERATOR, credentials: 0 }]) });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(
      "You cannot sign decisions yet. Register this device on Passkeys, then merge the pull request the signing page gives you.",
    );
    expect(result.fix?.link).toBe(PASSKEYS);
  });

  // The production source, which can never see a passkey. The row must not claim one, and must not hold Finish shut
  // for good either: not_needed says the fact is real and checked somewhere this page cannot read.
  it("never shows done on a guess when it cannot see operators.yaml: the console's Setup page checks it", async () => {
    const e = estate();
    const result = await r12People({ ...e.deps, signing: CONSOLE_CHECKS_SIGNING }).run(e.ctx);
    expect(result.status).toBe("not_needed");
    expect(result.status).not.toBe("done");
    expect(result.summary).toBe(
      "This page cannot read who can sign, so the console's Setup page checks signing passkeys and Finish does not wait for it. Register this device on Passkeys, then merge the pull request the signing page gives you.",
    );
    expect(result.fix?.link).toBe(PASSKEYS);
    expect(result.evidence.at(-1)).toEqual({
      label: "Signing passkeys",
      value: `Checked by the console at https://${CONSOLE}/setup`,
    });
  });

  it("accepts any listed operator's passkey, and lists other setup operators as optional", async () => {
    const { result } = await r12({
      settings: { setupOperators: [OPERATOR, "colleague@example.com"] },
      signing: visibleSigning([
        { email: OPERATOR, credentials: 0 },
        { email: "colleague@example.com", credentials: 2 },
      ]),
    });
    expect(result.status).toBe("done");
    expect(result.summary).toBe("colleague@example.com can sign decisions with 2 passkeys.");
    expect(result.evidence[1]).toEqual({ label: "Other setup operators", value: "colleague@example.com" });
  });

  // The quorum is configurable. A row that read done while every critical decision stayed pending would have R14 count
  // it satisfied — the state the console's S6 was changed to refuse. the quorum notice went with the decision ledger,
  // so a quorum above the listed passkeys holds nothing.
  it("is done once the first operator can sign, whatever quorum the approvals ask", async () => {
    for (const approvals of [
      { critical_suppress: 2, accept_class: 1, overlay: 2 },
      { critical_suppress: 1, accept_class: 1, overlay: 1 },
    ]) {
      const { result } = await r12({ signing: visibleSigning([{ email: OPERATOR, credentials: 1 }], approvals) });
      expect(result.status).toBe("done");
    }
  });

  it("refuses a missing first operator, and waits on a first sign-in that has not finished", async () => {
    const missing = await r12({
      routes: {
        "cognito-idp:AdminGetUser": () => {
          throw awsError("cognito-idp", "AdminGetUser", "UserNotFoundException");
        },
      },
    });
    expect(missing.result.status).toBe("problem");
    expect(missing.result.summary).toBe("Cognito has no user operator@example.com, so that person cannot sign in.");
    const pending = await r12({
      routes: { "cognito-idp:AdminGetUser": () => cognitoUserAnswer({ UserStatus: "FORCE_CHANGE_PASSWORD" }) },
    });
    expect(pending.result.status).toBe("needs_you");
  });

  // Same rule as R2: whose passkeys these are is the whole question, so the row will not pick an address for itself.
  it("names nobody when the stack declares no first operator", async () => {
    const { e, result } = await r12({
      edge: { parameters: { FirstOperatorEmail: "" } },
      settings: { setupOperators: ["someone-else@example.com", OPERATOR] },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("carries no FirstOperatorEmail");
    expect(result.summary).not.toContain("someone-else@example.com");
    expect(e.aws.calls.map((c) => c.action)).not.toContain("AdminGetUser");
  });
});
