import { expect, it } from "vitest";
import { event } from "../../model/__fixtures__/samples.js";
import { entry } from "./__fixtures__/ctx.js";
import { keyed, rule, user } from "./__fixtures__/estate.js";
import { CustomWindow } from "./count-window.js";
import { compileCustomEntry, evalEventRule } from "./event-eval.js";
import { aliasesOf } from "./read.js";

it("matches a resource ARN through its picked stable identity without matching other resources", () => {
  const target = user(1);
  const record = event();
  const match = rule({
    over: "event",
    calls: ["iam.amazonaws.com|CreateAccessKey"],
    where: { is: ["resource", [target.resource.stable_id_h]] },
  });
  const compiled = compileCustomEntry(entry(match), { keyed, aliases: aliasesOf([target]) });
  if (compiled.kind !== "event") throw new Error("expected an event rule");
  const ports = { window: new CustomWindow(), keyed };
  expect(evalEventRule(compiled.rule, record, ports)).toBeNull();
  record.resources = record.resources.map((r) => ({ ...r, arn_h: String(target.material.Arn_h) }));
  expect(evalEventRule(compiled.rule, record, ports)).toBe("hit");
});
