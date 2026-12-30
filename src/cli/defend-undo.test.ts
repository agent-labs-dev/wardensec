import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { commandArgv } from "../../tools/printed-command-grammar.js";
import { externalError } from "../../tools/printed-external-commands.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { ExitCode } from "../model/exit.js";
import type { StepOp } from "../verifier/actions/table.js";
import type { Roster } from "../verifier/judge/quorum.js";
import type { CallDraft } from "../verifier/reconcile.js";
import { keeper, passkey, roster } from "../verifier/testing/judge.js";
import { DEV_BOUNDARY, defendLedger } from "./__fixtures__/defend-ledger.js";
import { parseArgv } from "./args.js";
import { COMMANDS } from "./commands.js";
import { defendUndoCommand, inverseCommands, renderUndo, shellArg, undoPlan } from "./defend-undo.js";
import type { AnchorJudge } from "./verify-defend.js";
import { APPROVAL_RECORDS_UNREAD } from "./words.js";

// (.8, 3.13): `warden defend undo --print <act12>` prints the remaining inverse of an act as plain AWS commands,
// newest step first, from the priors the ledger recorded, for a person to run when the verifier is gone. It never runs
// them, reads only, and never prints a value outside a closed character set.

const CONFIG = { config: { instance_id: "prod", state: { bucket: "wd-state" } } } as unknown as LoadedConfig;
const log = createObsLogger({ level: "silent" });

/** The anchor judge that gives this keeper set for every anchor (or reads nothing, for null). */
const held =
  (r: Roster | null): AnchorJudge =>
  () =>
    r === null ? { kind: "unread" } : { kind: "roster", roster: r };

async function print(w: { store: unknown; roster: unknown }, act12: string, judge?: AnchorJudge) {
  const out: string[] = [];
  const err: string[] = [];
  const res = await defendUndoCommand(
    {
      command: { name: "defend", action: "undo", act12 },
      config: CONFIG,
      log,
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
    },
    { store: () => w.store as never, anchors: () => Promise.resolve(judge ?? held(w.roster as Roster)) },
  );
  return { code: res.kind === "exit" ? res.code : -1, text: out.join(""), err: err.join("") };
}

const draft = (op: string, arn: string, params: Record<string, unknown>, prior?: unknown): CallDraft =>
  ({
    item: 0,
    step: 1,
    op,
    account: "444455556666",
    region: "eu-central-1",
    resource_arn: arn,
    params,
    ...(prior === undefined ? {} : { recorded_prior: prior }),
  }) as CallDraft;

describe("defend undo --print", () => {
  it("prints the role quarantine's undo newest step first, from the recorded prior, and runs nothing", async () => {
    const w = await defendLedger();
    const calls = w.bucket.objects.length;
    const res = await print(w, w.act12);
    expect([res.code, res.err]).toEqual([ExitCode.OK, ""]);
    const lines = res.text.trim().split("\n");
    const cmds = lines.filter((l) => !l.startsWith("#"));
    expect(cmds).toEqual([
      `aws iam put-role-permissions-boundary --role-name 'ci-deployer' --permissions-boundary '${DEV_BOUNDARY}'`,
      "aws iam untag-role --role-name 'ci-deployer' --tag-keys 'wardensec-held'",
    ]);
    expect(res.text).toContain("Warden never runs these");
    expect(res.text).toContain("# account 444455556666");
    expect(res.text).toContain("# signed target arn:aws:iam::444455556666:role/ci-deployer; forward receipt: applied");
    // Nothing was written, and the role still holds Warden's change.
    expect(w.bucket.objects.length).toBe(calls);
    expect(w.role.boundary).not.toBe(DEV_BOUNDARY);
  });

  it("has nothing left to print once the verifier has undone the act, and a dry run never needs one", async () => {
    const w = await defendLedger();
    await w.revert();
    expect(w.role.boundary).toBe(DEV_BOUNDARY);
    const res = await print(w, w.act12);
    expect([res.code, res.err]).toEqual([ExitCode.OK, ""]);
    expect(res.text).toContain("nothing left to undo");
    expect(res.text).toMatch(/# [^\s]+ undone \(item 0\)/);
    const d = await defendLedger({ drill: true });
    expect((await print(d, d.act12)).text).toContain("was a test run");
  });

  it("prints only the steps whose intent was written", async () => {
    const w = await defendLedger({ execute: false });
    expect(undoPlan(w.entries(), w.act12)).toEqual({ kind: "nothing_ran" });
    expect(renderUndo({ kind: "nothing_ran" }, w.act12)).toContain("has run yet");
  });

  it("names the reader role when the ledger cannot be read", async () => {
    const res = await print(
      {
        store: {
          readHead: () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" })),
        },
        roster: null,
      },
      "abc123abc123",
    );
    expect([res.code, res.text]).toEqual([ExitCode.FAILED, ""]);
    expect(res.err).toContain("wardensec-analyst");
    expect(res.err).not.toContain("aws iam");
  });

  it("exits 1 for an act the ledger never accepted, and for a ledger that does not verify", async () => {
    const w = await defendLedger();
    const none = await print(w, "0123456789ab");
    expect([none.code, none.text]).toEqual([ExitCode.FAILED, ""]);
    expect(none.err).toContain("No act 0123456789ab");
    const entry = w.bucket.objects.find((o) => o.key.endsWith("/defend/ledger/000000000001.json"));
    if (entry === undefined) throw new Error("no entry");
    w.bucket.objects.push({ ...entry, versionId: "v-extra" } as never);
    const tampered = await print(w, w.act12);
    expect([tampered.code, tampered.text]).toEqual([ExitCode.FAILED, ""]);
    expect(tampered.err).toContain("does not verify");
    expect(tampered.err).not.toContain("aws iam");
  });

  it("prints nothing for an act whose chain links but whose signatures do not verify", async () => {
    const w = await defendLedger();
    // A keeper set that does not hold the key that signed: what a forged accepted entry looks like to the walk.
    const impostor = passkey("k_alice", { credential_id: w.key.cred.credential_id });
    const forged = await print(w, w.act12, held(roster([keeper("k_alice", [impostor])])));
    expect([forged.code, forged.text]).toEqual([ExitCode.FAILED, ""]);
    expect(forged.err).toContain("do not verify");
    expect(forged.err).not.toContain("aws iam");
    const unknown = await print(w, w.act12, held(roster([keeper("k_alice", [passkey("k_alice")])])));
    expect([unknown.code, unknown.text]).toEqual([ExitCode.FAILED, ""]);
    expect(unknown.err).not.toContain("aws iam");
    const noKeepers = await print(w, w.act12, held(null));
    expect([noKeepers.code, noKeepers.text]).toEqual([ExitCode.FAILED, ""]);
    expect(noKeepers.err).toBe(`${APPROVAL_RECORDS_UNREAD}\n`);
    expect(noKeepers.err).not.toContain("aws iam");
    const absentUnread = await print(w, "0123456789ab", held(null));
    expect([absentUnread.code, absentUnread.text]).toEqual([ExitCode.FAILED, ""]);
    expect(absentUnread.err).toBe(`${APPROVAL_RECORDS_UNREAD}\n`);
    expect(absentUnread.err).not.toContain("No act");
  });

  it("prints the EC2, access-key and Auto Scaling undo, and says so when there is nothing to put back", () => {
    const inst = "arn:aws:ec2:eu-central-1:444455556666:instance/i-0123456789abcdef0";
    const eni = inverseCommands(
      draft(
        "restore_eni_groups",
        inst,
        {},
        {
          IsolationGroupId: "sg-0aaaaaaaaaaaaaaaa",
          Enis: [{ NetworkInterfaceId: "eni-0bbbbbbbbbbbbbbbb", Groups: ["sg-01", "sg-02"] }],
        },
      ),
      "0123456789ab",
    );
    expect(eni).toEqual({
      lines: [
        "aws ec2 modify-network-interface-attribute --region 'eu-central-1' --network-interface-id 'eni-0bbbbbbbbbbbbbbbb' --groups 'sg-01' 'sg-02'",
        "aws ec2 delete-tags --region 'eu-central-1' --resources 'eni-0bbbbbbbbbbbbbbbb' --tags 'Key=wardensec:isolated,Value=0123456789ab'",
      ],
    });
    expect(inverseCommands(draft("untag_instance", inst, { Key: "wardensec:isolated" }), "0123456789ab")).toEqual({
      lines: [
        "aws ec2 delete-tags --region 'eu-central-1' --resources 'i-0123456789abcdef0' --tags 'Key=wardensec:isolated,Value=0123456789ab'",
      ],
    });
    expect(inverseCommands(draft("restore_metadata", inst, {}, { HttpEndpoint: "enabled" }), "x")).toMatchObject({
      lines: [expect.stringContaining("--http-endpoint enabled")],
    });
    expect(inverseCommands(draft("restore_metadata", inst, {}, { HttpEndpoint: "disabled" }), "x")).toHaveProperty(
      "why",
    );
    const user = "arn:aws:iam::444455556666:user/ci-bot";
    expect(
      inverseCommands(draft("reactivate_access_key", user, { AccessKeyId: "AKIAEXAMPLE" }, { Status: "Active" }), "x"),
    ).toEqual({
      lines: ["aws iam update-access-key --user-name 'ci-bot' --access-key-id 'AKIAEXAMPLE' --status Active"],
    });
    expect(
      inverseCommands(
        draft("reactivate_access_key", user, { AccessKeyId: "AKIAEXAMPLE" }, { Status: "Inactive" }),
        "x",
      ),
    ).toHaveProperty("why");
    expect(
      inverseCommands(draft("restore_user_permissions_boundary", user, {}, { PermissionsBoundary: null }), "x"),
    ).toEqual({ lines: ["aws iam delete-user-permissions-boundary --user-name 'ci-bot'"] });
    expect(
      inverseCommands(
        draft("exit_standby", inst, {}, { AutoScalingGroupName: "web", LifecycleState: "InService" }),
        "x",
      ),
    ).toEqual({
      lines: [
        "aws autoscaling exit-standby --region 'eu-central-1' --auto-scaling-group-name 'web' --instance-ids 'i-0123456789abcdef0'",
      ],
    });
    expect(inverseCommands(draft("restore_access_entry", "arn:aws:eks:x", {}), "x")).toEqual({
      why: "this release prints no command for this step",
    });
  });

  it("never prints a value outside the closed set: a quote, a space or a shell character is refused", () => {
    for (const v of ["a'b", "a b", "$(id)", "a;b", "`x`", "a\nb", "", 7]) expect(shellArg(v as never)).toBeNull();
    expect(shellArg("arn:aws:iam::444455556666:policy/dev-boundary")).toBe(
      "'arn:aws:iam::444455556666:policy/dev-boundary'",
    );
    const role = "arn:aws:iam::444455556666:role/ci-deployer";
    const r = inverseCommands(
      draft("detach_role_policy", role, { PolicyArn: "arn:aws:iam::1:policy/x';rm -rf /'" }),
      "x",
    );
    expect(r).toHaveProperty("why");
    expect(
      renderUndo(
        {
          kind: "steps",
          act12: "x",
          steps: [
            {
              item: 0,
              step: 0,
              op: "detach_role_policy",
              account: "1",
              target: "arn:example",
              receipt: "applied",
              result: r,
            },
          ],
        },
        "x",
      ),
    ).not.toContain("rm -rf");
  });

  it("parses `defend undo --print <act12>` and is a landed command", () => {
    expect(parseArgv(["defend", "undo", "--print", "0123456789ab"])).toEqual({
      name: "defend",
      action: "undo",
      act12: "0123456789ab",
    });
    expect(parseArgv(["defend", "undo", "0123456789ab", "--print"])).toMatchObject({ act12: "0123456789ab" });
    expect(() => parseArgv(["defend", "undo", "0123456789ab"])).toThrow(/only prints/);
    expect(() => parseArgv(["defend", "undo", "--print", "XYZ"])).toThrow(/12 lower-case hex/);
    expect(() => parseArgv(["defend", "run", "--print", "0123456789ab"])).toThrow(/one verb/);
    expect(COMMANDS.defend).toBe(defendUndoCommand);
  });
});

describe("printed inverse commands", () => {
  const account = "000000000000";
  const region = "us-east-1";
  const act = "0123456789ab";
  const role = `arn:aws:iam::${account}:role/sample`;
  const user = `arn:aws:iam::${account}:user/sample`;
  const policy = { PolicyArn: `arn:aws:iam::${account}:policy/sample` };
  const tag = { Key: "wardensec:sample" };
  const instance = `arn:aws:ec2:${region}:${account}:instance/i-0123456789abcdef0`;
  const image = `arn:aws:ec2:${region}::image/ami-0123456789abcdef0`;
  const snapshot = `arn:aws:ec2:${region}::snapshot/snap-0123456789abcdef0`;
  const shares = { Removed: [{ userId: account }, { group: "all" }] } as const;
  const boundary = { PermissionsBoundary: policy.PolicyArn };
  const noBoundary = { PermissionsBoundary: null };

  type Values = [resource_arn: string, params: CallDraft["params"], prior?: CallDraft["recorded_prior"]];
  const examples = {
    detach_role_policy: [[role, policy]],
    detach_user_policy: [[user, policy]],
    detach_perimeter: [[role, policy]],
    remove_role_fence: [[role, policy]],
    remove_user_fence: [[user, policy]],
    untag_role: [[role, tag]],
    untag_user: [[user, tag]],
    restore_role_permissions_boundary: [
      [role, {}, boundary],
      [role, {}, noBoundary],
    ],
    restore_user_permissions_boundary: [
      [user, {}, boundary],
      [user, {}, noBoundary],
    ],
    reactivate_access_key: [[user, { AccessKeyId: "sample-key-id" }, { Status: "Active" }]],
    untag_instance: [[instance, tag]],
    restore_metadata: [[instance, {}, { HttpEndpoint: "enabled" }]],
    restore_eni_groups: [[instance, {}, { Enis: [{ NetworkInterfaceId: "eni-01", Groups: ["sg-01", "sg-02"] }] }]],
    exit_standby: [[instance, {}, { AutoScalingGroupName: "sample", LifecycleState: "InService" }]],
    reshare_snapshot: [[snapshot, {}, shares]],
    reshare_image: [[image, {}, shares]],
    untag_snapshot: [[snapshot, tag]],
    untag_image: [[image, tag]],
  } satisfies Partial<Record<StepOp, Values[]>>;

  function inverseLabels(source: ts.SourceFile): string[] {
    const printer = source.statements.find(
      (node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === "inverseCommands",
    );
    const clauses = printer?.body?.statements.find(ts.isSwitchStatement)?.caseBlock.clauses;
    if (clauses === undefined) throw new Error("inverseCommands switch not found");
    return clauses.filter(ts.isCaseClause).map((clause) => {
      if (!ts.isStringLiteralLike(clause.expression)) {
        throw new Error(`Inverse case is not a string literal: ${clause.expression.getText(source)}`);
      }
      return clause.expression.text;
    });
  }

  it("exercises every undo operation that the printer supports", () => {
    const path = new URL("./defend-undo-print.ts", import.meta.url);
    const source = ts.createSourceFile(path.pathname, readFileSync(path, "utf8"), ts.ScriptTarget.Latest);
    expect(Object.keys(examples).sort()).toEqual(inverseLabels(source).sort());
  });

  it("rejects inverse cases with computed labels", () => {
    const source = ts.createSourceFile(
      "fixture.ts",
      'function inverseCommands(op: string) { switch (op) { case "tag": break; case OP: break; } }',
      ts.ScriptTarget.Latest,
    );
    expect(() => inverseLabels(source)).toThrow("Inverse case is not a string literal: OP");
  });

  it.each(Object.entries(examples))("prints valid AWS CLI syntax for %s", (op, rows) => {
    for (const [resource_arn, params, recorded_prior] of rows as Values[]) {
      const result = inverseCommands(
        {
          op,
          resource_arn,
          params,
          account,
          region,
          item: 0,
          step: 0,
          ...(recorded_prior === undefined ? {} : { recorded_prior }),
        },
        act,
      );
      const output = renderUndo(
        {
          kind: "steps",
          act12: act,
          steps: [{ item: 0, step: 0, op, account, target: resource_arn, receipt: "applied", result }],
        },
        act,
      );
      const commands = output.split("\n").filter((line) => line !== "" && !line.startsWith("#"));
      expect(commands.length, JSON.stringify(result)).toBeGreaterThan(0);
      for (const command of commands) {
        const [tool, ...args] = commandArgv(command);
        expect(tool).toBe("aws");
        expect(externalError("aws", args), command).toBeUndefined();
      }
    }
  });
});
