import {
  deployPolicyArns,
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  fusePolicyArn,
  markerKey,
  type StackRef,
  type WindowPort,
  windowPolicySets,
} from "../deploy-window.js";

// One account's role/Wardensec-Deploy and the stacks markers name, in memory: the window's tags, the attached
// policies and each stack's status, with a clock the test moves and hooks for the races the window must survive.

export const WORLD_ACCOUNT = "111122223333";
export const WORLD_START_MS = 1_900_000_000_000;

export type StackState = string | "throttled" | "refused";

export class WindowWorld {
  readonly tags = new Map<string, string>();
  readonly attached = new Set<string>();
  /** The names of role/Wardensec-Deploy's inline policies. */
  readonly inline = new Set<string>();
  readonly stacks = new Map<string, StackState>();
  /**
   * The token of the operation running on a stack, as its newest event carries it (null: none). A stack not set here
   * runs the operation its marker names, the token in the marker's value.
   */
  readonly ops = new Map<string, string | null | "throttled">();
  readonly calls: string[] = [];
  readonly policyArns: readonly string[];
  /** The fuse policies' versions in this account, by ARN; seeded with each hosting's template form at v1. */
  readonly fuseDocs = new Map<string, { versions: { id: string; text: string }[]; next: number }>();
  nowMs = WORLD_START_MS;
  private draws = 0;
  /** Runs once, just before the next detach: the race where an opener writes its lease after the closer read. */
  beforeDetach: (() => void) | null = null;
  /** The read-back IAM answers after an attach; by default what is attached. */
  readBack: ((attached: ReadonlySet<string>) => readonly string[]) | null = null;
  /** A call that fails, by name, with the code given. */
  failing = new Map<string, string>();

  constructor(readonly account: string = WORLD_ACCOUNT) {
    this.policyArns = deployPolicyArns("aws", account);
    for (const hosting of ["eks", "ecs"] as const)
      this.fuseDocs.set(fusePolicyArn(this.policyArns, hosting), {
        versions: [{ id: "v1", text: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S) }],
        next: 2,
      });
  }

  /** The fuse state a test seeds directly: a default document, or none (the policy does not exist). */
  fuseDocument(text: string | null, hosting: "eks" | "ecs" = "eks"): void {
    const arn = fusePolicyArn(this.policyArns, hosting);
    if (text === null) this.fuseDocs.delete(arn);
    else this.fuseDocs.set(arn, { versions: [{ id: "v1", text }], next: 2 });
  }

  stack(region: string, stack: string, status: StackState | null): void {
    const key = `${region} ${stack}`;
    if (status === null) this.stacks.delete(key);
    else this.stacks.set(key, status);
  }

  /** Another operation, or `throttled` for events that cannot be read, on a stack. */
  op(region: string, stack: string, token: string | null | "throttled"): void {
    this.ops.set(`${region} ${stack}`, token);
  }

  private opOf(region: string, stack: string): string | null | "throttled" {
    const set = this.ops.get(`${region} ${stack}`);
    if (set !== undefined) return set;
    return this.tags.get(markerKey({ region, stack }))?.split(" ")[2] ?? null;
  }

  /** A port over this world. `random` draws distinct lease ids unless a test passes its own. */
  port(random?: (n: number) => Uint8Array): WindowPort {
    // One call: recorded, failed when the test says so, else its effect, all as a promise.
    const act = <T>(record: string, name: string, effect: () => T): Promise<T> => {
      this.calls.push(record);
      const code = this.failing.get(name);
      if (code !== undefined) return Promise.reject(Object.assign(new Error(code), { name: code, code }));
      return Promise.resolve(effect());
    };
    const short = (arn: string) => arn.slice(arn.lastIndexOf("/") + 1);
    const fuseState = (arn: string) => {
      const state = this.fuseDocs.get(arn);
      if (state === undefined)
        throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity", code: "NoSuchEntity" });
      return state;
    };
    return {
      // IAM answers GetPolicyVersion with the document URL-encoded; the fixture answers the same way.
      fuse: {
        document: (arn) =>
          act(`GetPolicyVersion ${short(arn)}`, "GetPolicyVersion", () => {
            const v = fuseState(arn).versions.at(-1);
            return { text: encodeURIComponent(v?.text ?? ""), versionId: v?.id };
          }),
        setDocument: (arn, text) =>
          act(`CreatePolicyVersion ${short(arn)}`, "CreatePolicyVersion", () => {
            const state = fuseState(arn);
            if (state.versions.length >= 5)
              throw Object.assign(new Error("LimitExceeded"), { name: "LimitExceeded", code: "LimitExceeded" });
            const id = `v${state.next++}`;
            state.versions.push({ id, text });
            return id;
          }),
        versions: (arn) =>
          act(`ListPolicyVersions ${short(arn)}`, "ListPolicyVersions", () =>
            fuseState(arn).versions.map((v, i, all) => ({ id: v.id, isDefault: i === all.length - 1 })),
          ),
        deleteVersion: (arn, id) =>
          act(`DeletePolicyVersion ${short(arn)} ${id}`, "DeletePolicyVersion", () => {
            const state = fuseState(arn);
            const at = state.versions.findIndex((v) => v.id === id);
            if (at < 0) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity", code: "NoSuchEntity" });
            state.versions.splice(at, 1);
          }),
      },
      policyArns: this.policyArns,
      // These fixtures model matching installations unless a test supplies an independent configured scope.
      installationHosting: () => {
        const tag = this.tags.get("wardensec:hosting");
        return Promise.resolve(tag === "ecs" ? { hosting: "ecs" } : { hosting: "eks", legacy: tag === undefined });
      },
      roleTags: () => act("ListRoleTags", "ListRoleTags", () => Object.fromEntries(this.tags)),
      tagRole: async (tags, prepare) => {
        await prepare?.();
        return act(`TagRole ${Object.keys(tags).sort().join(",")}`, "TagRole", () => {
          for (const [k, v] of Object.entries(tags)) this.tags.set(k, v);
        });
      },
      untagRole: (keys) =>
        act(`UntagRole ${[...keys].sort().join(",")}`, "UntagRole", () => {
          for (const k of keys) this.tags.delete(k);
        }),
      attachedPolicies: () =>
        act("ListAttachedRolePolicies", "ListAttachedRolePolicies", () =>
          this.readBack === null ? [...this.attached] : this.readBack(this.attached),
        ),
      inlinePolicies: () => act("ListRolePolicies", "ListRolePolicies", () => [...this.inline]),
      attachPolicy: async (arn, _owner, prepare) => {
        await prepare?.();
        await act(`AttachRolePolicy ${short(arn)}`, "AttachRolePolicy", () => void this.attached.add(arn));
      },
      detachPolicy: (arn) => {
        if (this.beforeDetach !== null) {
          const hook = this.beforeDetach;
          this.beforeDetach = null;
          hook();
        }
        return act(`DetachRolePolicy ${short(arn)}`, "DetachRolePolicy", () => void this.attached.delete(arn));
      },
      stackStatus: (ref: StackRef) => {
        this.calls.push(`DescribeStacks ${ref.region} ${ref.stack}`);
        const st = this.stacks.get(`${ref.region} ${ref.stack}`);
        if (st === "throttled" || st === "refused") {
          const code = st === "throttled" ? "Throttling" : "AccessDenied";
          return Promise.reject(Object.assign(new Error(code), { name: code }));
        }
        return Promise.resolve(st ?? null);
      },
      stackOperation: (ref: StackRef) => {
        this.calls.push(`DescribeStackEvents ${ref.region} ${ref.stack}`);
        const token = this.opOf(ref.region, ref.stack);
        if (token === "throttled")
          return Promise.reject(Object.assign(new Error("Throttling"), { name: "Throttling" }));
        return Promise.resolve(token);
      },
      now: () => this.nowMs,
      sleep: (ms) => {
        this.nowMs += ms;
        return Promise.resolve();
      },
      random:
        random ??
        ((n) => {
          this.draws++;
          const b = new Uint8Array(n);
          b[n - 1] = this.draws & 0xff;
          b[n - 2] = (this.draws >> 8) & 0xff;
          return b;
        }),
    };
  }

  /**
   * The same world as the SDK answers it, for a caller built by callerWindowPort over a fake SDK loader: role
   * Wardensec-Deploy's tags and attachments, and DescribeStacks by stack name in whatever Region a marker names.
   */
  sdk(): Record<string, (input: Record<string, unknown>) => unknown> {
    const deploy = (input: Record<string, unknown>) => {
      if (input.RoleName !== "Wardensec-Deploy")
        throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
    };
    const short = (arn: string) => arn.slice(arn.lastIndexOf("/") + 1);
    return {
      "iam:ListRoleTags": (input) => {
        deploy(input);
        this.calls.push("ListRoleTags");
        // The fixture base stack's Hosting and the deploy role's permanent tag come from the same install.
        const tags = new Map([["wardensec:hosting", "eks"], ...this.tags]);
        return { Tags: [...tags].map(([Key, Value]) => ({ Key, Value })), IsTruncated: false };
      },
      "iam:TagRole": (input) => {
        deploy(input);
        const tags = input.Tags as { Key: string; Value: string }[];
        this.calls.push(
          `TagRole ${tags
            .map((t) => t.Key)
            .sort()
            .join(",")}`,
        );
        for (const t of tags) this.tags.set(t.Key, t.Value);
        return {};
      },
      "iam:UntagRole": (input) => {
        deploy(input);
        const keys = input.TagKeys as string[];
        this.calls.push(`UntagRole ${[...keys].sort().join(",")}`);
        for (const k of keys) this.tags.delete(k);
        return {};
      },
      "iam:ListAttachedRolePolicies": (input) => {
        deploy(input);
        this.calls.push("ListAttachedRolePolicies");
        return { AttachedPolicies: [...this.attached].map((PolicyArn) => ({ PolicyArn })), IsTruncated: false };
      },
      "iam:ListRolePolicies": (input) => {
        deploy(input);
        this.calls.push("ListRolePolicies");
        return { PolicyNames: [...this.inline], IsTruncated: false };
      },
      "iam:GetPolicy": (input) => {
        const arn = String(input.PolicyArn);
        if (arn !== fusePolicyArn(this.policyArns, "eks") && arn !== fusePolicyArn(this.policyArns, "ecs"))
          throw new Error(`unexpected iam:GetPolicy ${arn}`);
        const state = this.fuseDocs.get(arn);
        this.calls.push("GetPolicy");
        if (state === undefined) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
        return { Policy: { DefaultVersionId: state.versions.at(-1)?.id } };
      },
      "iam:GetPolicyVersion": (input) => {
        const state = this.fuseDocs.get(String(input.PolicyArn));
        this.calls.push("GetPolicyVersion");
        const version = state?.versions.find((v) => v.id === String(input.VersionId));
        if (version === undefined) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
        return {
          PolicyVersion: {
            VersionId: version.id,
            Document: encodeURIComponent(version.text),
            IsDefaultVersion: version === state?.versions.at(-1),
          },
        };
      },
      "iam:CreatePolicyVersion": (input) => {
        const state = this.fuseDocs.get(String(input.PolicyArn));
        this.calls.push("CreatePolicyVersion");
        if (state === undefined) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
        if (state.versions.length >= 5) throw Object.assign(new Error("LimitExceeded"), { name: "LimitExceeded" });
        const id = `v${state.next++}`;
        state.versions.push({ id, text: String(input.PolicyDocument) });
        return { PolicyVersion: { VersionId: id, IsDefaultVersion: true } };
      },
      "iam:ListPolicyVersions": (input) => {
        const state = this.fuseDocs.get(String(input.PolicyArn));
        this.calls.push("ListPolicyVersions");
        if (state === undefined) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
        return {
          Versions: state.versions.map((v, i, all) => ({ VersionId: v.id, IsDefaultVersion: i === all.length - 1 })),
          IsTruncated: false,
        };
      },
      "iam:DeletePolicyVersion": (input) => {
        const state = this.fuseDocs.get(String(input.PolicyArn));
        this.calls.push("DeletePolicyVersion");
        const at = state?.versions.findIndex((v) => v.id === String(input.VersionId)) ?? -1;
        if (state === undefined || at < 0) throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity" });
        state.versions.splice(at, 1);
        return {};
      },
      "iam:AttachRolePolicy": (input) => {
        deploy(input);
        this.calls.push(`AttachRolePolicy ${short(String(input.PolicyArn))}`);
        this.attached.add(String(input.PolicyArn));
        return {};
      },
      "iam:DetachRolePolicy": (input) => {
        deploy(input);
        this.calls.push(`DetachRolePolicy ${short(String(input.PolicyArn))}`);
        this.attached.delete(String(input.PolicyArn));
        return {};
      },
      "cloudformation:DescribeStacks": (input) => {
        if (input.StackName === "wardensec-base") {
          return {
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:us-east-1:${this.account}:stack/wardensec-base/fixture`,
                Parameters: [{ ParameterKey: "Hosting", ParameterValue: this.tags.get("wardensec:hosting") ?? "eks" }],
              },
            ],
          };
        }
        this.calls.push(`DescribeStacks ${String(input.StackName)}`);
        const hit = [...this.stacks].find(([k]) => k.endsWith(` ${String(input.StackName)}`))?.[1];
        if (hit === "throttled" || hit === "refused") {
          const code = hit === "throttled" ? "Throttling" : "AccessDenied";
          throw Object.assign(new Error(code), { name: code, $metadata: { httpStatusCode: 400 } });
        }
        if (hit === undefined) {
          throw Object.assign(new Error(`Stack with id ${String(input.StackName)} does not exist`), {
            name: "ValidationError",
            $metadata: { httpStatusCode: 400 },
          });
        }
        return { Stacks: [{ StackName: input.StackName, StackStatus: hit }] };
      },
      "cloudformation:DescribeStackEvents": (input) => {
        this.calls.push(`DescribeStackEvents ${String(input.StackName)}`);
        const key = [...this.stacks.keys()].find((k) => k.endsWith(` ${String(input.StackName)}`));
        if (key === undefined) {
          throw Object.assign(new Error(`Stack [${String(input.StackName)}] does not exist`), {
            name: "ValidationError",
            $metadata: { httpStatusCode: 400 },
          });
        }
        const [region, stack] = key.split(" ") as [string, string];
        const token = this.opOf(region, stack);
        if (token === "throttled") {
          throw Object.assign(new Error("Throttling"), { name: "Throttling", $metadata: { httpStatusCode: 400 } });
        }
        return {
          StackEvents: [
            { StackName: input.StackName, ...(token === null ? {} : { ClientRequestToken: token }) },
            { StackName: input.StackName, ClientRequestToken: "an-earlier-operation" },
          ],
        };
      },
    };
  }

  /** The window's leases by opener, as keys. */
  leases(): string[] {
    return [...this.tags.keys()].filter((k) => /^wardensec:window:(gate|retire|admin):/.test(k)).sort();
  }

  markers(): string[] {
    return [...this.tags.keys()].filter((k) => k.startsWith("wardensec:window:stack:")).sort();
  }

  /** Whether the role holds every window policy now. */
  open(): boolean {
    const hosting = this.tags.get("wardensec:hosting") === "ecs" ? "ecs" : "eks";
    return windowPolicySets(this.policyArns)[hosting].every((arn) => this.attached.has(arn));
  }
}
