import { type AddressInfo, createServer, Socket } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AwsError, errorKind, type HttpRequest, type HttpResponse, httpsTransport } from "../awslite/http.js";
import { iamClient } from "../awslite/svc/iam.js";
import { Fake, serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { fixtureDeploymentPath } from "../testing/defend-targets.js";
import { ACCOUNT, HeadWorld, REGION } from "./__fixtures__/head-world.js";
import { deploymentAccess, gateReadClients } from "./deployment-access.js";

const scope = { account: "111122223333", partition: "aws", region: "eu-west-1" };
const path = fixtureDeploymentPath(scope);
const role = { arn: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`, roleId: "AROA0000000000000001" };
const user = { arn: `arn:aws:iam::${scope.account}:user/engineering/Lee`, userId: "AIDA0000000000000002" };
const resource = path.functions[0] as string;
const action = "lambda:UpdateFunctionCode";

function policy(groupAllows: boolean, allowedAction = action, allowedResource = resource) {
  const simulate = vi.fn((principal: string, actions: readonly string[], resources: readonly string[]) =>
    Promise.resolve({
      items: actions.map((a) => ({
        EvalActionName: a,
        EvalResourceName: "*",
        EvalDecision: "implicitDeny",
        MissingContextValues: null,
        ResourceSpecificResults: resources.map((r) => ({
          EvalResourceName: r,
          MissingContextValues: null,
          EvalResourceDecision:
            a === allowedAction &&
            r === allowedResource &&
            (principal === role.arn || (principal === user.arn && groupAllows))
              ? "allowed"
              : "implicitDeny",
        })),
      })),
      next: null,
    }),
  );
  return {
    simulate,
    port: {
      listRoles: () =>
        Promise.resolve({
          items: [
            {
              ...role,
              roleName: "Wardensec-Deploy",
              path: "/",
              createDate: new Date(0),
              assumeRolePolicyDocument: null,
              description: null,
              maxSessionDuration: null,
              permissionsBoundaryArn: null,
              tags: [],
              lastUsedDate: null,
            },
          ],
          next: null,
        }),
      listUsers: () =>
        Promise.resolve({
          items: [
            {
              ...user,
              userName: "Lee",
              path: "/engineering/",
              createDate: new Date(0),
              permissionsBoundaryArn: null,
              tags: [],
              passwordLastUsed: null,
            },
          ],
          next: null,
        }),
      mayPassRole: () => Promise.resolve(false),
      simulatePathAccess: simulate,
    },
  };
}

describe("deployment IAM inventory", () => {
  const failure = (code: string) =>
    new AwsError("iam", "SimulatePrincipalPolicy", errorKind(400, code), 400, code, null);

  it("retries a throttled path page and pass-role check without dropping either result", async () => {
    const { port, simulate } = policy(true);
    const read = await deploymentAccess(port, path, scope);
    const roles = await port.listRoles();
    if (!roles.items[0]) throw new Error("missing deployment role");
    const other = { ...roles.items[0], arn: `${role.arn}Reader`, roleId: `${role.roleId}R` };
    const pass = vi.fn(async () => true).mockRejectedValueOnce(failure("Throttling"));
    simulate.mockClear().mockRejectedValueOnce(failure("ThrottlingException"));
    const seen = await deploymentAccess(
      {
        ...port,
        listRoles: async () => ({ items: [...roles.items, other], next: null }),
        mayPassRole: pass,
      },
      path,
      scope,
      testPace(),
    );
    expect(seen.path_access).toEqual(read.path_access);
    expect(seen.deploy_assumers).toContainEqual({ arn: other.arn, unique_id: other.roleId });
    expect(
      simulate.mock.calls.filter((call) => JSON.stringify(call) === JSON.stringify(simulate.mock.calls[0])),
    ).toHaveLength(2);
    expect(pass).toHaveBeenCalledTimes(2);
  });

  /** A clock that moves only when the inventory waits. */
  const testPace = (budgetMs?: number) => {
    let at = 0;
    const waits: number[] = [];
    return {
      waits,
      at: () => at,
      now: () => at,
      sleep: (ms: number) => {
        waits.push(ms);
        at += ms;
        return Promise.resolve();
      },
      ...(budgetMs === undefined ? {} : { budgetMs }),
    };
  };
  /** An account with `count` more roles that none of the grants name. */
  async function manyRoles(count: number) {
    const held = policy(true);
    const [first] = (await held.port.listRoles()).items;
    if (!first) throw new Error("missing deployment role");
    const more = Array.from({ length: count }, (_, i) => ({
      ...first,
      arn: `arn:aws:iam::${scope.account}:role/Reader${i}`,
      roleId: `AROA1000000000000${String(i).padStart(3, "0")}`,
    }));
    return { ...held, port: { ...held.port, listRoles: async () => ({ items: [first, ...more], next: null }) } };
  }

  it("fails at once on an error that is not a throttle, and starts no other principal", async () => {
    const { port, simulate } = await manyRoles(20);
    simulate.mockRejectedValue(failure("AccessDenied"));
    const pace = testPace();
    await expect(deploymentAccess(port, path, scope, pace)).rejects.toMatchObject({ code: "AccessDenied" });
    expect(simulate.mock.calls.length).toBeLessThanOrEqual(2);
    expect(pace.waits).toEqual([]);
  });

  it("gives up on throttling at the end of its time, and answers nothing", async () => {
    const { port, simulate } = await manyRoles(5);
    simulate.mockRejectedValue(failure("ThrottlingException"));
    const pace = testPace(120_000);
    await expect(deploymentAccess(port, path, scope, pace)).rejects.toMatchObject({ code: "ThrottlingException" });
    expect(simulate.mock.calls.length).toBeGreaterThan(5);
    expect(pace.at()).toBeLessThanOrEqual(120_000);
  });

  it("makes no more calls for a throttled principal once another one failed", async () => {
    const { port, simulate } = await manyRoles(5);
    let wake: () => void = () => undefined;
    let deny: (error: unknown) => void = () => undefined;
    simulate.mockRejectedValueOnce(failure("ThrottlingException"));
    simulate.mockImplementationOnce(() => new Promise((_, reject) => (deny = reject)));
    let at = 0;
    const read = deploymentAccess(port, path, scope, {
      now: () => at,
      sleep: (ms) =>
        new Promise((resolve) => {
          wake = () => {
            at += ms;
            resolve();
          };
          deny(failure("AccessDenied"));
        }),
    });
    await expect(read).rejects.toMatchObject({ code: "AccessDenied" });
    const calls = simulate.mock.calls.length;
    expect(calls).toBe(2);
    wake();
    await new Promise((resolve) => setImmediate(resolve));
    expect(simulate).toHaveBeenCalledTimes(calls);
  });

  it("asks nothing more when a call already under way is throttled after the failure", async () => {
    const { port, simulate } = await manyRoles(5);
    let late: (error: unknown) => void = () => undefined;
    simulate.mockImplementationOnce(() => new Promise((_, reject) => (late = reject)));
    simulate.mockRejectedValueOnce(failure("AccessDenied"));
    const pace = testPace();
    await expect(deploymentAccess(port, path, scope, pace)).rejects.toMatchObject({ code: "AccessDenied" });
    late(failure("ThrottlingException"));
    await new Promise((resolve) => setImmediate(resolve));
    expect(simulate).toHaveBeenCalledTimes(2);
    expect(pace.waits).toEqual([]);
  });

  it("starts no other principal when one answer and one failure come in the same turn", async () => {
    const { port, simulate } = await manyRoles(5);
    const whole = simulate.getMockImplementation();
    if (!whole) throw new Error("missing simulator");
    let answer: () => void = () => undefined;
    let deny: (error: unknown) => void = () => undefined;
    simulate.mockImplementationOnce(
      (...call) => new Promise((resolve) => (answer = () => void whole(...call).then(resolve))),
    );
    simulate.mockImplementationOnce(() => new Promise((_, reject) => (deny = reject)));
    const read = deploymentAccess(port, path, scope, testPace());
    const outcome = expect(read).rejects.toMatchObject({ code: "AccessDenied" });
    await vi.waitFor(() => expect(simulate).toHaveBeenCalledTimes(2));
    answer();
    deny(failure("AccessDenied"));
    await outcome;
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(simulate).toHaveBeenCalledTimes(2);
  });

  it("stops listing roles once the users cannot be listed", async () => {
    const { port } = policy(false);
    let page: (value: Awaited<ReturnType<typeof port.listRoles>>) => void = () => undefined;
    const listRoles = vi.fn(
      () => new Promise<Awaited<ReturnType<typeof port.listRoles>>>((resolve) => (page = resolve)),
    );
    const listUsers = () => Promise.reject(failure("AccessDenied"));
    await expect(deploymentAccess({ ...port, listRoles, listUsers }, path, scope)).rejects.toMatchObject({
      code: "AccessDenied",
    });
    page({ items: [], next: "more" as never });
    await new Promise((resolve) => setImmediate(resolve));
    expect(listRoles).toHaveBeenCalledTimes(1);
  });

  it("asks nothing more when a wait ends after its time", async () => {
    const { port, simulate } = policy(true);
    const roles = await port.listRoles();
    simulate.mockRejectedValue(failure("ThrottlingException"));
    let at = 0;
    const read = deploymentAccess(
      { ...port, listRoles: async () => roles, listUsers: async () => ({ items: [], next: null }) },
      path,
      scope,
      {
        budgetMs: 2_000,
        now: () => at,
        sleep: () => {
          at = 2_100;
          return Promise.resolve();
        },
      },
    );
    await expect(read).rejects.toMatchObject({ code: "ThrottlingException" });
    expect(simulate).toHaveBeenCalledTimes(1);
  });

  it("reads few principals at once and outlasts long throttling without losing an answer", async () => {
    const { port, simulate } = await manyRoles(57);
    const whole = await deploymentAccess(port, path, scope);
    const answer = simulate.getMockImplementation();
    if (!answer) throw new Error("missing simulator");
    let running = 0;
    let most = 0;
    let calls = 0;
    const refused = new Set<string>();
    simulate.mockImplementation(async (principal, actions, resources) => {
      running += 1;
      most = Math.max(most, running);
      await Promise.resolve();
      running -= 1;
      // Two long waves, each more refusals in a row than the five calls that once ended the reading.
      const n = calls++;
      if (n < 14 || (n >= 100 && n < 116)) {
        refused.add(principal);
        throw failure("ThrottlingException");
      }
      return answer(principal, actions, resources);
    });
    const pace = testPace();
    expect(await deploymentAccess(port, path, scope, pace)).toEqual(whole);
    expect(most).toBeLessThanOrEqual(2);
    expect(refused.size).toBeGreaterThan(1);
    // One shared wait grows, so the principals do not go on asking while IAM recovers.
    expect(Math.max(...pace.waits)).toBeGreaterThan(5_000);
    expect(pace.at()).toBeLessThan(8 * 60_000);
  });

  it("refuses an incomplete simulation, also after a throttle", async () => {
    const { port, simulate } = policy(true);
    simulate
      .mockRejectedValueOnce(failure("ThrottlingException"))
      .mockResolvedValue({ items: [], next: null } as Awaited<ReturnType<typeof simulate>>);
    await expect(deploymentAccess(port, path, scope, testPace())).rejects.toThrow(
      "Incomplete deployment access simulation",
    );
  });

  it("stops before any inventory reads when STS refuses the gate session", async () => {
    const transport = vi.fn((_request: { host: string }) => Promise.reject(new Error("STS refused measurement")));
    await expect(gateReadClients(serviceOptions(transport, { region: REGION }), scope)).rejects.toThrow();
    expect(transport).toHaveBeenCalled();
    for (const [request] of transport.mock.calls) expect(request.host).toBe(`sts.${REGION}.amazonaws.com`);
  });
  it("signs the inventory reads with the exact reader session", async () => {
    const w = new HeadWorld();
    const reader = await gateReadClients(serviceOptions(w.transport, { region: REGION }), {
      partition: "aws",
      account: ACCOUNT,
    });
    const form = new URLSearchParams(w.requests[0]?.body.toString("utf8"));
    expect(form.get("DurationSeconds")).toBe("900");
    expect(JSON.parse(form.get("Policy") ?? "null")).toEqual({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: ["iam:ListRoles", "iam:ListUsers"], Resource: "*" },
        {
          Effect: "Allow",
          Action: "iam:SimulatePrincipalPolicy",
          Resource: [`arn:aws:iam::${ACCOUNT}:role/*`, `arn:aws:iam::${ACCOUNT}:user/*`],
        },
        {
          Effect: "Allow",
          Action: [
            "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeVpcEndpoints",
            "ec2:DescribeSubnets",
            "ec2:DescribeInstances",
            "ec2:DescribeManagedPrefixLists",
            "ec2:GetManagedPrefixListEntries",
            "ec2:DescribeRouteTables",
            "ec2:DescribeNatGateways",
          ],
          Resource: "*",
        },
        {
          Effect: "Allow",
          Action: "sns:ListSubscriptionsByTopic",
          Resource: [
            `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-defend-confirm`,
            `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
          ],
        },
      ],
    });
    await reader.iam.listRoles(null, null);
    await reader.iam.listUsers(null, null);
    await reader.ec2.describeRouteTables("vpc-0123456789abcdef0", null);
    await reader.subscriptions(`arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`, null);
    expect(w.operations()).toEqual([
      "AssumeRole",
      "ListRoles",
      "ListUsers",
      "DescribeRouteTables",
      "ListSubscriptionsByTopic",
    ]);
    expect(
      w.requests.slice(1).every((r) => r.headers.authorization?.includes("Credential=WDSTMEASUREEXAMPLE01/")),
    ).toBe(true);
  });
  it("includes the user's group-inherited decision for the specific function and keeps the role grant", async () => {
    const { port, simulate } = policy(true);
    const read = await deploymentAccess(port, path, scope);
    expect(read.path_access).toEqual([
      `${role.arn} ${role.roleId} ${resource} ${action}`,
      `${user.arn} ${user.userId} ${resource} ${action}`,
    ]);
    expect(read.deploy_assumers).toEqual([{ arn: role.arn, unique_id: role.roleId }]);
    expect(simulate.mock.calls.map(([principal]) => principal)).toContain(user.arn);
    expect((await deploymentAccess(policy(false).port, path, scope)).path_access).toEqual(read.path_access.slice(0, 1));
  });

  it("names the user and allocated StackSet in the signed access row", async () => {
    const arn = path.stacksets.stacksets[1]?.replace(
      "00000000-0000-0000-0000-000000000000",
      "12345678-0000-4000-8000-000000000001",
    );
    if (!arn) throw new Error("missing fixture StackSet");
    const pathWithId = {
      ...path,
      stacksets: { ...path.stacksets, stacksets: [path.stacksets.stacksets[0] as string, arn] },
    };
    const seen = await deploymentAccess(policy(true, "cloudformation:UpdateStackSet", arn).port, pathWithId, scope);
    expect(seen.path_access).toContain(`${user.arn} ${user.userId} ${arn} cloudformation:UpdateStackSet`);
    expect(
      (
        await deploymentAccess(
          policy(true, "cloudformation:UpdateStackSet", arn.replace("wardensec-member-defend", "other")).port,
          pathWithId,
          scope,
        )
      ).path_access,
    ).toEqual([]);
  });

  it("refuses the inventory if ListUsers is denied", async () => {
    const { port, simulate } = policy(false);
    await expect(
      deploymentAccess({ ...port, listUsers: () => Promise.reject(new Error("ListUsers denied")) }, path, scope),
    ).rejects.toThrow("ListUsers denied");
    expect(simulate).not.toHaveBeenCalled();
  });
});

describe("the two IAM listings through the real client", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date", "performance", "setTimeout", "clearTimeout"] });
    vi.spyOn(Math, "random").mockReturnValue(0.5);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const refusal = (code: string, status: number) =>
    xmlAnswer(`<ErrorResponse><Error><Code>${code}</Code></Error><RequestId>r</RequestId></ErrorResponse>`, status);
  const denied = () => refusal("AccessDenied", 403);
  const throttled = () => refusal("Throttling", 400);
  const firstPage = (operation: string) =>
    xmlAnswer(
      `<${operation}Response><${operation}Result><${operation.slice(4)}/><IsTruncated>true</IsTruncated>` +
        `<Marker>more</Marker></${operation}Result></${operation}Response>`,
    );
  const turn = () => new Promise((resolve) => setImmediate(resolve));

  /** The inventory over a transport that answers the first request of each listing only when the test says so. */
  function listings() {
    const answers = new Map<string, (response: HttpResponse) => void>();
    const fake = new Fake((request: HttpRequest) => {
      const operation = new URLSearchParams(request.body.toString("utf8")).get("Action") ?? "";
      if (answers.has(operation)) return throttled();
      return new Promise((resolve) => answers.set(operation, resolve));
    });
    const read = deploymentAccess(iamClient(serviceOptions(fake.transport)), path, scope);
    const outcome = read.catch((error: unknown) => error);
    const answer = (operation: string, response: HttpResponse) => {
      const send = answers.get(operation);
      if (!send) throw new Error(`${operation} was not asked`);
      send(response);
    };
    const settled = async () => {
      const error = await outcome;
      for (let i = 0; i < 5; i++) {
        await vi.advanceTimersByTimeAsync(10_000);
        await turn();
      }
      return error;
    };
    return { fake, answer, settled };
  }

  const directions = [
    ["ListUsers", "ListRoles"],
    ["ListRoles", "ListUsers"],
  ] as const;

  it.each(directions)("%s denied: a throttled %s is not asked again", async (failing, other) => {
    const { fake, answer, settled } = listings();
    answer(other, throttled());
    await turn();
    expect(vi.getTimerCount()).toBe(1);
    answer(failing, denied());
    await turn();
    expect(vi.getTimerCount()).toBe(0);
    expect(await settled()).toMatchObject({ operation: failing, code: "AccessDenied" });
    expect(fake.operations().sort()).toEqual(["ListRoles", "ListUsers"]);
  });

  it.each(directions)("%s denied: %s, throttled only afterwards, is not asked again", async (failing, other) => {
    const { fake, answer, settled } = listings();
    answer(failing, denied());
    await turn();
    expect(fake.requests.map(({ signal }) => signal?.aborted)).toEqual([true, true]);
    answer(other, throttled());
    expect(await settled()).toMatchObject({ operation: failing, code: "AccessDenied" });
    expect(fake.operations().sort()).toEqual(["ListRoles", "ListUsers"]);
  });

  it.each(
    directions.flatMap(([failing, other]) => [[failing, other, "before"] as const, [failing, other, "after"] as const]),
  )("%s denied: %s asks for no next page when its page came just %s", async (failing, other, order) => {
    const { fake, answer, settled } = listings();
    if (order === "before") answer(other, firstPage(other));
    answer(failing, denied());
    if (order === "after") answer(other, firstPage(other));
    expect(await settled()).toMatchObject({ operation: failing, code: "AccessDenied" });
    expect(fake.operations().sort()).toEqual(["ListRoles", "ListUsers"]);
  });

  it.each(["before the proxy is reached", "before the proxy answers the CONNECT", "within the TLS handshake"])(
    "ListUsers denied: the tunnel opening for ListRoles closes at once %s",
    async (moment) => {
      const received: string[] = [];
      let accepted: Socket | undefined;
      const proxy = createServer((socket) => {
        accepted = socket.on("error", () => undefined);
        socket.on("data", (data) => received.push(data.toString("latin1")));
      });
      await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
      const dial = vi.spyOn(Socket.prototype, "connect");
      try {
        const { port } = proxy.address() as AddressInfo;
        const send = httpsTransport({ env: { HTTPS_PROXY: `http://127.0.0.1:${port}` } });
        let deny = () => undefined as unknown;
        const refused = new Promise<HttpResponse>((resolve) => {
          deny = () => resolve(denied());
        });
        const fake = new Fake((request) => (request.body.includes("Action=ListRoles") ? send(request) : refused));
        const failed = vi.fn();
        deploymentAccess(iamClient(serviceOptions(fake.transport)), path, scope).catch(failed);
        await vi.waitFor(() => expect(dial).toHaveBeenCalledOnce(), { interval: 1 });
        const established = "HTTP/1.1 200 Connection established\r\n\r\n";
        if (moment !== "before the proxy is reached") {
          await vi.waitFor(() =>
            expect(received).toEqual([expect.stringMatching(/^CONNECT iam\.amazonaws\.com:443 /)]),
          );
        }
        if (moment === "within the TLS handshake") {
          accepted?.write(established);
          await vi.waitFor(() => expect(received).toHaveLength(2));
        }
        const before = [...received];
        expect(vi.getTimerCount()).toBeGreaterThan(0);
        deny();
        await turn();
        expect(failed).toHaveBeenCalledWith(expect.objectContaining({ operation: "ListUsers", code: "AccessDenied" }));
        expect(vi.getTimerCount()).toBe(0);
        expect(dial.mock.contexts.map((socket) => (socket as Socket).destroyed)).toEqual([true]);
        if (moment === "before the proxy answers the CONNECT") accepted?.write(established);
        for (let i = 0; i < 20; i++) await turn();
        expect(received).toEqual(before);
        expect(dial).toHaveBeenCalledOnce();
        expect(fake.operations().sort()).toEqual(["ListRoles", "ListUsers"]);
      } finally {
        accepted?.destroy();
        await new Promise((resolve) => proxy.close(resolve));
      }
    },
  );
});
