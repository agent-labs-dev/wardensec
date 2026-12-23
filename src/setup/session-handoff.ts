// Private messages between the verified setup image and the launcher. AWS profiles and STS stay on the host.
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { writeStop } from "../cli/stop-format.js";
import { ExitCode } from "../model/exit.js";
import { shortCommand } from "../release/command.js";
import { UNATTENDED_MFA_LINE } from "./entry.js";
import { goSessionStage, parseGoSessionReceipt, validGoRunId } from "./go-output.js";
import { raiseSetupRefusal } from "./refusal.js";
import { mfaAgeLine } from "./session-budget.js";

const HASH = /^[0-9a-f]{64}$/;
const USER = /^arn:aws[a-z-]*:iam::[0-9]{12}:user\/[!-~]+$/;
const ROLE = /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/[!-~]+$/;
const PRIVATE = { mode: 0o600, flag: "wx" } as const;

export interface SessionChannel {
  dir: string;
  credentials: string;
  region: string;
  run: string;
  expiry: string;
  proof: string;
  now(): number;
  exchange: string;
  error(text: string): void;
  askCode?(question: string): Promise<string>;
}
function file(path: string, max: number): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max) throw new Error("invalid session file");
    const text = readFileSync(fd, "utf8");
    if (Buffer.byteLength(text) > max) throw new Error("oversize session file");
    return text;
  } finally {
    closeSync(fd);
  }
}
function put(path: string, text: string) {
  const tmp = `${path}.${randomBytes(12).toString("hex")}`;
  try {
    writeFileSync(tmp, text, PRIVATE);
    renameSync(tmp, path);
  } finally {
    rmSync(tmp, { force: true });
  }
}
async function issue(c: SessionChannel, run: string, actor: string, requested: string, at: string, span: string) {
  const path = join(c.dir, `go-${run}.sha`);
  const lock = `${path}.consume`;
  mkdirSync(lock, { mode: 0o700 });
  try {
    const r = parseGoSessionReceipt(file(path, 100));
    if (
      !r ||
      (r.expiry !== 0 && r.expiry <= c.now()) ||
      (at !== "" && !/^[1-9][0-9]{9}$/.test(at)) ||
      (requested !== "" && r.sha !== requested) ||
      (r.seconds === 0 ? !ROLE.test(actor) : !USER.test(actor)) ||
      (r.seconds > 0 && r.mfa === "none" && !at) ||
      (at !== "" && r.mfa !== "none" && r.mfa !== "renew") ||
      (span !== "" && Number(span) !== r.seconds)
    )
      throw new Error("invalid receipt");
    // A preflight code whose window ran out while the plan was read is replaced just in time, never refused.
    const spent = at !== "" && r.mfa === "none" && !active(binding(c, actor, r.sha, at, String(r.seconds)), c.now());
    const mfa = spent ? "renew" : r.mfa;
    if (spent)
      c.error(`${mfaAgeLine(Number(at) * 1000, r.seconds, c.now())} Enter a fresh code to start the approved plan.\n`);
    rmSync(join(c.exchange, "ticket"), { force: true });
    rmSync(join(c.exchange, "sts.json"), { force: true });
    put(path, `${r.sha} ${r.seconds} ${r.expiry} v=1 mfa=none\n`);
    let code: string | undefined = mfa;
    if (mfa === "renew") {
      let malformed = false;
      for (let attempt = 0; attempt < 3; attempt++) {
        code = await c
          .askCode?.("Enter the six-digit AWS MFA code for the approved plan (input is hidden): ")
          .catch(() => undefined);
        if (!code || (attempt === 2 && !/^[0-9]{6}$/.test(code))) {
          const format = malformed || Boolean(code);
          return writeStop(c.error, {
            code: format
              ? raiseSetupRefusal("INSTALLER_MFA_CODE_FORMAT", "APPROVED")
              : raiseSetupRefusal("INSTALLER_MFA_CODE_MISSING", "APPROVED"),
            cause: format ? "An MFA code is six digits." : "No MFA code was given.",
            detail: [format ? "Enter a fresh code in the terminal." : UNATTENDED_MFA_LINE],
            next: shortCommand("setup", "go", ["--plan-sha", r.sha]),
          });
        }
        if (/^[0-9]{6}$/.test(code)) break;
        malformed = true;
        c.error("An MFA code is six digits. Try again.\n");
      }
    }
    if (code !== "none") put(join(c.exchange, "sts.json"), JSON.stringify({ TokenCode: code }));
    const hold = r.seconds > 0 && (mfa === "renew" || !span);
    put(join(c.exchange, "ticket"), `${r.sha} ${r.seconds} ${hold ? "hold" : "skip"}\n`);
    return ExitCode.OK;
  } finally {
    rmSync(lock, { recursive: true, force: true });
  }
}
interface Binding {
  actor: string;
  region: string;
  plan: string;
  at: number;
  span: number;
}
function binding(c: SessionChannel, actor: string, plan: string, at: string, span: string): Binding {
  if (
    !USER.test(actor) ||
    !HASH.test(plan) ||
    !/^[1-9][0-9]{9}$/.test(at) ||
    !/^[1-9][0-9]{2,3}$/.test(span) ||
    Number(span) < 900 ||
    Number(span) > 3600
  )
    throw new Error("invalid binding");
  return { actor, region: c.region, plan, at: Number(at), span: Number(span) };
}
function active(b: Binding, now: number) {
  return now >= b.at * 1000 && now < (b.at + b.span) * 1000;
}
function generations(dir: string) {
  return readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^lease-[A-Za-z0-9]{6}$/.test(d.name))
    .map((d) => join(dir, d.name));
}
function readBinding(path: string, c: SessionChannel, actor: string, plan: string): Binding | null {
  try {
    const b = JSON.parse(file(join(path, "binding"), 2048));
    if (b.region !== c.region || b.actor !== actor || b.plan !== plan) return null;
    return binding(c, actor, plan, String(b.at), String(b.span));
  } catch {
    return null;
  }
}
// Keep the temporary source in process memory. Only an active restore gets a short-lived, private response.
async function hold(c: SessionChannel, run: string, b: Binding) {
  const ini = file(c.credentials, 16384);
  const fields =
    /^\[warden-session\]\naws_access_key_id = ([A-Z0-9]{16,128})\naws_secret_access_key = ([A-Za-z0-9/+=]{16,128})\naws_session_token = ([A-Za-z0-9/+=]{16,8192})\n$/.exec(
      ini,
    );
  const expires = Date.parse(c.expiry);
  if (
    !fields ||
    !Number.isFinite(expires) ||
    expires <= c.now() ||
    !active(b, c.now()) ||
    createHash("sha256")
      .update(fields[1] as string)
      .digest("hex") !== c.proof
  )
    throw new Error("invalid MFA source");
  const end = Math.min(expires, (b.at + b.span) * 1000);
  const lease = mkdtempSync(join(c.dir, "lease-"));
  try {
    put(join(lease, "binding"), JSON.stringify(b));
    put(join(c.dir, `using-${run}`), basename(lease));
    while (c.now() < end) {
      const pending = readdirSync(lease, { withFileTypes: true });
      if (pending.some((f) => f.name === "finished")) return;
      for (const request of pending) {
        if (!request.isDirectory() || !/^request-[0-9a-f]{24}$/.test(request.name)) continue;
        const dir = join(lease, request.name);
        const reply = join(dir, "reply");
        const sent = lstatSync(reply, { throwIfNoEntry: false });
        if (sent) {
          if (Date.now() - sent.mtimeMs > 5000) rmSync(dir, { recursive: true, force: true });
          continue;
        }
        if (
          !lstatSync(join(dir, "ask"), { throwIfNoEntry: false }) ||
          file(join(dir, "ask"), 2048) !== JSON.stringify(b)
        )
          continue;
        if (c.now() >= end) break;
        try {
          put(
            reply,
            `${b.at} ${b.span} ${c.proof}\n${fields.slice(1).join("\t")}\t${new Date(expires).toISOString()}\n`,
          );
        } catch (e) {
          if (lstatSync(dir, { throwIfNoEntry: false })) throw e;
        }
      }
      await delay(Math.min(250, Math.max(0, end - c.now())));
    }
  } finally {
    rmSync(lease, { recursive: true, force: true });
    for (const name of readdirSync(c.dir)) {
      if (!name.startsWith("using-") || !validGoRunId(name.slice(6))) continue;
      try {
        if (file(join(c.dir, name), 64) === basename(lease)) rmSync(join(c.dir, name), { force: true });
      } catch {
        /* Another command finished. */
      }
    }
  }
}
async function restore(c: SessionChannel, run: string, actor: string, plan: string) {
  rmSync(join(c.exchange, "restored"), { force: true });
  for (const path of generations(c.dir)) {
    const b = readBinding(path, c, actor, plan);
    if (!b) continue;
    if (c.now() >= (b.at + b.span) * 1000) {
      rmSync(path, { recursive: true, force: true });
      continue;
    }
    if (!active(b, c.now())) continue;
    const request = join(path, `request-${randomBytes(12).toString("hex")}`);
    mkdirSync(request, { mode: 0o700 });
    put(join(request, "ask"), JSON.stringify(b));
    try {
      for (let n = 0; n < 40 && active(b, c.now()); n++) {
        if (lstatSync(join(request, "reply"), { throwIfNoEntry: false })) {
          const reply = file(join(request, "reply"), 16384);
          const split = reply.indexOf("\n");
          const header = reply.slice(0, split).split(" ");
          const fields = reply
            .slice(split + 1)
            .trimEnd()
            .split("\t");
          const expiry = Date.parse(fields[3] ?? "");
          if (
            header.length !== 3 ||
            header[0] !== String(b.at) ||
            header[1] !== String(b.span) ||
            header[2] !==
              createHash("sha256")
                .update(fields[0] ?? "")
                .digest("hex") ||
            fields.length !== 4 ||
            !Number.isFinite(expiry) ||
            c.now() >= expiry ||
            !active(b, c.now())
          )
            throw new Error("invalid or expired session reply");
          put(join(c.dir, `using-${run}`), basename(path));
          put(join(c.exchange, "restored"), reply);
          return;
        }
        await delay(125);
      }
      if (active(b, c.now())) throw new Error("unresponsive holder");
    } finally {
      rmSync(request, { recursive: true, force: true });
    }
  }
}
export async function sessionHandoff(args: readonly string[], c: SessionChannel): Promise<number> {
  const [op, actor = "", plan = "", at = "", span = ""] = args;
  const stage = goSessionStage(c.run);
  try {
    if (!stage || !c.region || args.length !== 5 || stage.planning !== (op === "receipt" || op === "restore"))
      throw new Error("invalid context");
    const run = stage.run;
    if (op === "receipt") return await issue(c, run, actor, plan, at, span);
    else {
      const root = lstatSync(c.dir);
      if (!root.isDirectory() || (root.mode & 0o077) !== 0 || !HASH.test(plan) || !USER.test(actor))
        throw new Error("invalid session key");
      const ref = join(c.dir, `using-${run}`);
      if (
        (op === "hold" || op === "ready" || op === "finish") &&
        stage.deadlineMs !== (Number(at) + Number(span)) * 1000
      )
        throw new Error("wrong deadline");
      if (op === "restore") await restore(c, run, actor, plan);
      else if (op === "hold") await hold(c, run, binding(c, actor, plan, at, span));
      else if (op === "ready" || op === "finish") {
        for (let i = 0; i < 100; i++) {
          if (lstatSync(ref, { throwIfNoEntry: false })) {
            const name = file(ref, 64);
            if (!/^lease-[A-Za-z0-9]{6}$/.test(name)) throw new Error("invalid holder");
            const dir = join(c.dir, name);
            const b = readBinding(dir, c, actor, plan);
            if (op === "finish") {
              if (b) put(join(dir, "finished"), "");
              rmSync(ref, { force: true });
              return 0;
            }
            if (b && b.at === Number(at) && b.span === Number(span) && active(b, c.now())) return 0;
          }
          if (op === "finish") return 0;
          await delay(100);
        }
        throw new Error("holder missing");
      } else throw new Error("unknown session operation");
    }
    return 0;
  } catch {
    c.error(
      op === "receipt"
        ? "The approved plan's session receipt is invalid.\n"
        : "The approved setup session could not be used.\n",
    );
    return 1;
  }
}
