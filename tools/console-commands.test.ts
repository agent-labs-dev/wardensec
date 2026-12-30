import { existsSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { markdownHtml } from "../src/console/pages/runbook.js";
import { runbookMarkdown } from "../src/console/words/runbook-hosting.js";
import { buildRunbooks, ROOT } from "./build-runbooks.js";
import { spawnExec } from "./release/build.js";

it("parses the literal copy text from every runbook without executing any instruction", () => {
  const seen = new Set<string>();
  for (const page of buildRunbooks(join(ROOT, "runbooks")).pages) {
    for (const hosting of ["eks", "ecs"] as const) {
      const html = markdownHtml(runbookMarkdown(page.markdown, hosting) ?? "", () => true);
      for (const match of html.matchAll(/<code class="mono">([^<]+)<\/code> <button type="button" data-copy>/g)) {
        const cmd = (match[1] ?? "")
          .replaceAll("&quot;", '"')
          .replaceAll("&#39;", "'")
          .replaceAll("&lt;", "<")
          .replaceAll("&gt;", ">")
          .replaceAll("&amp;", "&");
        if (seen.has(cmd)) continue;
        seen.add(cmd);
        expect(cmd, page.id).not.toMatch(/<[^<>\n]+>/);
        expect(
          () => spawnExec("bash", ["--noprofile", "--norc", "-n"], {}, { cwd: ROOT, capture: true, input: cmd }),
          `${page.id} ${cmd}`,
        ).not.toThrow();
      }
    }
  }
  expect(seen.size).toBeGreaterThan(250);
});

const books = buildRunbooks(join(ROOT, "runbooks")).pages;
const shells = ["bash", ...(existsSync("/usr/bin/zsh") || existsSync("/bin/zsh") ? ["zsh"] : [])];
function blocks(markdown: string) {
  return Array.from(
    markdownHtml(markdown, () => true).matchAll(
      /<span class="terminal-command">([\s\S]*?)<code class="mono">([^<]+)<\/code> <button type="button" data-copy>/g,
    ),
    (m) => ({
      note: m[1] ?? "",
      cmd: (m[2] ?? "").replaceAll("&quot;", '"').replaceAll("&#39;", "'").replaceAll("&amp;", "&"),
    }),
  );
}
it.each(["eks", "ecs"] as const)(
  "separates named inputs and keeps real read jobs and stdout downloads safe on %s",
  (hosting) => {
    const reads: string[] = [];
    const checked = new Set<string>();
    for (const page of books) {
      for (const { cmd, note } of blocks(runbookMarkdown(page.markdown, hosting) ?? "")) {
        if (
          /^aws (?:iam generate-service-last-accessed-details|cloudformation detect-stack-drift|s3 cp .* - \| jq)/.test(
            cmd,
          )
        ) {
          expect(note, page.id).not.toContain("Danger.");
          expect(note, page.id).toContain("read access");
          reads.push(page.id);
        }
        const flags = new Map<string, string>();
        for (const m of cmd.matchAll(/(--[\w-]+)[ =](?:\$\(printf '%s' )?(?:[^ \n]*?)\$\{(WARDEN_\w+):/g)) {
          const flag = m[1] ?? "",
            name = m[2] ?? "";
          if (flags.has(name)) expect(flags.get(name), cmd).toBe(flag);
          flags.set(name, flag);
          checked.add(flag);
        }
      }
    }
    expect([...checked]).toEqual(
      expect.arrayContaining(["--start-time", "--end-time", "--detector-id", "--finding-ids"]),
    );
    expect(reads.sort()).toEqual(["R-05", "R-08", "R-console-edge", "R-console-edge", "R-obs-notify"]);
  },
);

it.each(shells)("passes every list input from the books as distinct values in %s", (shell) => {
  const seen = new Set<string>();
  for (const page of books) {
    const rendered = blocks(page.markdown);
    for (const [, flag, prefix] of page.markdown.matchAll(
      /(--[\w-]+-(?:ids|arns|names|list)|--filters) (Name=[\w.-]+,Values=)?<[^>]+>/g,
    )) {
      if (!flag) throw new Error("missing flag");
      const marker = flag + " " + (prefix ?? "");
      for (const { cmd } of rendered.filter(
        (b) => b.cmd.includes(marker) && b.cmd.split(marker)[1]?.includes("WARDEN_"),
      )) {
        const arg = cmd
          .split(marker)[1]
          ?.match(/^(\$\(printf '%s' "\$\{(WARDEN_\w+):\?Set \2\}"(?: \| tr -s '\[:space:\]' ',')?\))/);
        expect(arg, cmd).not.toBeNull();
        if (!arg?.[2]) throw new Error("missing input");
        const key = arg[2];
        const guard = '(: "${' + key + ":?Set " + key + '}" && set -o noglob && ';
        expect(cmd).toMatch(/^\(: .* && set -o noglob && aws .*\\?\)$/s);
        expect(cmd).toContain(guard);
        // Only expand the checked argument, never run an instruction.
        const run = (value: string) =>
          spawnExec(
            shell,
            shell === "bash" ? ["--noprofile", "--norc"] : ["-f"],
            { [key]: value },
            { cwd: ROOT, capture: true, input: guard + "printf '%s\\n' " + (prefix ?? "") + arg[1] + ")" },
          );
        expect(run("one two"), cmd).toBe(prefix ? prefix + "one,two\n" : "one\ntwo\n");
        expect(() => run("")).toThrow();
        seen.add(flag);
      }
    }
  }
  expect([...seen]).toEqual(
    expect.arrayContaining([
      "--resource-arns",
      "--vpc-endpoint-ids",
      "--group-ids",
      "--route-table-ids",
      "--filters",
      "--finding-ids",
      "--volume-ids",
      "--instance-ids",
    ]),
  );
});

// Independent of the display classifier. Identify operations in the finished
// copy text, including scripts and the argument guards around list options.
function bookAccess(cmd: string) {
  const calls = Array.from(cmd.matchAll(/(?:^|[\s({;])aws\s+([a-z0-9-]+)\s+([a-z0-9-]+)/gm));
  const kube = Array.from(cmd.matchAll(/(?:^|\s)kubectl\s+(?:-n\s+(?:"[^"]+"|\S+)\s+)?([a-z-]+)(?:\s+([a-z-]+))?/gm));
  if (calls.length + kube.length) {
    const writes =
      calls.some(([, service, verb]) => {
        if (verb === "cp") return !/s3 cp "[^"]+" - \| jq /.test(cmd);
        const family = verb?.split("-")[0] ?? "";
        if (
          ["describe", "list", "get", "head", "lookup", "filter", "wait", "tail", "simulate", "detect", "ls"].includes(
            family,
          )
        )
          return false;
        if (service === "iam" && verb === "generate-service-last-accessed-details") return false;
        expect(
          [
            "delete",
            "put",
            "create",
            "admin",
            "cancel",
            "enable",
            "update",
            "set",
            "rb",
            "execute",
            "detach",
            "start",
            "modify",
            "disassociate",
          ],
          cmd,
        ).toContain(family);
        return true;
      }) ||
      kube.some(([, op, sub]) => {
        if (op === "config") return sub !== "current-context";
        expect(["logs", "get", "describe", "rollout", "create", "annotate", "delete"], cmd).toContain(op);
        return op === "rollout" ? sub !== "status" : !["logs", "get", "describe"].includes(op ?? "");
      });
    return { danger: writes || cmd.includes("# WRITES"), needsIdentity: true };
  }
  // The CLI has its own per-operation approval and stop warnings.
  if (cmd.startsWith("warden "))
    return {
      danger: /^warden (?:edge (?:stop|remove)|uninstall|door reissue .*--reset-used)/.test(cmd),
      needsIdentity: false,
    };
  expect(cmd).toMatch(/^(?:chronyc|dig|npm run (?:check:names|capabilities)|sha256sum) /);
  return { danger: false, needsIdentity: false };
}
it("checks access for every copied command in both complete hosting books", () => {
  const failures: string[] = [];
  let count = 0;
  for (const hosting of ["eks", "ecs"] as const)
    for (const page of books) {
      const markdown = runbookMarkdown(page.markdown, hosting) ?? "";
      const all = blocks(markdown);
      expect(all.length, page.id).toBe(markdownHtml(markdown, () => true).split("data-copy>").length - 1);
      for (const { cmd, note } of all) {
        count++;
        const expected = bookAccess(cmd);
        if (
          note.includes("Danger.") !== expected.danger ||
          (expected.needsIdentity && !(expected.danger ? /administrator/ : /read access/).test(note))
        )
          failures.push(`${hosting} ${page.id} ${cmd.slice(0, 90)}`);
      }
    }
  expect(count).toBeGreaterThanOrEqual(780);
  expect(failures).toEqual([]);
});
it("uses the same email argument for the account name and verified email", () => {
  const page = books.find((b) => b.id === "R-console-edge");
  const create = blocks(page?.markdown ?? "").find((b) => b.cmd.includes("admin-create-user"));
  expect(create?.cmd).toContain('--username "${WARDEN_EMAIL:?Set WARDEN_EMAIL}"');
  expect(create?.cmd).toContain('Name=email,Value="$WARDEN_EMAIL"');
  expect(create?.cmd).not.toContain("WARDEN_EMAIL_USER_ATTRIBUTES");
});
