import { randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { WindowWrite } from "./deploy-window.js";

interface JournalFiles {
  mkdir(dir: string): void;
  writeNew?(file: string, text: string): void;
}
export function localWindowWrites(directory: string, account: string, partition: string, files?: JournalFiles) {
  if (!/^\d{12}$/.test(account) || !/^aws(?:-[a-z]+)*$/.test(partition))
    throw new Error("Invalid window journal identity.");
  const dir = join(directory, `deploy-window-writes-${partition}-${account}`);
  return (leaseKey: string, event: WindowWrite): void => {
    const id = /^wardensec:window:(?:gate|retire|admin):([0-9a-f]{16})$/.exec(leaseKey)?.[1];
    if (!id) throw new Error("Invalid deploy-window journal key.");
    if (files) {
      if (!files.writeNew) throw new Error("The local deployment journal does not support durable creation.");
      const sessionDir = join(dir, id);
      files.mkdir(sessionDir);
      files.writeNew(join(sessionDir, `${event.at}-${randomUUID()}`), JSON.stringify(event));
      return;
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // The launcher enables Node permissions, which disable fsyncSync even for an allowed file.
    // O_SYNC completes the append durably before its IAM request can be sent.
    const fd = openSync(
      join(dir, id),
      constants.O_SYNC |
        constants.O_APPEND |
        constants.O_CREAT |
        constants.O_WRONLY |
        constants.O_NOFOLLOW |
        constants.O_NONBLOCK,
      0o600,
    );
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.mode & 0o077) throw new Error("The window journal is not a private file.");
      writeFileSync(fd, JSON.stringify(event) + "\n");
    } finally {
      closeSync(fd);
    }
  };
}
