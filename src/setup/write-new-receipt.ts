import { closeSync, constants, openSync, writeFileSync } from "node:fs";

export function writeNewReceipt(file: string, text: string): void {
  const fd = openSync(
    file,
    constants.O_SYNC | constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    writeFileSync(fd, text, "utf8");
  } finally {
    closeSync(fd);
  }
}
