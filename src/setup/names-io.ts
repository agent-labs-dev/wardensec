import { mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { writeNewReceipt } from "./write-new-receipt.js";

export interface NamesIo {
  mkdir(dir: string): void;
  write(file: string, text: string): void;
  writeNew?(file: string, text: string): void;
  unlink?(file: string): void;
  rename(from: string, to: string): void;
  read(file: string): string | null;
  dirs(dir: string): string[];
}

export const nodeNamesIo = (): NamesIo => ({
  mkdir: (dir) => void mkdirSync(dir, { recursive: true, mode: 0o700 }),
  write: (file, text) => writeFileSync(file, text, { encoding: "utf8", mode: 0o600 }),
  writeNew: writeNewReceipt,
  unlink: unlinkSync,
  rename: (from, to) => renameSync(from, to),
  read: (file) => {
    try {
      return readFileSync(file, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
  },
  dirs: (dir) => {
    try {
      return readdirSync(dir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  },
});
