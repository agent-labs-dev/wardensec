import { gunzipSync } from "node:zlib";

// The in-repo tar reader (moved here from tools/release/tar.ts, so the gate reads a release's chart archive with the
// same code the release build checks it with), over node:zlib and nothing else, so the files a release is checked
// against are read by code in this repository rather than by a tool on the build host.

export class TarError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TarError";
  }
}

export type TarEntry = { path: string; type: "file" | "dir" | "symlink" | "hardlink"; data: Buffer; link: string };

const BLOCK = 512;

function field(h: Buffer, off: number, len: number): string {
  const s = h.subarray(off, off + len);
  const z = s.indexOf(0);
  return s.subarray(0, z === -1 ? len : z).toString("utf8");
}

function octal(h: Buffer, off: number, len: number, what: string): number {
  if ((h[off] as number) & 0x80) throw new TarError(`${what}: base-256 numbers are not read`);
  const s = field(h, off, len).trim();
  if (s === "") return 0;
  if (!/^[0-7]+$/.test(s)) throw new TarError(`${what}: not an octal number`);
  return Number.parseInt(s, 8);
}

function checksumOk(h: Buffer): boolean {
  let sum = 0;
  for (let k = 0; k < BLOCK; k++) sum += k >= 148 && k < 156 ? 0x20 : (h[k] as number);
  return octal(h, 148, 8, "checksum") === sum;
}

function paxRecords(data: Buffer): Map<string, string> {
  const out = new Map<string, string>();
  let at = 0;
  while (at < data.length) {
    const sp = data.indexOf(0x20, at);
    if (sp === -1) throw new TarError("pax: malformed record");
    const len = Number(data.subarray(at, sp).toString("ascii"));
    if (!Number.isSafeInteger(len) || len <= sp - at + 1 || at + len > data.length)
      throw new TarError("pax: bad length");
    const rec = data.subarray(sp + 1, at + len - 1).toString("utf8");
    const eq = rec.indexOf("=");
    if (eq === -1) throw new TarError("pax: record without =");
    out.set(rec.slice(0, eq), rec.slice(eq + 1));
    at += len;
  }
  return out;
}

/** Every entry of an uncompressed tar archive, in archive order. */
export function readTar(bytes: Buffer, options: { view?: boolean } = {}): TarEntry[] {
  const out: TarEntry[] = [];
  let at = 0;
  let pax = new Map<string, string>();
  let longName: string | null = null;
  let longLink: string | null = null;
  for (;;) {
    if (at + BLOCK > bytes.length) throw new TarError("truncated archive (no end blocks)");
    const h = bytes.subarray(at, at + BLOCK);
    if (h.every((b) => b === 0)) return out;
    if (!checksumOk(h)) throw new TarError(`header checksum mismatch at offset ${at}`);
    const flag = String.fromCharCode(h[156] as number);
    const size = pax.has("size") ? Number(pax.get("size")) : octal(h, 124, 12, "size");
    if (!Number.isSafeInteger(size) || size < 0) throw new TarError("bad size");
    const start = at + BLOCK;
    if (start + size > bytes.length) throw new TarError("truncated entry");
    const contents = bytes.subarray(start, start + size);
    const data = options.view ? contents : Buffer.from(contents);
    at = start + Math.ceil(size / BLOCK) * BLOCK;
    if (flag === "x") {
      pax = paxRecords(data);
      continue;
    }
    if (flag === "g") continue; // global pax headers carry no per-file fact we read
    if (flag === "L" || flag === "K") {
      const s = data.toString("utf8").replace(/\0+$/, "");
      if (flag === "L") longName = s;
      else longLink = s;
      continue;
    }
    const prefix = field(h, 345, 155);
    const name = pax.get("path") ?? longName ?? (prefix === "" ? field(h, 0, 100) : `${prefix}/${field(h, 0, 100)}`);
    const link = pax.get("linkpath") ?? longLink ?? field(h, 157, 100);
    pax = new Map();
    longName = null;
    longLink = null;
    const type =
      flag === "0" || flag === "\0" || flag === "7"
        ? "file"
        : flag === "5"
          ? "dir"
          : flag === "2"
            ? "symlink"
            : flag === "1"
              ? "hardlink"
              : null;
    if (type === null) throw new TarError(`${name}: entry type ${JSON.stringify(flag)} is not read`);
    out.push({ path: name.replace(/^\.\//, ""), type, data, link });
  }
}

/** A tar that may be gzip-compressed (by its magic). Zstandard and anything else is refused. */
export function readMaybeGzipTar(bytes: Buffer): TarEntry[] {
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) return readTar(gunzipSync(bytes));
  if (bytes[0] === 0x28 && bytes[1] === 0xb5 && bytes[2] === 0x2f && bytes[3] === 0xfd) {
    throw new TarError("zstd layers are not read");
  }
  return readTar(bytes);
}
