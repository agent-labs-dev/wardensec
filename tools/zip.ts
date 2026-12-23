import { crc32, deflateRawSync, inflateRawSync } from "node:zlib";

// The deterministic zip writer and reader, split out of tools/build-lambda.ts so that reading an archive costs nothing
// but node:zlib.

export class ZipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipError";
  }
}

export interface ZipFile {
  name: string;
  data: Buffer;
}

// 1980-01-01 00:00:00, the earliest a zip can name: nothing in the archive carries the hour it was built.
const DOS_DATE = 0x0021;
const DOS_TIME = 0x0000;
// -rw-r--r-- made by a Unix zip 3.0, so the runtime can read every file.
const VERSION_MADE_BY = 0x031e;
const VERSION_NEEDED = 20;
const UTF8_FLAG = 0x0800;
const DEFLATED = 8;
const EXTERNAL_ATTRS = (0o100644 << 16) >>> 0;

export function zip(files: readonly ZipFile[]): Buffer {
  const entries = [...files].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const names = new Set(entries.map((f) => f.name));
  if (names.size !== entries.length) throw new ZipError("a zip cannot hold one name twice");
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const file of entries) {
    const name = Buffer.from(file.name, "utf8");
    const deflated = deflateRawSync(file.data, { level: 9 });
    const sum = crc32(file.data) >>> 0;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(VERSION_NEEDED, 4);
    header.writeUInt16LE(UTF8_FLAG, 6);
    header.writeUInt16LE(DEFLATED, 8);
    header.writeUInt16LE(DOS_TIME, 10);
    header.writeUInt16LE(DOS_DATE, 12);
    header.writeUInt32LE(sum, 14);
    header.writeUInt32LE(deflated.length, 18);
    header.writeUInt32LE(file.data.length, 22);
    header.writeUInt16LE(name.length, 26);
    header.writeUInt16LE(0, 28);
    local.push(header, name, deflated);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(VERSION_MADE_BY, 4);
    entry.writeUInt16LE(VERSION_NEEDED, 6);
    entry.writeUInt16LE(UTF8_FLAG, 8);
    entry.writeUInt16LE(DEFLATED, 10);
    entry.writeUInt16LE(DOS_TIME, 12);
    entry.writeUInt16LE(DOS_DATE, 14);
    entry.writeUInt32LE(sum, 16);
    entry.writeUInt32LE(deflated.length, 20);
    entry.writeUInt32LE(file.data.length, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(EXTERNAL_ATTRS, 38);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, name);
    offset += header.length + name.length + deflated.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}

// The names a zip holds, read from its central directory (the index the runtime reads too).
export function zipNames(archive: Buffer): string[] {
  const out: string[] = [];
  const end = archive.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (end < 0) throw new ZipError("not a zip: no end-of-central-directory record");
  let at = archive.readUInt32LE(end + 16);
  const count = archive.readUInt16LE(end + 10);
  for (let i = 0; i < count; i++) {
    if (archive.readUInt32LE(at) !== 0x02014b50) throw new ZipError("not a zip: the central directory is broken");
    const nameLength = archive.readUInt16LE(at + 28);
    const extra = archive.readUInt16LE(at + 30);
    const comment = archive.readUInt16LE(at + 32);
    out.push(archive.subarray(at + 46, at + 46 + nameLength).toString("utf8"));
    at += 46 + nameLength + extra + comment;
  }
  return out;
}

export function zipEntry(archive: Buffer, name: string): Buffer {
  const end = archive.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (end < 0) throw new ZipError("not a zip: no end-of-central-directory record");
  let at = archive.readUInt32LE(end + 16);
  const count = archive.readUInt16LE(end + 10);
  for (let i = 0; i < count; i++) {
    const nameLength = archive.readUInt16LE(at + 28);
    const extra = archive.readUInt16LE(at + 30);
    const comment = archive.readUInt16LE(at + 32);
    const entryName = archive.subarray(at + 46, at + 46 + nameLength).toString("utf8");
    if (entryName === name) {
      const local = archive.readUInt32LE(at + 42);
      const method = archive.readUInt16LE(at + 10);
      const compressed = archive.readUInt32LE(at + 20);
      const start = local + 30 + archive.readUInt16LE(local + 26) + archive.readUInt16LE(local + 28);
      const body = archive.subarray(start, start + compressed);
      // Stored entries are what the trust-path zips hold (tools/release/zip.ts); deflated ones are this file's own.
      if (method === 0) return Buffer.from(body);
      if (method === 8) return inflateRawSync(body);
      throw new ZipError(`${name} uses compression method ${method}`);
    }
    at += 46 + nameLength + extra + comment;
  }
  throw new ZipError(`${name} is not in this zip`);
}
