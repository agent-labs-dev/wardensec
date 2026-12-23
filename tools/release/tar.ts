import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { readTar, TarError } from "../../src/release/tar.js";

// The in-repo tar writer and the OCI image reader.
export { readMaybeGzipTar, readTar, type TarEntry, TarError } from "../../src/release/tar.js";

const BLOCK = 512;

function putOctal(h: Buffer, off: number, len: number, n: number): void {
  h.write(`${n.toString(8).padStart(len - 1, "0")}\0`, off, len, "ascii");
}

/** A deterministic ustar archive of regular files: byte order, mode 0644, uid and gid 0, every time `mtime`. */
export function writeTar(files: readonly { path: string; data: Buffer }[], mtime: number): Buffer {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const parts: Buffer[] = [];
  let prev: string | null = null;
  for (const f of sorted) {
    if (f.path === prev) throw new TarError(`${f.path}: twice`);
    prev = f.path;
    const raw = Buffer.from(f.path, "utf8");
    let name = f.path;
    let prefix = "";
    if (raw.length > 100) {
      const cut = f.path.lastIndexOf("/", 155);
      if (cut <= 0 || Buffer.byteLength(f.path.slice(cut + 1)) > 100) throw new TarError(`${f.path}: name too long`);
      prefix = f.path.slice(0, cut);
      name = f.path.slice(cut + 1);
    }
    const h = Buffer.alloc(BLOCK);
    h.write(name, 0, 100, "utf8");
    putOctal(h, 100, 8, 0o644);
    putOctal(h, 108, 8, 0);
    putOctal(h, 116, 8, 0);
    putOctal(h, 124, 12, f.data.length);
    putOctal(h, 136, 12, mtime);
    h.fill(0x20, 148, 156);
    h.write("0", 156, 1, "ascii");
    h.write("ustar\0", 257, 6, "ascii");
    h.write("00", 263, 2, "ascii");
    h.write(prefix, 345, 155, "utf8");
    let sum = 0;
    for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
    parts.push(h, f.data, Buffer.alloc((BLOCK - (f.data.length % BLOCK)) % BLOCK));
  }
  parts.push(Buffer.alloc(BLOCK * 2));
  return Buffer.concat(parts);
}

/** gzip with no name, time 0 and a fixed operating-system byte, so the bytes do not depend on the host. */
export function gzipFixed(bytes: Buffer): Buffer {
  const gz = gzipSync(bytes, { level: 9 });
  gz.writeUInt32LE(0, 4);
  gz[9] = 0xff;
  return gz;
}

// ---- OCI layouts (single-platform `.oci.tar`) ----------------------------------------

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

export type Descriptor = { mediaType: string; digest: string; size: number };
export type OciImage = {
  manifest: Descriptor;
  config: Descriptor;
  layers: Descriptor[];
  blob: (d: Descriptor) => Buffer;
};

function descriptor(v: unknown, what: string): Descriptor {
  const d = v as Partial<Descriptor> | null;
  if (
    d === null ||
    typeof d !== "object" ||
    typeof d.mediaType !== "string" ||
    typeof d.digest !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(d.digest) ||
    !Number.isSafeInteger(d.size)
  ) {
    throw new TarError(`${what}: not a sha256 descriptor`);
  }
  return { mediaType: d.mediaType, digest: d.digest, size: d.size as number };
}

/** Read a single-platform OCI layout tar. Every blob it returns has been checked against its digest and size. */
export function readOciImage(tarBytes: Buffer): OciImage {
  const files = new Map<string, Buffer>();
  for (const e of readTar(tarBytes)) if (e.type === "file") files.set(e.path, e.data);
  const blob = (d: Descriptor): Buffer => {
    const b = files.get(`blobs/sha256/${d.digest.slice("sha256:".length)}`);
    if (b === undefined) throw new TarError(`${d.digest}: blob missing`);
    if (`sha256:${sha256(b)}` !== d.digest || b.length !== d.size) throw new TarError(`${d.digest}: blob altered`);
    return b;
  };
  const index = files.get("index.json");
  if (index === undefined) throw new TarError("index.json missing");
  const manifests = (JSON.parse(index.toString("utf8")) as { manifests?: unknown[] }).manifests ?? [];
  if (manifests.length !== 1) throw new TarError("a single-platform layout names exactly one manifest");
  const manifest = descriptor(manifests[0], "index.json manifest");
  const m = JSON.parse(blob(manifest).toString("utf8")) as { config?: unknown; layers?: unknown[] };
  const config = descriptor(m.config, "manifest config");
  const layers = (m.layers ?? []).map((l, k) => descriptor(l, `layer ${k}`));
  return { manifest: { ...manifest }, config, layers, blob };
}
