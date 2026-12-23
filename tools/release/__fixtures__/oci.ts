import { createHash } from "node:crypto";
import { gzipFixed, writeTar } from "../tar.js";

// Test helper: a single-platform OCI layout tar whose layers hold the given files, as BuildKit's `type=oci,tar=true`
// output lays one out (oci-layout, index.json naming one image manifest, blobs by sha256).

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

type LayerEntry = { path: string; data: Buffer } | { path: string; link: string };

function layerTar(entries: readonly LayerEntry[]): Buffer {
  const regular = writeTar(
    entries.filter((entry) => "data" in entry),
    1,
  );
  const links = entries
    .filter((entry) => "link" in entry)
    .map(({ path, link }) => {
      const header = writeTar([{ path, data: Buffer.alloc(0) }], 1).subarray(0, 512);
      header.write("2", 156, 1, "ascii");
      header.write(link, 157, 100, "utf8");
      header.fill(0x20, 148, 156);
      const sum = header.reduce((total, byte) => total + byte, 0);
      header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
      return header;
    });
  return Buffer.concat([regular.subarray(0, -1024), ...links, regular.subarray(-1024)]);
}

export function ociTar(
  layers: readonly (readonly LayerEntry[])[],
  arch = "amd64",
  history?: { created_by: string; empty_layer?: boolean }[],
): Buffer {
  const blobs: { path: string; data: Buffer }[] = [];
  const add = (data: Buffer, mediaType: string) => {
    // Equal layers share one blob, as in a layout BuildKit writes.
    if (!blobs.some((b) => b.path === `blobs/sha256/${sha(data)}`))
      blobs.push({ path: `blobs/sha256/${sha(data)}`, data });
    return { mediaType, digest: `sha256:${sha(data)}`, size: data.length };
  };
  const layerDescs = layers.map((files) =>
    add(gzipFixed(layerTar(files)), "application/vnd.oci.image.layer.v1.tar+gzip"),
  );
  const config = add(
    Buffer.from(
      JSON.stringify({
        architecture: arch,
        os: "linux",
        rootfs: { type: "layers", diff_ids: [] },
        ...(history === undefined ? {} : { history }),
      }),
    ),
    "application/vnd.oci.image.config.v1+json",
  );
  const manifest = add(
    Buffer.from(
      JSON.stringify({
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.manifest.v1+json",
        config,
        layers: layerDescs,
      }),
    ),
    "application/vnd.oci.image.manifest.v1+json",
  );
  const index = { schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests: [manifest] };
  return writeTar(
    [
      ...blobs,
      { path: "oci-layout", data: Buffer.from('{"imageLayoutVersion":"1.0.0"}') },
      { path: "index.json", data: Buffer.from(JSON.stringify(index)) },
    ],
    1,
  );
}

/**
 * A layout shaped like the release image's: a base layer holding libc6, an empty history entry, one layer per name in
 * `copies` (the layers the build-platform stages make, as BuildKit records them in the history) with the same bytes on
 * every platform, and one layer of the platform's own. `odd` gives the copy it names bytes of this platform's own.
 */
export function releaseImageTar(arch: string, copies: readonly string[], odd?: string): Buffer {
  const own = (what: string) => [{ path: `app/${what}`, data: Buffer.from(`${what} ${arch}\n`) }];
  return ociTar(
    [
      [dpkg("libc6", "2.36", arch), dpkgCopyright("libc6")],
      ...copies.map((c) => (c === odd ? own("odd") : [{ path: "app/copied", data: Buffer.from(`${c}\n`) }])),
      own("node_modules"),
    ],
    arch,
    [
      { created_by: "the base image" },
      { created_by: "ARG GIT_SHA=unknown", empty_layer: true },
      ...copies.map((created_by) => ({ created_by })),
      { created_by: "COPY /app/node_modules ./node_modules # buildkit" },
    ],
  );
}

export function dpkg(name: string, version: string, arch: string): { path: string; data: Buffer } {
  return {
    path: `var/lib/dpkg/status.d/${name}`,
    data: Buffer.from(`Package: ${name}\nVersion: ${version}\nArchitecture: ${arch}\nMaintainer: nobody\n`),
  };
}

export function dpkgCopyright(name: string): { path: string; data: Buffer } {
  return {
    path: `usr/share/doc/${name}/copyright`,
    data: Buffer.from("Fixture copyright\nLicense: LGPL-2.1-only\n"),
  };
}

export function npmManifest(name: string, version: string, license: string, root = "app") {
  return {
    path: `${root}/node_modules/${name}/package.json`,
    data: Buffer.from(JSON.stringify({ name, version, license })),
  };
}
