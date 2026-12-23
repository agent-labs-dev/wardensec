import { chmod, lstat, mkdir, readdir, rename, symlink, writeFile } from "node:fs/promises";
import { connect, createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  type ChannelEvent,
  ChannelRefused,
  connectPermission,
  openPrivateChannel,
  type PeerReader,
  type PrivateChannel,
  privateSocketDirectory,
} from "./channel.js";

const uid = process.getuid?.() ?? -1;
const open: PrivateChannel[] = [];
const replacements: Server[] = [];
afterEach(async () => {
  for (const channel of open.splice(0)) await channel.close();
  for (const server of replacements.splice(0)) await new Promise<void>((done) => server.close(() => done()));
});

async function channel(directory: string, peer: PeerReader = connectPermission) {
  const events: ChannelEvent[] = [];
  const admitted: Socket[] = [];
  const opened = await openPrivateChannel({
    directory,
    name: "broker.sock",
    peer,
    record: (event) => events.push(event),
    onConnection: (socket) => {
      admitted.push(socket);
      socket.on("data", (chunk) => socket.end(Buffer.concat([Buffer.from("echo:"), chunk])));
    },
  });
  open.push(opened);
  return { opened, events, admitted };
}

// A client that writes one line and reports what came back before the socket closed.
async function exchange(path: string): Promise<string> {
  const client = connect(path);
  const chunks: Buffer[] = [];
  client.on("data", (chunk: Buffer) => chunks.push(chunk));
  client.on("error", () => undefined);
  client.write("hello");
  await new Promise<void>((done) => client.on("close", () => done()));
  return Buffer.concat(chunks).toString("utf8");
}

it("binds a mode 0600 socket in a fresh mode 0700 directory of the run's user and admits that user", async () => {
  const directory = join(makeTempDir("trial-channel-"), "run");
  const { opened, events, admitted } = await channel(directory);
  const folder = await lstat(directory);
  const socket = await lstat(opened.path);
  expect([folder.uid, folder.mode & 0o7777]).toEqual([uid, 0o700]);
  expect([socket.isSocket(), socket.uid, socket.mode & 0o7777]).toEqual([true, uid, 0o600]);
  expect(await exchange(opened.path)).toBe("echo:hello");
  expect(events).toEqual([{ kind: "admitted" }]);
  expect(admitted).toHaveLength(1);
});

it.each([
  ["a peer of another user id", async () => uid + 1],
  ["a peer whose user id cannot be read", async () => null],
  ["a peer whose read fails", () => Promise.reject(new Error("unreadable"))],
])("refuses %s before any byte reaches the handler", async (_name, peer) => {
  const { opened, events, admitted } = await channel(join(makeTempDir("trial-channel-peer-"), "run"), peer);
  expect(await exchange(opened.path)).toBe("");
  expect(events).toEqual([{ kind: "refused", problem: "peer" }]);
  expect(admitted).toEqual([]);
});

it.each([
  ["mode 0700, made before this run", 0o700],
  ["mode 0755", 0o755],
  ["mode 0710", 0o710],
  ["mode 0300", 0o300],
])("refuses an existing directory of %s before it binds", async (_name, mode) => {
  const directory = join(makeTempDir("trial-channel-mode-"), "run");
  await mkdir(directory, { mode: 0o700 });
  await chmod(directory, mode);
  await expect(channel(directory)).rejects.toEqual(new ChannelRefused("directory"));
  await expect(lstat(join(directory, "broker.sock"))).rejects.toMatchObject({ code: "ENOENT" });
});

it("refuses a directory another user owns, and a directory reached through a link", async () => {
  const parent = makeTempDir("trial-channel-owner-");
  const directory = join(parent, "run");
  await mkdir(directory, { mode: 0o700 });
  await expect(privateSocketDirectory(directory, uid + 1)).rejects.toEqual(new ChannelRefused("directory"));
  await expect(
    openPrivateChannel({
      directory: join(parent, "fresh"),
      name: "broker.sock",
      peer: connectPermission,
      onConnection: () => undefined,
      uid: uid + 1,
    }),
  ).rejects.toEqual(new ChannelRefused("directory"));
  await symlink(directory, join(parent, "linked"));
  await expect(channel(join(parent, "linked"))).rejects.toEqual(new ChannelRefused("directory"));
});

it.each([
  [
    "the directory is opened to others",
    "directory",
    async (path: string, directory: string) => {
      await chmod(directory, 0o755);
      return path;
    },
  ],
  [
    "the socket is opened to others",
    "socket",
    async (path: string) => {
      await chmod(path, 0o666);
      return path;
    },
  ],
  [
    "the directory is replaced by another",
    "directory",
    async (_path: string, directory: string) => {
      const aside = `${directory}-aside`;
      await rename(directory, aside);
      await mkdir(directory, { mode: 0o700 });
      await chmod(directory, 0o700);
      return join(aside, "broker.sock");
    },
  ],
  [
    "the socket is replaced by another",
    "socket",
    async (path: string, directory: string) => {
      const moved = join(directory, "moved.sock");
      await rename(path, moved);
      const other = createServer();
      await new Promise<void>((done) => other.listen(path, () => done()));
      replacements.push(other);
      return moved;
    },
  ],
] as const)("refuses a connection after %s, with the run's own peer reader", async (_name, problem, change) => {
  const directory = join(makeTempDir("trial-channel-change-"), "run");
  const { opened, events, admitted } = await channel(directory);
  const target = await change(opened.path, directory);
  expect(await exchange(target)).toBe("");
  expect(admitted).toEqual([]);
  expect(events).toEqual([{ kind: "refused", problem }]);
});

it("refuses a socket name that could leave the directory, and a socket path already taken", async () => {
  const directory = join(makeTempDir("trial-channel-name-"), "run");
  for (const name of ["../broker.sock", "broker", ".sock", "Broker.sock"])
    await expect(
      openPrivateChannel({ directory, name, peer: connectPermission, onConnection: () => undefined }),
    ).rejects.toEqual(new ChannelRefused("socket"));
  await channel(directory);
  await expect(channel(directory)).rejects.toEqual(new ChannelRefused("directory"));
});

it("is mode 0600 in a mode 0700 directory before it is handed out, whatever the umask", async () => {
  const before = process.umask(0o002);
  try {
    const directory = join(makeTempDir("trial-channel-umask-"), "run");
    const { opened } = await channel(directory);
    expect((await lstat(directory)).mode & 0o7777).toBe(0o700);
    expect((await lstat(opened.path)).mode & 0o7777).toBe(0o600);
  } finally {
    process.umask(before);
  }
});

const within = <T>(promise: Promise<T>, ms: number) =>
  Promise.race([
    promise.then(() => "settled" as const),
    new Promise<"hung">((done) => setTimeout(() => done("hung"), ms)),
  ]);

it.each([
  ["an admitted peer that stays connected", connectPermission],
  ["a peer still being checked", () => new Promise<number | null>(() => undefined)],
])("closes promptly with %s, and the peer's socket closes", async (_name, peer) => {
  const { opened, events } = await channel(join(makeTempDir("trial-channel-open-peer-"), "run"), peer);
  const client = connect(opened.path);
  client.on("error", () => undefined);
  const closed = new Promise<void>((done) => client.on("close", () => done()));
  await new Promise<void>((done) => client.on("connect", () => done()));
  if (peer === connectPermission) while (events.length === 0) await new Promise((done) => setTimeout(done, 10));
  expect(await within(opened.close(), 2000)).toBe("settled");
  expect(await within(closed, 2000)).toBe("settled");
  expect(await opened.readback()).toEqual({ listening: false, socket: "unlinked" });
});

it.each([
  ["a regular file", async (path: string) => writeFile(path, "not the channel")],
  [
    "another socket",
    async (path: string) => {
      const other = createServer();
      await new Promise<void>((done) => other.listen(path, () => done()));
      replacements.push(other);
    },
  ],
])("keeps and reports %s put in place of the bound socket", async (_name, replace) => {
  const directory = join(makeTempDir("trial-channel-replaced-"), "run");
  const { opened } = await channel(directory);
  await rename(opened.path, join(directory, "moved.sock"));
  await replace(opened.path);
  const before = await lstat(opened.path);
  await opened.close();
  expect(await opened.readback()).toEqual({ listening: false, socket: "present" });
  expect((await lstat(opened.path)).ino).toBe(before.ino);
  expect((await readdir(directory)).filter((name) => name.startsWith(".replaced-"))).toEqual([]);
});

it("reads back a closed listener and an unlinked socket only after close", async () => {
  const { opened } = await channel(join(makeTempDir("trial-channel-close-"), "run"));
  expect(await opened.readback()).toEqual({ listening: true, socket: "present" });
  await opened.close();
  expect(await opened.readback()).toEqual({ listening: false, socket: "unlinked" });
  await expect(lstat(opened.path)).rejects.toMatchObject({ code: "ENOENT" });
});
