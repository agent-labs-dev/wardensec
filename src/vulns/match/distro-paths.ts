// The closed list of distro paths: the directories a distro's package manager installs language modules and binaries
// into, and that a language package manager or a build does not write to by default (those use /usr/local, a
// virtualenv, node_modules under the app, /opt).

export const DISTRO_PATHS: readonly string[] = [
  // Python: Debian and Ubuntu dist-packages; the RHEL family's and Amazon Linux's site-packages under /usr/lib*.
  "/usr/lib/python2.7/dist-packages/",
  "/usr/lib/python3/dist-packages/",
  "/usr/lib/python3.6/site-packages/",
  "/usr/lib/python3.7/site-packages/",
  "/usr/lib/python3.8/site-packages/",
  "/usr/lib/python3.9/site-packages/",
  "/usr/lib/python3.10/site-packages/",
  "/usr/lib/python3.11/site-packages/",
  "/usr/lib/python3.12/site-packages/",
  "/usr/lib/python3.13/site-packages/",
  "/usr/lib64/python3.6/site-packages/",
  "/usr/lib64/python3.7/site-packages/",
  "/usr/lib64/python3.8/site-packages/",
  "/usr/lib64/python3.9/site-packages/",
  "/usr/lib64/python3.10/site-packages/",
  "/usr/lib64/python3.11/site-packages/",
  "/usr/lib64/python3.12/site-packages/",
  "/usr/lib64/python3.13/site-packages/",
  // Ruby: Debian's vendor_ruby and packaged gems; the RHEL family's packaged gems.
  "/usr/lib/ruby/vendor_ruby/",
  "/usr/share/rubygems-integration/",
  "/usr/share/gems/",
  "/usr/lib64/gems/",
  // Perl.
  "/usr/share/perl5/",
  "/usr/share/perl/",
  "/usr/lib/x86_64-linux-gnu/perl5/",
  "/usr/lib/aarch64-linux-gnu/perl5/",
  "/usr/lib/x86_64-linux-gnu/perl/",
  "/usr/lib/aarch64-linux-gnu/perl/",
  "/usr/lib64/perl5/vendor_perl/",
  "/usr/share/perl5/vendor_perl/",
  // Node and Java modules a distro packages.
  "/usr/share/nodejs/",
  "/usr/lib/nodejs/",
  "/usr/share/java/",
  // Binaries a distro package installs.
  "/usr/bin/",
  "/usr/sbin/",
  "/bin/",
  "/sbin/",
  "/usr/libexec/",
];

export const PATH_MAX = 1024;

/** The normalised absolute path, or null when it is not one. */
export function normalisePath(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > PATH_MAX || raw.charCodeAt(0) !== 0x2f) return null;
  const out: string[] = [];
  let seg = "";
  const flush = (): boolean => {
    if (seg === "" || seg === ".") return true;
    if (seg === "..") {
      if (out.length === 0) return false;
      out.pop();
    } else out.push(seg);
    return true;
  };
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return null;
    if (c === 0x2f) {
      if (!flush()) return null;
      seg = "";
    } else seg += raw[i];
  }
  if (!flush()) return null;
  return `/${out.join("/")}`;
}

/** Whether a component's path lies under a distro path. A path that does not normalise is under none. */
export function underDistroPath(raw: unknown): boolean {
  const p = normalisePath(raw);
  if (p === null) return false;
  const dir = `${p}/`;
  return DISTRO_PATHS.some((d) => dir.startsWith(d) && dir.length > d.length);
}
