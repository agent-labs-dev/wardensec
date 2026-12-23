// Tracked symlinks the repository permits: path from repository root to exact link target.
export const ALLOWED_TRACKED_SYMLINKS: Readonly<Record<string, string>> = Object.freeze({
  ".agents/skills": "../.claude/skills",
});

export function allowedTrackedSymlinkTarget(path: string): string | undefined {
  return Object.hasOwn(ALLOWED_TRACKED_SYMLINKS, path) ? ALLOWED_TRACKED_SYMLINKS[path] : undefined;
}

export function isAllowedTrackedSymlink(path: string, target: string): boolean {
  return allowedTrackedSymlinkTarget(path) === target;
}
