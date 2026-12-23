/** Follow the unfiltered list's own Next links, so a rule must be reachable through the console. */
export async function listedRuleRow(
  id: string,
  get: (path: string) => Promise<{ status: number; body: string | Buffer }>,
): Promise<string> {
  const seen = new Set<string>();
  let path: string | undefined = "/rules";
  while (path && !seen.has(path)) {
    seen.add(path);
    const reply = await get(path);
    if (reply.status !== 200) throw new Error(`${path} returned ${reply.status}`);
    const html = String(reply.body);
    for (const [row] of html.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/g)) {
      if (row.includes(`href="/rules/${id}"`)) return row;
    }
    path = /rel="next" href="(\/rules\?page=\d+)#rule-list"/.exec(html)?.[1];
  }
  throw new Error(`${id} was unreachable from ${[...seen].join(", ")}`);
}
