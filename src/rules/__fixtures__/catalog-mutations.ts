const words: Record<string, number> = {
  zero: 0,
  one: 1,
  two: 2,
  three: 3,
  four: 4,
  five: 5,
  six: 6,
  seven: 7,
  eight: 8,
  nine: 9,
  ten: 10,
  twenty: 20,
  thirty: 30,
  twelve: 12,
  twice: 2,
  half: 0.5,
};
export const quantities =
  /(?<![\p{L}\p{N}_])[+-]?(?:\d+(?:\.\d+)?|zero|one|quarter|dozen|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\w+teen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million|twice|half)\b/giu;

export const quantity = (word: string) =>
  (word.startsWith("-") ? -1 : 1) *
  (words[word.toLowerCase().replace(/^[+-]/, "")] ?? Number(word.replace(/^[+-]/, "")));
export function* claimMutations(text: string) {
  yield `Not ${text}`;
  for (const m of text.matchAll(quantities)) {
    const replace = (v: string) => text.slice(0, m.index) + v + text.slice(m.index + m[0].length);
    yield replace(m[0].startsWith("-") ? m[0].slice(1) : `-${m[0]}`);
    yield replace(String(quantity(m[0]) + 1));
    if (m[0].includes(".")) yield replace(m[0].replace(".", ""));
  }
  const opposites: Record<string, string> = {
    "at least": "under",
    "at most": "over",
    "more than": "at most",
    "less than": "at least",
    "fewer than": "at least",
    under: "over",
    over: "under",
    above: "below",
    below: "above",
    within: "outside",
    before: "after",
    after: "before",
    higher: "lower",
    lower: "higher",
  };
  for (const m of text.matchAll(/\bat least\b|\bat most\b|\b(?:more|less|fewer) than\b|\b[\p{L}]+\b/giu)) {
    const word = m[0].toLowerCase();
    const replacement = /^(no|not|never|without)$/.test(word)
      ? ""
      : (opposites[word] ?? (word === "seconds" ? "hours" : "seconds"));
    yield text.slice(0, m.index) + replacement + text.slice(m.index + m[0].length);
  }
}
