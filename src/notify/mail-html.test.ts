import { describe, expect, it } from "vitest";
import { renderMailHtml } from "./mail-html.js";

describe("shared HTML mail renderer", () => {
  it("renders structured paragraphs and bullet lists while escaping HTML and keeping Cognito placeholders intact", () => {
    const html = renderMailHtml([
      { kind: "p", text: "Invitation for https://console.example.com/?a=1&b=2" },
      { kind: "p", text: "Temporary password: {####} for {username}" },
      {
        kind: "list",
        intro: "Have ready:",
        items: ["An authenticator app", "A <passkey> & 13 setup words"],
      },
    ]);

    expect(html).toContain("<p>Invitation for https://console.example.com/?a=1&amp;b=2</p>");
    expect(html).toContain("<p>Temporary password: {####} for {username}</p>");
    expect(html).toContain("<p>Have ready:</p>");
    expect(html).toContain("<ul><li>An authenticator app</li><li>A &lt;passkey&gt; &amp; 13 setup words</li></ul>");
  });
});
