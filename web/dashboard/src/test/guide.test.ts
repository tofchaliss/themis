// The build step that turns docs/USER-GUIDE.md into the page behind the User guide link.
import { describe, expect, it } from "vitest";
import { brokenAnchors, page, render, slug } from "../../scripts/guide.mjs";

describe("user guide page", () => {
  it("gives a heading the anchor the guide's own links use", () => {
    expect(slug("11. PSIRT: early alert, cases, bulletins")).toBe("11-psirt-early-alert-cases-bulletins");
    expect(render("## 7.3 Copy a decision")).toContain('<h2 id="73-copy-a-decision">7.3 Copy a decision</h2>');
  });

  it("keeps in-page links, opens outside links in a new tab, and shows a source-tree link as text", () => {
    const html = render("[a](#x) [b](https://example.org/) [`INSTALLATION.md`](../INSTALLATION.md)");
    expect(html).toContain('<a href="#x">a</a>');
    expect(html).toContain('<a href="https://example.org/" target="_blank" rel="noopener noreferrer">b</a>');
    expect(html).toContain("<code>INSTALLATION.md</code>");
    expect(html).not.toContain("../INSTALLATION.md");
  });

  it("shows raw HTML in the Markdown as text and carries no inline script or style", () => {
    const html = page("# T\n\n<script>alert(1)</script>\n\n| a | b |\n| --- | --- |\n| 1 | 2 |\n");
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("<table>");
    expect(html).not.toMatch(/<style|style="/);
    expect(html.match(/<script/g)).toHaveLength(1);
  });

  it("names an in-page link that points at no heading", () => {
    expect(brokenAnchors(render("## One\n\n[ok](#one) [bad](#two)"))).toEqual(["two"]);
  });
});
