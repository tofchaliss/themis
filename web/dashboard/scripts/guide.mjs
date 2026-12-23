// The user guide as one static page (GUI-USER-GUIDE-1): docs/USER-GUIDE.md is turned into
// guide.html at build time, so the guide the dashboard serves is the guide of the running
// version. The page has no script of its own beyond the shared theme line, and its styles are
// a file (guide.css), so it passes the GUI's Content-Security-Policy unchanged. The output is
// a pure function of the Markdown: byte-stable (EDR-GUI-02 D3).
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Marked } from "marked";

const here = dirname(fileURLToPath(import.meta.url));
const source = resolve(here, "../../../docs/USER-GUIDE.md");
const out = resolve(here, "../../../cmd/dashboard/static/next");

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** The anchor of a heading, the way the guide's own links spell it. */
export const slug = (text) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9 -]/g, "")
    .replace(/ /g, "-");

/** Markdown to the page body. A link to a file of the source tree is shown as its path only:
 *  the dashboard does not serve the tree. Raw HTML in the Markdown is shown as text. */
export function render(markdown) {
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading({ tokens, depth, text }) {
        return `<h${depth} id="${slug(text)}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
      },
      link({ href, tokens }) {
        const body = this.parser.parseInline(tokens);
        if (href.startsWith("#")) return `<a href="${esc(href)}">${body}</a>`;
        if (/^https:\/\//.test(href)) return `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${body}</a>`;
        return body;
      },
      html({ text }) {
        return esc(text);
      },
    },
  });
  return marked.parse(markdown);
}

/** The in-page links of the body that point at no heading. The build refuses a guide with any. */
export function brokenAnchors(html) {
  const ids = new Set([...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]));
  return [...html.matchAll(/href="#([^"]+)"/g)].map((m) => m[1]).filter((l) => !ids.has(l));
}

export function page(markdown) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Themis User Guide</title>
<link rel="stylesheet" href="/next/guide.css">
<script src="/next/theme-init.js"></script>
</head>
<body>
<main>
${render(markdown)}</main>
</body>
</html>
`;
}

const css = `:root{--bg:#fff;--ink:#1a2233;--ink2:#4a5568;--line:#d9dee7;--soft:#f3f5f9;--accent:#1d4ed8}
[data-theme="midnight"]{--bg:#111827;--ink:#e5e9f0;--ink2:#a3adbd;--line:#2c3648;--soft:#1a2333;--accent:#7aa7ff}
[data-theme="ops-night"]{--bg:#05070b;--ink:#d6dbe4;--ink2:#8e98a8;--line:#1e2633;--soft:#0d1219;--accent:#6f9cf5}
*{box-sizing:border-box}
html{background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
body{margin:0}
main{max-width:920px;margin:0 auto;padding:32px 24px 80px}
h1{font-size:28px;margin:0 0 16px}
h2{font-size:21px;margin:40px 0 12px;padding-top:8px;border-top:1px solid var(--line)}
h3{font-size:17px;margin:28px 0 8px}
p,ul,ol{margin:0 0 12px}
li{margin:2px 0}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
hr{border:0;margin:0}
table{border-collapse:collapse;margin:0 0 16px;width:100%;font-size:14px}
th,td{border:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}
th{background:var(--soft)}
thead th:empty{display:none}
code{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);padding:1px 4px;border-radius:4px}
pre{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:12px;overflow-x:auto}
pre code{background:none;padding:0}
@media print{main{max-width:none;padding:0}h2{break-after:avoid}pre,table{break-inside:avoid}}
`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const markdown = readFileSync(source, "utf8");
  const broken = brokenAnchors(render(markdown));
  if (broken.length) {
    console.error(`guide: docs/USER-GUIDE.md links to no heading: ${broken.join(", ")}`);
    process.exit(1);
  }
  writeFileSync(resolve(out, "guide.html"), page(markdown));
  writeFileSync(resolve(out, "guide.css"), css);
  console.log("guide: guide.html, guide.css");
}
