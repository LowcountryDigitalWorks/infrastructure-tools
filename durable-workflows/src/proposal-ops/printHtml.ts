import { htmlText } from "./escape.js";
import { LDW_IDENTITY } from "./packages.js";

export const PROPOSAL_OPS_PRINT_CSS = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0;
  background: #f4f1ea;
  color: #1d1a16;
  font-family: Georgia, "Times New Roman", serif;
  line-height: 1.5;
}
main {
  max-width: 48rem;
  margin: 1.5rem auto;
  padding: 1.5rem 1.75rem 2rem;
  background: #fff;
  border: 1px solid #d7d0c4;
}
.brand {
  letter-spacing: 0.08em;
  text-transform: uppercase;
  font-size: 0.75rem;
  margin: 0 0 0.35rem;
}
h1 { font-size: 1.6rem; margin: 0 0 0.5rem; }
h2 { font-size: 1.15rem; margin: 1.5rem 0 0.5rem; border-bottom: 1px solid #d7d0c4; padding-bottom: 0.25rem; }
p, li { font-size: 1rem; }
.meta { color: #3d3830; font-size: 0.95rem; }
table { width: 100%; border-collapse: collapse; margin: 0.5rem 0 0; }
th, td { border: 1px solid #d7d0c4; padding: 0.4rem 0.5rem; text-align: left; vertical-align: top; }
th { background: #f4f1ea; }
.banner {
  margin: 1rem 0;
  padding: 0.6rem 0.75rem;
  border: 1px solid #1d1a16;
  background: #f4f1ea;
  font-size: 0.95rem;
}
.review {
  margin: 1rem 0;
  padding: 0.6rem 0.75rem;
  border: 2px solid #1d1a16;
  background: #fff4d6;
  font-weight: 700;
}
footer { margin-top: 1.75rem; font-size: 0.9rem; color: #3d3830; }
@media print {
  body { background: #fff; }
  main { margin: 0; border: 0; max-width: none; padding: 0; }
  .banner, .review { break-inside: avoid; }
}
`.trim();

export function renderPrintDocument(input: {
  title: string;
  bodyHtml: string;
}): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${htmlText(input.title)}</title>
  <style>${PROPOSAL_OPS_PRINT_CSS}</style>
</head>
<body>
  <main>
    <p class="brand">${htmlText(LDW_IDENTITY.short_name)}</p>
    ${input.bodyHtml}
    <footer>
      <p>${htmlText(LDW_IDENTITY.business_name)} · ${htmlText(LDW_IDENTITY.region)}</p>
      <p>${htmlText(LDW_IDENTITY.founder)}</p>
      <p>Print this page from the browser to save a PDF. Delivery stays paused until Eddie approves.</p>
    </footer>
  </main>
</body>
</html>
`;
}
