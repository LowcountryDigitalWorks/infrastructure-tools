import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(resolve(__dirname, "../src/styles.css"), "utf8");
const BANNED = ["#F6F2E9", "#FFFDF8", "#EFE9DD", "#102A3A", "#163544", "#D9D2C3", "#E6E1D6", "#0B1C27", "#0E2431", "#08161F"];

function block(source: string, start: string): string {
  const index = source.indexOf(start);
  expect(index).toBeGreaterThanOrEqual(0);
  const from = source.indexOf("{", index);
  let depth = 0;
  for (let i = from; i < source.length; i += 1) {
    if (source[i] === "{") depth += 1;
    if (source[i] === "}") {
      depth -= 1;
      if (depth === 0) return source.slice(from, i + 1);
    }
  }
  throw new Error("UNCLOSED_BLOCK");
}

describe("pine console tokens", () => {
  it("keeps the two dark token blocks identical", () => {
    const media = block(css, ':root:not([data-theme="light"])');
    const explicit = block(css, ':root[data-theme="dark"]');
    const normalize = (value: string) => value.replace(/\s+/g, " ").trim();
    expect(normalize(media)).toBe(normalize(explicit));
  });

  it("does not reintroduce banned tan, brown, or navy tokens", () => {
    for (const hex of BANNED) {
      expect(css.toUpperCase()).not.toContain(hex);
    }
  });
});
