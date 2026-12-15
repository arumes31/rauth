import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";

const { sha256First, solve } = createRequire(import.meta.url)("../static/js/pow-worker.js");

test("sha256 matches node:crypto for several lengths", () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 200]) {
    const s = "x".repeat(len);
    const out = [];
    sha256First(s, out);
    const hex = out.map((w) => (w >>> 0).toString(16).padStart(8, "0")).join("");
    assert.equal(hex, createHash("sha256").update(s).digest("hex"), `length ${len}`);
  }
});

test("solve finds a counter with the required zero bits", () => {
  const challenge = "12.1800000600.00ff.deadbeef";
  const sol = solve(challenge);
  const digest = createHash("sha256").update(`${challenge}:${sol}`).digest();
  assert.equal(digest[0], 0);
  assert.ok(digest[1] < 16);
});
