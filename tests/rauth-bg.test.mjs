import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

// A canvas stand-in that records colours, checks numbers and counts save/restore.
const colours = new Set();
let opaqueFills = 0;
function context(canvas) {
  let depth = 0;
  const gradient = { addColorStop(_, c) { colours.add(c); } };
  const target = { canvas, globalAlpha: 1, globalCompositeOperation: "source-over" };
  return new Proxy(target, {
    get(o, k) {
      if (k === "depth") return depth;
      if (k in o) return o[k];
      return (...args) => {
        for (const a of args) if (typeof a === "number" && !Number.isFinite(a)) assert.fail(`${String(k)}(${args})`);
        if (k === "arc" || k === "ellipse") assert.ok(args[2] >= 0 && (k === "arc" || args[3] >= 0), `${k} with a negative radius`);
        if (k === "createRadialGradient") assert.ok(args[2] >= 0 && args[5] >= 0, "gradient with a negative radius");
        if (k === "save") depth++;
        if (k === "fillRect" && canvas.tag === "main" && o.globalCompositeOperation === "destination-over") assert.equal(o.globalAlpha, 1, "the ground must be opaque");
        if (k === "restore") assert.ok(--depth >= 0, "restore without save");
        if (k === "fillRect" && canvas.tag !== "main" && o.globalCompositeOperation === "source-over") opaqueFills++;
        return String(k).startsWith("create") ? gradient : undefined;
      };
    },
    set(o, k, v) {
      if (k === "fillStyle" || k === "strokeStyle") { if (typeof v === "string") colours.add(v); }
      o[k] = v;
      return true;
    },
  });
}
function canvas(tag) {
  const c = { tag, clientWidth: 480, clientHeight: 270, style: {}, getClientRects: () => [1], getBoundingClientRect: () => ({ left: 0, top: 0, width: 480, height: 270 }), addEventListener() {} };
  let g;
  c.getContext = (type) => (type === "2d" ? (g ??= context(c)) : null); // no WebGL2
  return c;
}
let frame, now = 0;
const listeners = {};
Object.assign(globalThis, {
  document: { createElement: () => canvas("buffer"), querySelector: () => null, documentElement: { addEventListener() {}, removeEventListener() {} } },
  addEventListener: (n, f) => { listeners[n] = f; },
  removeEventListener: (n) => { delete listeners[n]; },
  requestAnimationFrame: (f) => { frame = f; return 1; },
  cancelAnimationFrame: () => { frame = undefined; },
});
performance.now = () => now;
const RB = createRequire(import.meta.url)("../static/js/rauth-bg.js");
const run = (seconds) => { for (let i = 0; i < seconds * 20; i++) { now += 50; frame?.(now); } };
const isRed = (c) => {
  const m = /^rgba\((\d+),(\d+),(\d+),/.exec(c) ?? (/^#/.test(c) && [0, 1, 2, 3].map((i) => (i ? parseInt(c.slice(i * 2 - 1, i * 2 + 1), 16) : 0)));
  if (!m) return false;
  const [r, g, b] = [m[1], m[2], m[3]].map(Number);
  const low = Math.min(g, b), high = Math.max(g, b);
  return r >= high && (r - low < 8 || (high - low) / (r - low) <= 0.34); // hue within about 20 degrees of red
};

test("32 presets, eight in each category, with unique ids", () => {
  assert.equal(RB.presets.length, 32);
  assert.equal(new Set(RB.presets.map((p) => p.id)).size, 32);
  for (let c = 0; c < 4; c++) assert.equal(RB.presets.filter((p) => p.category === c).length, 8);
});

for (const p of RB.presets.filter((p) => !p.shader)) {
  test(`${p.id} draws finite, red and on a transparent buffer`, () => {
    colours.clear(); opaqueFills = 0;
    const main = canvas("main"), bg = RB.mount(main, { layers: [{ preset: p.id }] });
    listeners.pointermove({ clientX: 200, clientY: 125 });
    run(13);
    bg.destroy();
    assert.equal(main.getContext("2d").depth, 0);
    assert.equal(opaqueFills, 0);
    assert.ok(colours.size > 20, "the shade never drifts");
    colours.delete("#000"); colours.delete("rgba(0,0,0,.93)"); // erasers
    for (const c of colours) assert.ok(isRed(c), c);
  });
}

test("every 2D preset survives a small canvas at the largest scale", () => {
  for (const p of RB.presets.filter((p) => !p.shader)) {
    const bg = RB.mount(canvas("main"), { overflow: { edge: 0 }, layers: [{ preset: p.id, scale: 4 }] });
    run(1); bg.burst(100, 100); run(1); bg.destroy();
  }
});

test("a palette outside the red family is pulled back to red", () => {
  colours.clear();
  const bg = RB.mount(canvas("main"), { colorDrift: { palette: ["#00FFFF", "#22C55E", "#8B5CF6"] }, layers: [{ preset: "prime-sieve" }] });
  run(4); bg.destroy();
  for (const c of colours) assert.ok(isRed(c), c);
});

test("a shader preset falls back to a 2D preset without WebGL2", () => {
  const bg = RB.mount(canvas("main"), { layers: [{ preset: "jamming-moire" }] });
  run(1);
  assert.equal(bg.stats.webgl, false);
  bg.destroy();
});

test("four layers fuse, extra ones are dropped, and update keeps the rest of the config", () => {
  const main = canvas("main"), ids = ["packet-shatter", "pcb-trace", "dark-fiber", "threat-globe", "honeypot-web"];
  const bg = RB.mount(main, { overflow: { bloom: 0.2 }, layers: ids.map((preset, i) => ({ preset, blend: RB.blends[i] })) });
  run(2);
  assert.equal(bg.config.layers.length, 4);
  bg.update({ overflow: { trailDecay: 1 } });
  assert.deepEqual([bg.config.overflow.bloom, bg.config.overflow.trailDecay, bg.config.layers.length], [0.2, 1, 4]);
  bg.pause(); assert.equal(frame, undefined);
  bg.resume(); assert.ok(frame);
  bg.destroy();
  assert.equal(listeners.pointermove, undefined, "destroy removes its listeners");
});

test("bad input is refused, a missing canvas is not an error", () => {
  assert.equal(RB.mount("#missing"), null);
  assert.throws(() => RB.mount(canvas("main"), { layers: [{ preset: "nope" }] }), RangeError);
  assert.throws(() => RB.mount(canvas("main"), { layers: [{ preset: "pcb-trace", blend: "multiply" }] }), RangeError);
});

for (const ms of [90, 300]) test(`the guard lowers resolution when every frame takes ${ms} ms`, () => {
  const bg = RB.mount(canvas("main"), { layers: [{ preset: "dark-fiber" }] });
  for (let i = 0; i < 300; i++) { now += ms; frame(now); }
  assert.equal(bg.stats.quality, 0.4);
  bg.destroy();
});

test("one long gap does not lower the resolution", () => {
  const bg = RB.mount(canvas("main"), { maxFps: 20, layers: [{ preset: "dark-fiber" }] });
  run(5); now += 60000; frame(now); run(1);
  assert.equal(bg.stats.quality, 1);
  bg.destroy();
});

test("the foreground clears the card where it is now", () => {
  const fg = canvas("fg"), cleared = [], card = { left: 100, top: 50, width: 200, height: 150 };
  fg.getContext("2d").clearRect = (...a) => cleared.push(a);
  const bg = RB.mount(canvas("main"), { foregroundCanvas: fg, foregroundTarget: { getBoundingClientRect: () => card }, layers: [{ preset: "dark-fiber" }] });
  run(1); card.top = 20; run(0.05);
  assert.deepEqual(cleared.at(-1), [107, 27, 186, 136]);
  bg.destroy();
});
