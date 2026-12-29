// RauthBackground: 32 all-red generative presets and a compositor that fuses up to four of them.
// No dependencies. Canvas 2D for line and glyph work, one shared WebGL2 context for pixel fields.
// Usage: RauthBackground.mount('#canvas', { layers: [{ preset: 'packet-shatter' }] }); see docs/background.md.
(function (root) {
'use strict';
const { sin, cos, abs, min, max, floor, round, hypot, PI, sqrt, exp, atan2, pow } = Math;
const TAU = PI * 2;
const HEX = '0123456789ABCDEF';
const SIGILS = '⊕⊗∇∴∮≡∂Ω∅∫△◇ΞΨΣΔ';
const MONO = 'ui-monospace,Menlo,Consolas,"Courier New",monospace';

// ---------------------------------------------------------------- helpers
const clamp = (v, a = 0, b = 1) => (v < a ? a : v > b ? b : v);
const lerp = (a, b, t) => a + (b - a) * t;
const smooth = (a, b, v) => { const t = clamp((v - a) / (b - a)); return t * t * (3 - 2 * t); };
const fract = (v) => v - floor(v);
const mod = (v, n) => ((v % n) + n) % n;
const hash = (a, b = 0) => fract(sin(a * 127.1 + b * 311.7) * 43758.5453);
const hex = (a, b) => HEX[floor(hash(a, b) * 16)];

// Seeded, so a preset looks the same on every load and tests can repeat a run.
function rng(seed) {
    let s = seed >>> 0;
    return () => {
        s = (s + 0x6D2B79F5) >>> 0;
        let t = Math.imul(s ^ (s >>> 15), 1 | s);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

const TABLE = (() => { const r = rng(7), t = Uint8Array.from({ length: 256 }, (_, i) => i); for (let i = 255; i > 0; i--) { const j = floor(r() * (i + 1)); [t[i], t[j]] = [t[j], t[i]]; } return t; })();
// Smooth value noise in three dimensions, -1..1. Thousands of calls a frame, hence the table.
function noise(x, y, z = 0) {
    const xi = floor(x), yi = floor(y), zi = floor(z);
    let u = x - xi, v = y - yi, w = z - zi;
    u = u * u * (3 - 2 * u); v = v * v * (3 - 2 * v); w = w * w * (3 - 2 * w);
    const h = (i, j, k) => TABLE[(TABLE[(TABLE[(xi + i) & 255] + yi + j) & 255] + zi + k) & 255] / 255;
    const plane = (k) => lerp(lerp(h(0, 0, k), h(1, 0, k), u), lerp(h(0, 1, k), h(1, 1, k), u), v);
    return lerp(plane(0), plane(1), w) * 2 - 1;
}

const seg = (g, x1, y1, x2, y2) => { g.moveTo(x1, y1); g.lineTo(x2, y2); };
const ring = (g, x, y, r) => { g.moveTo(x + r, y); g.arc(x, y, max(r, 0), 0, TAU); };
function stroke(g, style, width, path) {
    g.strokeStyle = style; g.lineWidth = width; g.beginPath(); path(); g.stroke();
}
function fill(g, style, path) { g.fillStyle = style; g.beginPath(); path(); g.fill(); }
function poly(g, points, close = true) {
    points.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
    if (close) g.closePath();
}
function font(g, size) { g.font = `600 ${size}px ${MONO}`; g.textAlign = 'center'; g.textBaseline = 'middle'; }

// ---------------------------------------------------------------- red spectrum
const DEEP = [74, 4, 14], HOT = [248, 62, 58], WHITE = [255, 228, 230];
const PROFILES = {
    'red-spectrum': ['#5C0612', '#7D0A1D', '#B91C1C', '#DC2626', '#E11D48', '#F43F5E'],
    'blood-to-ember': ['#7D0A1D', '#B91C1C', '#C21807', '#EF4444'],
    'crimson-to-garnet': ['#991B1B', '#B91C1C', '#7D0A1D', '#5C0612'],
    'ruby-to-scarlet': ['#9F1239', '#E11D48', '#DC2626', '#EF4444'],
    'infrared-pulse': ['#5C0612', '#C21807', '#F43F5E', '#FCA5A5'],
};
const HUE_LIMIT = 18; // degrees either side of pure red

function toHsl(color) {
    const m = /^#?([0-9a-f]{6})$/i.exec(color);
    if (!m) throw new TypeError(`RauthBackground: "${color}" is not a #rrggbb colour`);
    const n = parseInt(m[1], 16), r = (n >> 16) / 255, g = ((n >> 8) & 255) / 255, b = (n & 255) / 255;
    const hi = max(r, g, b), lo = min(r, g, b), d = hi - lo, l = (hi + lo) / 2;
    let h = 0;
    if (d) h = hi === r ? (g - b) / d : hi === g ? (b - r) / d + 2 : (r - g) / d + 4;
    h = mod(h * 60 + 180, 360) - 180;
    // A colour outside the red family is pulled back to its edge.
    return [clamp(h, -HUE_LIMIT, HUE_LIMIT), d ? d / (1 - abs(2 * l - 1)) : 0, l];
}
function toRgb([h, s, l]) {
    const c = (1 - abs(2 * l - 1)) * s, m = l - c / 2, x = c * abs(h) / 60;
    return [c + m, (h > 0 ? x : 0) + m, (h < 0 ? x : 0) + m].map((v) => v * 255);
}

// A closed loop through the palette and back, interpolated in HSL inside the red wedge.
const LUT = 64;
function makeLut(palette) {
    const p = palette.map(toHsl), loop = p.concat(p.slice(1, -1).reverse());
    return Array.from({ length: LUT }, (_, i) => {
        const f = (i / LUT) * loop.length, a = loop[floor(f)], b = loop[(floor(f) + 1) % loop.length];
        const t = smooth(0, 1, f - floor(f));
        return toRgb(a.map((v, k) => lerp(v, b[k], t)));
    });
}
const mix3 = (a, b, t) => [lerp(a[0], b[0], t), lerp(a[1], b[1], t), lerp(a[2], b[2], t)];
function drift(lut, phase) {
    const f = mod(phase, 1) * LUT, i = floor(f) % LUT;
    return mix3(lut[i], lut[(i + 1) % LUT], f - floor(f));
}
// tier is luminance: 0 garnet, .5 the drifting shade, .8 hot, 1 white-hot. GLSL ink() mirrors this.
function tone(lut, phase, tier) {
    const d = drift(lut, phase);
    if (tier <= 0.5) return mix3(DEEP, d, max(tier, 0) * 2);
    const hot = mix3(d, HOT, min((tier - 0.5) / 0.3, 1) * 0.75);
    return tier <= 0.8 ? hot : mix3(hot, WHITE, min((tier - 0.8) / 0.2, 1));
}
const css = (c, a) => `rgba(${round(c[0])},${round(c[1])},${round(c[2])},${clamp(a).toFixed(3)})`;

// ---------------------------------------------------------------- preset registry
// 2D:     def(id, name, category, text, (w, h, r) => (g, t, dt, e) => draw)
// shader: def(id, name, category, text, glsl [, (w, h, r) => (u, t, dt, e) => fill u])
// e = { ink(tier, alpha, offset), spike(x, y, strength), mx, my, on }
const PRESETS = new Map();
const CATEGORIES = ['Ciphers & Esoteric Math', 'Intrusion Defense', 'Telemetry & Anomalies', 'Quantum, Liquid & Overflow'];
function def(id, name, category, text, make, uniforms) {
    PRESETS.set(id, { id, name, category, text, make, uniforms, shader: typeof make === 'string' });
}

// ================================================================ 1-8 ciphers and esoteric math
def('cipher-sigil-orrery', 'Cipher Sigil Orrery', 0, 'Cryptographic rings turn, then lock into alignment with a shockwave.', (w, h, r) => {
    const R = hypot(w, h) * 0.5, period = 12, turns = [1, -2, 1, -1, 2, -1, 1, -1];
    const rings = turns.map((k, i) => {
        const rad = R * (0.12 + i * 0.125), n = floor(rad * TAU / 34);
        return { rad, k, n, glyphs: Array.from({ length: n }, () => (r() < 0.3 ? SIGILS[floor(r() * SIGILS.length)] : HEX[floor(r() * 16)])), gap: r() * TAU };
    });
    let last = 0;
    return (g, t, dt, e) => {
        const p = fract(t / period), turn = smooth(0.06, 0.94, p), lock = exp(-p * 14) + smooth(0.95, 1, p);
        if (floor(t / period) !== last) { last = floor(t / period); e.spike(w / 2, h / 2, 0.7); }
        g.translate(w / 2 + (e.on ? (e.mx - w / 2) * 0.03 : 0), h / 2 + (e.on ? (e.my - h / 2) * 0.03 : 0));
        font(g, 13);
        rings.forEach((q, i) => {
            const a0 = turn * q.k * TAU / 2, off = i * 0.09;
            stroke(g, e.ink(0.35 + lock * 0.4, 0.4 + lock * 0.4, off), 1, () => {
                ring(g, 0, 0, q.rad + 13);
                const inner = max(q.rad - 13, 0); g.moveTo(cos(a0 + q.gap) * inner, sin(a0 + q.gap) * inner);
                g.arc(0, 0, inner, a0 + q.gap, a0 + q.gap + TAU * 0.8);
            });
            stroke(g, e.ink(0.55 + lock * 0.4, 0.55, off), 1, () => {
                for (let j = 0; j < q.n * 2; j++) {
                    const a = a0 + j / (q.n * 2) * TAU, l = j % 8 ? 4 : 10;
                    seg(g, cos(a) * (q.rad + 13), sin(a) * (q.rad + 13), cos(a) * (q.rad + 13 + l), sin(a) * (q.rad + 13 + l));
                }
            });
            q.glyphs.forEach((c, j) => {
                const a = a0 + j / q.n * TAU, hot = hash(j + i * 31, floor(t * 1.5)) > 0.95;
                g.save(); g.rotate(a); g.translate(0, -q.rad);
                g.fillStyle = e.ink(hot ? 0.9 : 0.5 + lock * 0.45, hot ? 1 : 0.35 + lock * 0.6 + 0.25 * sin(j * 0.7 + t), off);
                g.fillText(c, 0, 0); g.restore();
            });
        });
        // The key axis lights up while the rings are aligned.
        stroke(g, e.ink(0.9, lock * 0.8), 1.5, () => { for (let i = 0; i < 6; i++) seg(g, cos(i * PI / 3) * 24, sin(i * PI / 3) * 24, cos(i * PI / 3) * R * lock, sin(i * PI / 3) * R * lock); });
        if (p < 0.3) {
            const s = p / 0.3;
            stroke(g, e.ink(0.95, (1 - s) * 0.9), 5 * (1 - s) + 0.5, () => ring(g, 0, 0, s * R * 1.2));
            stroke(g, e.ink(0.6, (1 - s) * 0.3), 34 * (1 - s) + 1, () => ring(g, 0, 0, s * R * 1.14));
        }
        const s = 20 + 3 * sin(t * 2);
        stroke(g, e.ink(0.8, 0.9), 1.5, () => { ring(g, 0, 0, s * 0.45); for (const [n, a] of [[3, t * 0.2], [4, -t * 0.13]]) poly(g, Array.from({ length: n }, (_, i) => [cos(i * TAU / n + a) * s, sin(i * TAU / n + a) * s])); });
    };
});

def('zero-knowledge-veil', 'Zero-Knowledge Proof Veil', 0, 'Verification symbols appear only where translucent planes intersect.', (w, h, r) => {
    const D = hypot(w, h), step = 32;
    const planes = Array.from({ length: 7 }, (_, i) => ({ x: r(), y: r(), a: r() * TAU, va: (r() - 0.5) * 0.12, w: D * (0.16 + r() * 0.16), h: D * (0.1 + r() * 0.12), s: r() * 99, off: i / 7 }));
    let px = w / 2, py = h / 2;
    return (g, t, dt, e) => {
        px = lerp(px, e.on ? e.mx : w * (0.5 + 0.3 * sin(t * 0.11)), min(1, dt * 2)); py = lerp(py, e.on ? e.my : h * (0.5 + 0.3 * cos(t * 0.13)), min(1, dt * 2));
        const now = planes.map((p, i) => {
            const cx = i ? w * (p.x + 0.22 * sin(t * 0.09 + p.s)) : px, cy = i ? h * (p.y + 0.24 * cos(t * 0.07 + p.s * 2)) : py;
            const a = p.a + t * p.va, sq = 0.65 + 0.35 * sin(t * 0.17 + p.s);
            return { cx, cy, c: cos(a), s: sin(a), hw: p.w, hh: p.h * sq, off: p.off };
        });
        for (const p of now) {
            const c = [[-1, -1], [1, -1], [1, 1], [-1, 1]].map(([u, v]) => [p.cx + u * p.hw * p.c - v * p.hh * p.s, p.cy + u * p.hw * p.s + v * p.hh * p.c]);
            const l = g.createLinearGradient(c[0][0], c[0][1], c[2][0], c[2][1]);
            l.addColorStop(0, e.ink(0.5, 0.2, p.off)); l.addColorStop(0.5, e.ink(0.2, 0.05, p.off)); l.addColorStop(1, e.ink(0.4, 0.14, p.off));
            fill(g, l, () => poly(g, c));
            stroke(g, e.ink(0.55, 0.5, p.off), 1, () => poly(g, c));
        }
        font(g, 15);
        for (let y = step / 2, j = 0; y < h; y += step, j++) for (let x = step / 2, i = 0; x < w; x += step, i++) {
            let n = 0, edge = 1;
            for (const p of now) {
                const dx = x - p.cx, dy = y - p.cy, u = abs(dx * p.c + dy * p.s) / p.hw, v = abs(dy * p.c - dx * p.s) / p.hh;
                if (u < 1 && v < 1) { n++; edge = min(edge, (1 - max(u, v)) * 5); }
            }
            if (n < 2) continue;
            const k = hash(i, j), blink = 0.55 + 0.45 * sin(t * (0.6 + k) + k * 40);
            g.fillStyle = e.ink(n > 2 ? 0.86 : 0.6, clamp(edge) * blink * (n > 2 ? 1 : 0.7), k * 0.3);
            const m = floor(k * 97 + floor(t * 0.3 + k * 9));
            g.fillText(k > 0.45 ? SIGILS[m % SIGILS.length] : HEX[m % 16], x, y);
        }
    };
});

def('elliptic-curve-ghosting', 'Elliptic Curve Ghosting', 0, 'Point addition on a living elliptic curve, with drifting afterimages.', (w, h, r) => {
    const S = min(w, h) / 6.4, hold = 4.2, old = [];
    let a = -2, b = 1, P = null, Q = null, sum = null, start = 0;
    const f = (x, A, B) => x * x * x + A * x + B;
    const curve = (g, A, B, dx) => {
        for (const s of [1, -1]) {
            let on = false;
            for (let x = -4; x < w / S; x += 0.035) {
                const v = f(x, A, B);
                if (v < 0) { on = false; continue; }
                const y = s * sqrt(v);
                if (abs(y) > h / S) { on = false; continue; }
                on ? g.lineTo(x * S + dx, y * S) : g.moveTo(x * S + dx, y * S); on = true;
            }
        }
    };
    const pick = () => { for (let i = 0; i < 40; i++) { const x = r() * 4.4 - 2.2, v = f(x, a, b); if (v > 0.02) return { x, s: r() < 0.5 ? 1 : -1 }; } return { x: 2.2, s: 1 }; };
    const at = (p) => ({ x: p.x, y: p.s * sqrt(max(0, f(p.x, a, b))) });
    const next = (t) => {
        P = pick();
        for (let i = 0; i < 30; i++) {
            Q = pick();
            const p = at(P), q = at(Q), m = (q.y - p.y) / (q.x - p.x), x = m * m - p.x - q.x;
            if (abs(q.x - p.x) > 0.4 && abs(x) < 3.4) break;
        }
        start = t; sum = null;
    };
    return (g, t, dt, e) => {
        a = -1.9 + 0.7 * sin(t * 0.07); b = 1.15 + 0.75 * sin(t * 0.093);
        if (!P || t - start > hold) next(t);
        g.translate(w * 0.46, h / 2);
        stroke(g, e.ink(0.3, 0.16), 1, () => { for (let i = -14; i < 15; i++) { seg(g, i * S / 1.5, -h, i * S / 1.5, h); seg(g, -w, i * S / 1.5, w, i * S / 1.5); } });
        for (let i = 6; i > 0; i--) stroke(g, e.ink(0.45, 0.34 - i * 0.045, i * 0.07), 1, () => curve(g, a - i * 0.16 * (1 + sin(t * 0.3)), b + i * 0.13, i * 7 * sin(t * 0.21)));
        stroke(g, e.ink(0.5, 0.16), 9, () => curve(g, a, b, 0));
        stroke(g, e.ink(0.76, 0.95), 1.8, () => curve(g, a, b, 0));
        old.forEach((o) => { o.age += dt; stroke(g, e.ink(0.5, 0.3 * (1 - o.age / 14), o.off), 1, () => { seg(g, -w, (o.y - o.m * o.x) * S - o.m * w, w, (o.y - o.m * o.x) * S + o.m * w); ring(g, o.x * S, o.y * S + o.age * 3, 5 + o.age * 2); }); });
        while (old.length && old[0].age > 14) old.shift();
        const p = at(P), q = at(Q), k = (t - start) / hold, m = (q.y - p.y) / (q.x - p.x || 1e-3), rx = m * m - p.x - q.x, ry = m * (rx - p.x) + p.y;
        const go = smooth(0.08, 0.45, k), flip = smooth(0.5, 0.72, k), fade = 1 - smooth(0.88, 1, k);
        const x0 = min(p.x, q.x, rx) - 0.5, x1 = max(p.x, q.x, rx) + 0.5, xe = lerp(x0, x1, go);
        stroke(g, e.ink(0.82, 0.85 * fade), 1.4, () => seg(g, x0 * S, (p.y + m * (x0 - p.x)) * S, xe * S, (p.y + m * (xe - p.x)) * S));
        if (flip > 0) { g.setLineDash([5, 5]); stroke(g, e.ink(0.9, 0.9 * fade), 1.4, () => seg(g, rx * S, ry * S, rx * S, lerp(ry, -ry, flip) * S)); g.setLineDash([]); }
        if (flip === 1 && !sum) { sum = true; e.spike(rx * S + w * 0.46, -ry * S + h / 2, 0.35); old.push({ x: rx, y: -ry, m, age: 0, off: r() }); }
        const dot = (x, y, s, al) => { fill(g, e.ink(0.7, al * 0.25), () => ring(g, x * S, y * S, s * 3.2)); fill(g, e.ink(0.96, al), () => ring(g, x * S, y * S, s)); };
        dot(p.x, p.y, 4, fade); dot(q.x, q.y, 4, fade);
        if (go === 1) dot(rx, ry, 3, fade * 0.7);
        if (sum) dot(rx, -ry, 5 + 3 * exp(-(k - 0.72) * 18), fade);
    };
});

def('hex-glyph-tide', 'Hex-Glyph Cascading Tide', 0, 'Horizontal and diagonal currents of hex glyphs that mutate in flight.', (w, h, r) => {
    const D = hypot(w, h), make = (n, len) => Array.from({ length: n }, (_, i) => ({ y: (i + r() * 0.6) / n, x: r(), v: (16 + r() * 60) * (r() < 0.3 ? -1 : 1), n: floor(len * (0.5 + r() * 0.8)), size: 9 + floor(r() * 5), id: r() * 999, off: r() * 0.4 }));
    const flat = make(max(12, floor(h / 11)), 15), slant = make(max(8, floor(D / 26)), 15);
    const run = (g, t, e, rows, W, H, dim) => {
        for (const s of rows) {
            font(g, s.size);
            const cw = s.size * 2.6, span = s.n * cw, total = W + span * 2, head = mod(s.x * total + t * s.v, total) - span;
            for (let i = 0; i < s.n; i++) {
                const x = head - Math.sign(s.v) * i * cw;
                if (x < -cw || x > W + cw) continue;
                const k = 1 - i / s.n, y = s.y * H + sin(x * 0.006 + t * 0.5 + s.id) * 11 + sin(x * 0.0021 - t * 0.31) * 20;
                const q = floor(t * (0.8 + hash(s.id, i) * 3) + i * 7.3);
                g.fillStyle = e.ink(i ? 0.22 + k * 0.55 : 0.97, (i ? k * k * 0.75 + 0.05 : 1) * dim, s.off + i * 0.03);
                g.fillText(hex(q, s.id + i) + hex(q + 5, s.id - i) + hex(q + 9, i), x, y);
            }
        }
    };
    return (g, t, dt, e) => {
        run(g, t, e, flat, w, h, 0.95);
        g.translate(w / 2, h / 2); g.rotate(-0.42); g.translate(-D / 2, -D / 2);
        run(g, t * 1.25, e, slant, D, D, 0.5);
    };
});

def('polyalphabetic-rotor', 'Polyalphabetic Rotor Matrix', 0, 'Stepping cipher tumblers that flash ember when the keystreams meet.', (w, h, r) => {
    const cw = 44, ch = 30, cols = Array.from({ length: Math.ceil(w / cw) + 1 }, (_, i) => ({ id: r() * 500, rate: 0.35 + (i % 5) * 0.17 + r() * 0.1, dir: i % 3 ? 1 : -1 }));
    let beat = 0;
    return (g, t, dt, e) => {
        const p = fract(t / 7), sync = exp(-p * 9), mid = h / 2 + 40 * sin(t * 0.1);
        if (floor(t / 7) !== beat) { beat = floor(t / 7); e.spike(w * hash(beat), mid, 0.5); }
        font(g, 17);
        cols.forEach((c, i) => {
            const x = (i + 0.5) * cw, k = t * c.rate, pos = (floor(k) + smooth(0.6, 1, fract(k))) * c.dir;
            const near = e.on ? exp(-pow((x - e.mx) / 110, 2)) : 0, wave = exp(-pow((x / w - p * 1.6) * 7, 2));
            stroke(g, e.ink(0.3, 0.28, i * 0.02), 1, () => seg(g, i * cw, 0, i * cw, h));
            for (let j = floor(-mid / ch) - 1; j * ch + mid < h + ch; j++) {
                const y = mid + (j - fract(pos)) * ch, row = j + floor(pos), d = abs(y - mid) / h, v = hash(c.id + 3, row);
                const key = exp(-pow((y - mid) / 17, 2)), al = (0.1 + v * v * 0.55) * (1 - d * 1.1) + key * 0.55 + near * 0.25 + key * sync * 0.4;
                if (al < 0.07) continue;
                g.fillStyle = e.ink(0.32 + v * 0.25 + key * (0.25 + sync * 0.25 + wave * 0.2) + near * 0.15, al, i * 0.02 + d * 0.3);
                g.fillText(v > 0.86 ? SIGILS[floor(hash(row, c.id) * SIGILS.length)] : hex(row, c.id), x, y);
            }
        });
        const l = g.createLinearGradient(0, 0, w, 0), a = clamp(p * 1.6);
        l.addColorStop(0, e.ink(0.6, 0.3 + sync * 0.6)); l.addColorStop(a, e.ink(0.95, 0.9)); l.addColorStop(1, e.ink(0.5, 0.25 + sync * 0.6));
        stroke(g, l, 1.2 + sync * 2, () => { seg(g, 0, mid - 17, w, mid - 17); seg(g, 0, mid + 17, w, mid + 17); });
        fill(g, e.ink(0.7, 0.05 + sync * 0.22), () => g.rect(0, mid - 17, w, 34));
    };
});

def('steganographic-oracle', 'Steganographic Static Oracle', 0, 'Film grain that briefly condenses into hidden sigils.', `
float ngon(vec2 p, float n, float a) { float t = atan(p.y, p.x) + a, s = TAU / n; return cos(floor(.5 + t / s) * s - t) * length(p); }
float sigil(vec2 p, float id, float t) {
    float a = t * .12 * (hash(vec2(id, 4.)) - .5) * 4., n = 4. + floor(hash(vec2(id, 1.)) * 4.), d = abs(length(p) - .42);
    d = min(d, abs(ngon(p, n, a) - .21)); d = min(d, abs(ngon(p, n, a + PI / n) - .21));
    d = min(d, abs(length(p) - .1 - .05 * hash(vec2(id, 2.))));
    vec2 q = rot(a) * p; float bar = max(abs(q.x), abs(q.y) - .5); d = min(d, bar);
    float ticks = abs(fract(atan(p.y, p.x) / TAU * 24.) - .5) * .1; d = min(d, max(abs(length(p) - .47) - .025, ticks - .012));
    return d;
}
vec3 fx(vec2 p, vec2 q) {
    float fr = floor(uT * 15.), g = hash(floor(p / 1.5) + fr * 17.3), sig = 0., near = 0.;
    for (int i = 0; i < 5; i++) {
        float f = float(i), life = uT * .13 + f * .37, id = floor(life) + f * 13., k = fract(life);
        vec2 c = (vec2(hash(vec2(id, 7.)), hash(vec2(id, 8.))) * .9 + .05 - .5) * uR / min(uR.x, uR.y);
        float sz = .32 + .4 * hash(vec2(id, 9.)), d = sigil((q - c) / sz, id, uT) * sz;
        float env = smoothstep(.1, .35, k) * smoothstep(.85, .55, k);
        sig += smoothstep(.007, .001, d) * env; near += exp(-d * 34.) * env * .4;
    }
    float roll = exp(-pow(fract(p.y / uR.y - uT * .07) * 9. - 4.5, 2.)), blotch = noise(q * 3. + uT * .1) * .5 + .5;
    float dots = step(.988, hash(floor(p / 4.) + floor(uT * 3.))) ;
    float a = g * g * g * (.1 + .2 * blotch + roll * .16) + dots * .4 + clamp(sig, 0., 1.) * smoothstep(.12, .75, g + .28) + near * g * .6;
    return vec3(.2 + g * .22 + sig * .45 + dots * .3, a, blotch * .3 + near * .2);
}`);

def('prime-sieve', 'Prime-Sieve Constellation', 0, 'An Ulam spiral of primes, linked where they neighbour each other.', (w, h, r) => {
    const gap = 33, side = Math.ceil(hypot(w, h) / gap) | 1, N = side * side, comp = new Uint8Array(N + 1), nodes = [], at = new Map(), links = [];
    for (let i = 2; i * i <= N; i++) if (!comp[i]) for (let j = i * i; j <= N; j += i) comp[j] = 1;
    let x = 0, y = 0, dx = 1, dy = 0, run = 1, left = 1, leg = 0;
    for (let n = 1; n <= N; n++) {
        if (n > 1 && !comp[n]) { at.set(x + ',' + y, nodes.length); nodes.push({ x: x * gap, y: y * gap, n, k: n / N, twin: n % 6 === 1 && !comp[n - 2], ph: r() * TAU }); }
        x += dx; y += dy;
        if (!--left) { [dx, dy] = [dy, -dx]; if (++leg % 2 === 0) run++; left = run; }
    }
    nodes.forEach((p, i) => { for (const [a, b] of [[1, 1], [1, -1], [2, 0], [0, 2], [2, 2], [2, -2]]) { const j = at.get((p.x / gap + a) + ',' + (p.y / gap + b)); if (j !== undefined) links.push([p, nodes[j], abs(a) + abs(b) > 2]); } });
    return (g, t, dt, e) => {
        const a = t * 0.02, wave = fract(t * 0.085);
        const mx = e.mx - w / 2, my = e.my - h / 2, ux = mx * cos(a) + my * sin(a), uy = my * cos(a) - mx * sin(a);
        g.translate(w / 2, h / 2); g.rotate(a);
        const heat = (p) => exp(-pow((sqrt(p.k) - wave * 1.2) * 11, 2)) + (e.on ? exp(-(pow(p.x - ux, 2) + pow(p.y - uy, 2)) / 14000) : 0);
        const heats = new Map(nodes.map((p) => [p, heat(p)])), bins = [[], [], [], []];
        for (const l of links) bins[min(3, floor((heats.get(l[0]) + heats.get(l[1])) * 1.8 + (l[2] ? 0 : 0.35)))].push(l);
        bins.forEach((b, i) => stroke(g, e.ink(0.3 + i * 0.2, 0.2 + i * 0.22, i * 0.1), 0.8 + i * 0.25, () => b.forEach((l) => seg(g, l[0].x, l[0].y, l[1].x, l[1].y))));
        for (const p of nodes) {
            const k = min(1, heats.get(p)), s = (p.twin ? 3 : 1.7) + k * 2.2;
            if (k > 0.35) fill(g, e.ink(0.7, k * 0.2, p.k), () => ring(g, p.x, p.y, s * 3.6));
            fill(g, e.ink(0.45 + (p.twin ? 0.2 : 0) + k * 0.33, 0.5 + 0.3 * sin(t + p.ph) + k * 0.4, p.k), () => ring(g, p.x, p.y, s));
        }
    };
});

def('lattice-tesseract', 'Lattice-Key Tesseract (4D)', 0, 'A 4D hypercube with noisy post-quantum lattice vertices.', (w, h, r) => {
    const S = min(w, h) * 0.5, V = Array.from({ length: 16 }, (_, i) => [i & 1, i >> 1 & 1, i >> 2 & 1, i >> 3 & 1].map((v) => v * 2 - 1)), E = [];
    for (let i = 0; i < 16; i++) for (let b = 0; b < 4; b++) if (!(i >> b & 1)) E.push([i, i | 1 << b, b]);
    const grid = []; for (let i = -3; i <= 3; i++) for (let j = -2; j <= 2; j++) for (let k = -2; k <= 2; k++) grid.push([i * 0.95, j * 0.95, k * 0.95, r() * 2 - 1]);
    let yaw = 0, pit = 0;
    return (g, t, dt, e) => {
        yaw = lerp(yaw, e.on ? (e.mx / w - 0.5) * 1.6 : 0, min(1, dt * 2)); pit = lerp(pit, e.on ? (e.my / h - 0.5) * 1.6 : 0, min(1, dt * 2));
        const rot = (v, i, j, a) => { const c = cos(a), s = sin(a), x = v[i], y = v[j]; v[i] = x * c - y * s; v[j] = x * s + y * c; };
        const put = (p, m, n) => {
            const v = p.map((q, i) => q * m + n * noise(q * 3 + i * 9, t * 0.5, p[(i + 1) % 4] * 5));
            rot(v, 0, 3, t * 0.23); rot(v, 1, 2, t * 0.17 + pit); rot(v, 2, 3, t * 0.13); rot(v, 0, 2, t * 0.1 + yaw);
            const k = 1 / (2.7 - v[3] * 0.62), d = 1 / (3 - v[2] * k * 1.4);
            return [v[0] * k * d * S * 4.1, v[1] * k * d * S * 4.1, clamp((d - 0.24) * 4.5)];
        };
        g.translate(w / 2, h / 2);
        for (const p of grid) { const q = put(p, 1.5, 0.12); fill(g, e.ink(0.4, 0.15 + q[2] * 0.5, p[3] * 0.2), () => ring(g, q[0], q[1], 1 + q[2] * 1.6)); }
        [[1.75, 0.16, 0.4], [1, 0.09, 1], [0.5, 0.05, 0.6]].forEach(([m, n, al], lay) => {
            const P = V.map((v) => put(v, m, n));
            E.forEach(([a, b, axis], i) => {
                const A = P[a], B = P[b], z = (A[2] + B[2]) / 2;
                if (lay === 1) stroke(g, e.ink(0.5, 0.1 * z, axis * 0.12), 8, () => seg(g, A[0], A[1], B[0], B[1]));
                stroke(g, e.ink(0.4 + z * 0.4, (0.2 + z * 0.8) * al, axis * 0.12 + lay * 0.2), 0.7 + z * 1.6, () => seg(g, A[0], A[1], B[0], B[1]));
                const s = fract(t * 0.35 + i * 0.13); // a key bit travels along each edge
                if (lay === 1 && i % 2) fill(g, e.ink(0.92, z), () => ring(g, lerp(A[0], B[0], s), lerp(A[1], B[1], s), 2.2));
            });
            for (const p of P) { fill(g, e.ink(0.6, 0.22 * al), () => ring(g, p[0], p[1], 4 + p[2] * 7)); fill(g, e.ink(0.86, al), () => ring(g, p[0], p[1], 1.4 + p[2] * 2.4)); }
        });
    };
});

// ================================================================ 9-16 intrusion defense
def('aegis-hex-barrier', 'Aegis Hex-Barrier', 1, 'A hex shield that fractures on impact and heals itself.', `
vec4 cell(vec2 p) {
    const vec2 s = vec2(1., 1.7320508); vec2 h = s * .5, a = mod(p, s) - h, b = mod(p - h, s) - h, g = dot(a, a) < dot(b, b) ? a : b;
    return vec4(g, p - g);
}
vec3 fx(vec2 p, vec2 q) {
    float sz = 46.; vec4 c = cell(p / sz); vec2 mid = c.zw * sz; float id = hash(floor(c.zw * 7. + .5)), hit = 0., wave = 0., crack = 0.;
    for (int i = 0; i < 8; i++) {
        vec4 u = uD[i]; if (u.w <= 0.) continue;
        float d = distance(mid, u.xy), dp = distance(p, u.xy), age = u.z, k = exp(-age * 1.1) * u.w;
        wave += exp(-pow((d - age * 430.) / 38., 2.)) * exp(-age * 1.5) * u.w; hit += exp(-d / 95.) * k;
        float an = atan(p.y - u.y, p.x - u.x), jag = noise(vec2(an * 5., i)) * .5 + noise(vec2(dp * .03, an * 3.)) * .3;
        crack += smoothstep(.09, .0, abs(fract(an / TAU * 9. + jag) - .5) * dp / 60.) * smoothstep(190., 20., dp) * smoothstep(1.7, .1, age) * u.w;
    }
    vec2 g = c.xy + (vec2(hash(c.zw), hash(c.zw + 9.)) - .5) * min(hit, 1.) * .3; g *= 1. + hit * .22;
    vec2 ag = abs(g); float e = .5 - max(ag.x, dot(ag, vec2(.5, .8660254))), line = smoothstep(.045, .012, abs(e - .025)), glow = exp(-max(e, 0.) * 11.);
    float breathe = .5 + .5 * sin(uT * .5 + id * TAU + mid.x * .004), inside = step(0., e), lit = step(.93, id) * breathe;
    float cur = uM.z * exp(-distance(mid, uM.xy) / 120.);
    float t = .12 + line * .2 + wave * .55 + hit * .4 + lit * .2 + cur * .25 + crack * .6;
    float a = inside * (.05 + breathe * .07 + lit * .16) + line * (.2 + .14 * breathe) + glow * (.07 + cur * .5) + wave * (.12 + line * .9) + hit * glow + crack * .9;
    return vec3(t, a, id * .22 + mid.y / uR.y * .2);
}`, (w, h, r) => {
    const hits = Array.from({ length: 8 }, (_, i) => [r() * w, r() * h, i < 3 ? 0.3 + i : 9, i < 3 ? 1 : 0]);
    let wait = 0.8, n = 0;
    return (u, t, dt, e) => {
        if ((wait -= dt) < 0) { wait = 0.7 + r() * 1.7; const q = hits[n++ % 8]; q[0] = r() * w; q[1] = r() * h; q[2] = 0; q[3] = 0.55 + r() * 0.45; e.spike(q[0], q[1], q[3]); }
        hits.forEach((q, i) => { q[2] += dt; if (q[2] > 4) q[3] = 0; u.set(q, i * 4); });
    };
});

def('packet-shatter', 'Packet Shatter Membrane', 1, 'Trusted packets glide through a veil; hostile ones shatter into embers.', (w, h, r) => {
    const wall = w * 0.6, n = clamp(floor(w * h / 13000), 40, 170), bits = [], hits = [];
    const spawn = (p, x) => Object.assign(p, { bad: r() < 0.26, x, y: r() * h, v: 0, z: 0.4 + r() * 0.6, id: r() * 99, ok: x > wall });
    const ps = Array.from({ length: n }, () => { const p = spawn({}, r() * w); if (p.ok) p.bad = false; return p; });
    const veil = (y, t) => wall + sin(y * 0.008 + t * 0.7) * 16 + sin(y * 0.021 - t) * 6 + hits.reduce((s, q) => s + q.k * 42 * exp(-pow((y - q.y) / 46, 2)) * cos(q.age * 13), 0);
    return (g, t, dt, e) => {
        for (const q of hits) { q.age += dt; q.k *= exp(-dt * 3.2); }
        while (hits.length && hits[0].k < 0.02) hits.shift();
        for (const p of ps) {
            p.x += (p.bad ? 560 : 150) * p.z * dt;
            const vx = veil(p.y, t);
            if (p.bad && p.x > vx - 4) {
                hits.push({ y: p.y, k: p.z, age: 0 }); if (hits.length > 14) hits.shift(); e.spike(vx, p.y, 0.4 * p.z);
                for (let i = 0; i < 16 && bits.length < 420; i++) { const a = (r() - 0.5) * 2.9 + (r() < 0.78 ? PI : 0), v = 60 + r() * 340 * p.z; bits.push({ x: vx, y: p.y, vx: cos(a) * v, vy: sin(a) * v, l: 1, d: 0.6 + r() * 1.1 }); }
                spawn(p, -60 - r() * w * 0.35); continue;
            }
            if (!p.ok && p.x > vx) { p.ok = true; p.lit = 1; }
            if (p.x > w + 80) { spawn(p, -80); p.lit = 0; }
            p.lit = max(0, (p.lit || 0) - dt * 0.8);
            if (p.bad) stroke(g, e.ink(0.86, 0.95 * p.z, p.id), 1 + p.z, () => { g.moveTo(p.x, p.y); for (let i = 1; i < 7; i++) g.lineTo(p.x - i * 11 * p.z, p.y + (hash(p.id + i, floor(t * 26)) - 0.5) * 15); });
            else {
                stroke(g, e.ink(0.4 + p.lit * 0.4, 0.75 * p.z, p.id * 0.004), 1.6 * p.z + 0.4, () => seg(g, p.x - 34 * p.z, p.y, p.x, p.y));
                fill(g, e.ink(0.6 + p.lit * 0.3, 0.9 * p.z), () => g.rect(p.x - 2, p.y - 2, 4, 4));
                if (p.lit > 0) stroke(g, e.ink(0.6, p.lit * 0.5), 1, () => ring(g, p.x, p.y, (1 - p.lit) * 26));
            }
        }
        const path = (o) => { for (let y = -10; y <= h + 10; y += 9) y < 0 ? g.moveTo(veil(y, t) + o, y) : g.lineTo(veil(y, t) + o, y); };
        stroke(g, e.ink(0.5, 0.09), 46, () => path(0)); stroke(g, e.ink(0.6, 0.2), 14, () => path(0));
        for (const o of [-9, 9, 17]) stroke(g, e.ink(0.5, 0.35), 0.8, () => path(o));
        stroke(g, e.ink(0.84, 0.95), 1.8, () => path(0));
        for (const q of hits) stroke(g, e.ink(0.9, q.k), 1.5, () => ring(g, veil(q.y, t), q.y, q.age * 120));
        for (let i = bits.length; i--;) {
            const b = bits[i]; b.l -= dt * b.d; if (b.l <= 0) { bits[i] = bits[bits.length - 1]; bits.pop(); continue; }
            b.vx *= 1 - dt * 0.9; b.vy += 190 * dt; b.x += b.vx * dt; b.y += b.vy * dt;
            stroke(g, e.ink(0.45 + b.l * 0.5, b.l, 0.2), 0.8 + b.l * 1.4, () => seg(g, b.x, b.y, b.x - b.vx * 0.032, b.y - b.vy * 0.032));
        }
    };
});

def('brute-force-horizon', 'Brute-Force Event Horizon', 1, 'A singularity drags attack shards into orbit and annihilates them.', (w, h, r) => {
    const R = min(w, h) * 0.13, far = hypot(w, h) * 0.6, tilt = 0.42, flashes = [];
    const spawn = (p, a) => Object.assign(p, { r: a ? far * (0.9 + r() * 0.3) : R + r() * far, a: r() * TAU, hot: r() < 0.3, s: 0.6 + r() * 0.9, id: r() });
    const ps = Array.from({ length: clamp(floor(w * h / 5200), 90, 400) }, () => spawn({}));
    let cx = w / 2, cy = h / 2;
    return (g, t, dt, e) => {
        cx = lerp(cx, w / 2 + (e.on ? (e.mx - w / 2) * 0.12 : 0), min(1, dt)); cy = lerp(cy, h / 2 + (e.on ? (e.my - h / 2) * 0.12 : 0), min(1, dt));
        g.translate(cx, cy); g.rotate(-0.22);
        const halo = g.createRadialGradient(0, 0, R * 0.9, 0, 0, R * 4.4);
        halo.addColorStop(0, e.ink(0.6, 0.5)); halo.addColorStop(0.25, e.ink(0.35, 0.2)); halo.addColorStop(1, e.ink(0.1, 0));
        fill(g, halo, () => ring(g, 0, 0, R * 4.4));
        const xy = (rr, a) => { const k = smooth(R, R * 5, rr); return [cos(a) * rr, sin(a) * rr * lerp(tilt, 0.72, k)]; };
        for (const p of ps) {
            const w0 = 58 / (p.r + 12) * sqrt(R / 40) * p.s; p.a += w0 * dt * 3.4; p.r -= (12 + 5200 / (p.r + 30)) * dt * p.s * (R / 100 + 0.4);
            if (p.r < R * 1.02) { if (p.hot && flashes.length < 12) { flashes.push({ a: p.a, l: 1 }); if (r() < 0.25) e.spike(cx + cos(p.a) * R, cy + sin(p.a) * R * tilt, 0.35); } spawn(p, true); continue; }
            const k = 1 - clamp((p.r - R) / (far * 0.8)), len = 0.09 + k * k * 0.75;
            stroke(g, e.ink((p.hot ? 0.58 : 0.34) + k * k * 0.36, 0.2 + k * 0.75, p.id * 0.3), (p.hot ? 1.2 : 0.8) + k * 1.3, () => {
                for (let i = 0; i < 7; i++) { const q = xy(p.r + i * k * 2.2, p.a - len * i / 6); i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1]); }
            });
        }
        for (let i = 0; i < 9; i++) stroke(g, e.ink(0.8 - i * 0.05, 0.5 - i * 0.045, i * 0.04), 2.4 - i * 0.2, () => g.ellipse(0, 0, R * (1.22 + i * 0.13), R * (1.22 + i * 0.13) * tilt, 0, t * (0.9 - i * 0.07), t * (0.9 - i * 0.07) + TAU * (0.5 + 0.4 * hash(i))));
        g.globalCompositeOperation = 'destination-out'; fill(g, '#000', () => ring(g, 0, 0, R)); g.globalCompositeOperation = 'source-over';
        stroke(g, e.ink(0.6, 0.3), 12, () => ring(g, 0, 0, R * 1.03)); stroke(g, e.ink(0.95, 0.95), 2.2, () => ring(g, 0, 0, R * 1.02));
        stroke(g, e.ink(0.88, 0.9), 3, () => g.ellipse(0, 0, R * 1.5, R * 1.5 * tilt * 0.6, 0, 0.12, PI - 0.12)); // the disk passes in front
        for (let i = flashes.length; i--;) { const f = flashes[i]; f.l -= dt * 2.4; if (f.l <= 0) { flashes.splice(i, 1); continue; } fill(g, e.ink(0.98, f.l * 0.9), () => ring(g, cos(f.a) * R * 1.03, sin(f.a) * R * 1.03, 2 + (1 - f.l) * 13)); }
    };
});

def('honeypot-web', 'Honeypot Parasite Web', 1, 'Decoy filaments snare fast rogues and drain them dark.', (w, h, r) => {
    const nodes = Array.from({ length: clamp(floor(w * h / 62000), 9, 26) }, () => ({ x: r() * w, y: r() * h, s: r() * 99, full: 0 })), pairs = [];
    nodes.forEach((a, i) => nodes.map((b, j) => [hypot(a.x - b.x, a.y - b.y), j]).sort((p, q) => p[0] - q[0]).slice(1, 5).forEach(([, j]) => { if (!pairs.some((p) => p[0] === j && p[1] === i)) pairs.push([i, j, r() * 99]); }));
    const spawn = (p) => { const a = r() * TAU; return Object.assign(p, { x: w / 2 + cos(a) * w * 0.62, y: h / 2 + sin(a) * h * 0.62, a: a + PI + (r() - 0.5) * 1.1, v: 260 + r() * 260, l: 1, by: null, id: r() * 99, tr: [] }); };
    const rogues = Array.from({ length: 12 }, () => { const p = spawn({}); p.x = r() * w; p.y = r() * h; return p; });
    return (g, t, dt, e) => {
        const P = nodes.map((n) => { n.full = max(0, n.full - dt * 0.35); return [n.x + 26 * sin(t * 0.31 + n.s), n.y + 26 * cos(t * 0.27 + n.s * 2)]; });
        for (const [i, j, s] of pairs) for (let k = -1; k < 2; k++) {
            const [ax, ay] = P[i], [bx, by] = P[j], heat = max(nodes[i].full, nodes[j].full), nx = by - ay, ny = ax - bx, b = 0.16 * sin(t * 0.5 + s + k * 1.9), c = 0.16 * cos(t * 0.37 + s * 2 + k);
            stroke(g, e.ink(0.34 + heat * 0.35 + (k ? 0 : 0.12), (k ? 0.3 : 0.6) + heat * 0.3, s * 0.01), k ? 0.7 : 1.3, () => { g.moveTo(ax, ay); g.bezierCurveTo(lerp(ax, bx, 0.33) + nx * b, lerp(ay, by, 0.33) + ny * b, lerp(ax, bx, 0.66) + nx * c, lerp(ay, by, 0.66) + ny * c, bx, by); });
        }
        P.forEach(([x, y], i) => {
            const n = nodes[i], lure = 0.5 + 0.5 * sin(t * 1.3 + n.s);
            fill(g, e.ink(0.45, 0.08 + n.full * 0.12), () => ring(g, x, y, 14 + lure * 9 + n.full * 16)); fill(g, e.ink(0.62 + n.full * 0.3, 0.9), () => ring(g, x, y, 3.2 + lure * 1.6 + n.full * 3));
            stroke(g, e.ink(0.5, 0.4), 0.9, () => { for (let k = 0; k < 7; k++) { const a = k * TAU / 7 + n.s + 0.3 * sin(t + k), l = 20 + 13 * sin(t * 0.8 + k * 2 + n.s); g.moveTo(x, y); g.quadraticCurveTo(x + cos(a + 0.6) * l * 0.7, y + sin(a + 0.6) * l * 0.7, x + cos(a) * l, y + sin(a) * l); } });
        });
        for (const p of rogues) {
            if (!p.by) { const i = P.findIndex(([x, y]) => hypot(x - p.x, y - p.y) < 105); if (i >= 0 && p.l === 1) { p.by = i + 1; e.spike(p.x, p.y, 0.4); } }
            if (p.by) {
                const [x, y] = P[p.by - 1]; p.v *= exp(-dt * 2.6); p.l -= dt * 0.45; nodes[p.by - 1].full = min(1, nodes[p.by - 1].full + dt * 0.8);
                p.x = lerp(p.x, x, dt * 0.9); p.y = lerp(p.y, y, dt * 0.9); p.a += dt * 3 * sin(p.id + t * 5);
                for (let k = 0; k < 5; k++) stroke(g, e.ink(0.72, p.l * 0.7, 0.1), 1, () => { const a = k * TAU / 5 + p.id; g.moveTo(x, y); g.quadraticCurveTo((x + p.x) / 2 + cos(a) * 32, (y + p.y) / 2 + sin(a) * 32, p.x + cos(a) * 6, p.y + sin(a) * 6); });
            }
            p.x += cos(p.a) * p.v * dt; p.y += sin(p.a) * p.v * dt; p.tr.push([p.x, p.y]); if (p.tr.length > 16) p.tr.shift();
            if (p.l <= 0 || p.x < -w * 0.2 || p.x > w * 1.2 || p.y < -h * 0.2 || p.y > h * 1.2) { spawn(p); continue; }
            stroke(g, e.ink(0.35 + p.l * 0.5, p.l), 1.8, () => poly(g, p.tr, false)); fill(g, e.ink(0.4 + p.l * 0.6, p.l), () => ring(g, p.x, p.y, 3));
        }
    };
});

def('buffer-overflow-dam', 'Buffer-Overflow Dam', 1, 'Memory blocks surge against a ruby barrier and briefly spill.', (w, h, r) => {
    const cw = 36, ch = 17, cols = Math.ceil(w / cw) + 1, dam = h * 0.4, load = new Float32Array(cols), bump = new Float32Array(cols), bits = [];
    let cool = 1;
    return (g, t, dt, e) => {
        cool -= dt; font(g, 9);
        const bins = [[], [], [], [], []];
        for (let i = 0; i < cols; i++) {
            const x = i * cw, surge = 0.62 + 0.3 * noise(i * 0.13 - t * 0.35, t * 0.16) + 0.3 * max(0, noise(i * 0.07 + t * 0.5, 7.7, t * 0.21)) + (e.on ? 0.3 * exp(-pow((x - e.mx) / 130, 2)) : 0);
            load[i] = lerp(load[i] || surge, surge, min(1, dt * 3)); bump[i] = max(0, bump[i] - dt * 1.7);
            if (load[i] > 0.98 && !bump[i]) {
                bump[i] = 1; if (cool < 0) { e.spike(x, dam, 0.7); cool = 1.2; }
                for (let k = 0; k < 6 && bits.length < 240; k++) bits.push({ x: x + r() * cw, y: dam - 4, vx: (r() - 0.5) * 110, vy: -90 - r() * 230, l: 1, c: HEX[floor(r() * 16)] + HEX[floor(r() * 16)] });
            }
            const top = lerp(h, dam, min(1, load[i]));
            for (let y = h - ch, j = 0; y > dam + 2; y -= ch, j++) {
                const v = hash(i, j), full = y >= top;
                if (!full && v < 0.55) continue;
                const near = full ? clamp(1 - (y - dam) / (h - dam)) : 0, b = full ? 1 + min(3, floor(near * load[i] * 2.7 + v * 0.8)) : 0;
                bins[b].push(x + 1.5, y + 1.5);
                if (full && v > 0.72) { g.fillStyle = e.ink(0.5 + near * 0.35, 0.8); g.fillText(hex(i + floor(t * 2 + v * 9), j) + hex(j, i + floor(t * 2)), x + cw / 2, y + ch / 2 + 0.5); }
            }
        }
        bins.forEach((b, k) => {
            const path = () => { for (let i = 0; i < b.length; i += 2) g.rect(b[i], b[i + 1], cw - 3, ch - 3); };
            if (k) fill(g, e.ink(0.06 + k * 0.1, 0.1 + k * 0.085, k * 0.08), path);
            stroke(g, e.ink(0.22 + k * 0.12, 0.22 + k * 0.14, k * 0.08), 0.8, path);
        });
        const line = () => { for (let i = 0; i <= cols; i++) { const x = i * cw, y = dam - (bump[min(i, cols - 1)] * 24 + max(0, load[min(i, cols - 1)] - 0.8) * 34); i ? g.lineTo(x, y) : g.moveTo(-cw, y); } };
        stroke(g, e.ink(0.5, 0.13), 34, line); stroke(g, e.ink(0.6, 0.3), 11, line); stroke(g, e.ink(0.88, 1), 2.4, line);
        font(g, 12);
        for (let i = bits.length; i--;) {
            const b = bits[i]; b.l -= dt * 0.75; b.vy += 330 * dt; b.x += b.vx * dt; b.y += b.vy * dt;
            if (b.l <= 0 || (b.vy > 0 && b.y > dam)) { bits[i] = bits[bits.length - 1]; bits.pop(); continue; }
            g.fillStyle = e.ink(0.65 + b.l * 0.33, b.l); g.fillText(b.c, b.x, b.y);
        }
    };
});

def('zero-day-quarantine', 'Zero-Day Quarantine Cells', 1, 'Anomalous Voronoi cells flare, get sealed and are purged.', `
vec2 seed(vec2 c) { return .5 + .38 * sin(uT * .25 + TAU * vec2(hash(c), hash(c + 31.7))); }
vec3 fx(vec2 p, vec2 q) {
    vec2 u = p / 104., n = floor(u), f = fract(u), mg, mr; float md = 9., bd = 9.;
    for (int j = -1; j < 2; j++) for (int i = -1; i < 2; i++) { vec2 g = vec2(i, j), r = g + seed(n + g) - f; float d = dot(r, r); if (d < md) { md = d; mr = r; mg = g; } }
    for (int j = -2; j < 3; j++) for (int i = -2; i < 3; i++) { vec2 g = mg + vec2(i, j), r = g + seed(n + g) - f; if (dot(mr - r, mr - r) > .0001) bd = min(bd, dot(.5 * (mr + r), normalize(r - mr))); }
    vec2 id = n + mg; float h = hash(id + 3.3), life = uT * .11 + h * 7., k = fract(life), sick = step(.74, hash(id + floor(life) * 1.7));
    if (uM.z > .5 && distance(p, uM.xy) < 60.) { sick = 1.; k = .3; }
    float flare = sick * smoothstep(0., .12, k) * smoothstep(.5, .36, k), seal = sick * smoothstep(.3, .42, k) * smoothstep(1., .8, k), purge = sick * smoothstep(.5, .85, k);
    float pulse = .5 + .5 * sin(uT * 7. + h * 20.), d = sqrt(md), edge = smoothstep(.03, .008, bd), wall = smoothstep(.085, .07, bd) * smoothstep(.045, .06, bd), core = smoothstep(.085, .03, d);
    float veins = smoothstep(.13, .0, abs(noise(p * .035 + h * 50. + uT * .4))) * flare;
    float sweep = sick * exp(-pow((d - purge * .9) * 13., 2.)) * step(.01, purge) * (1. - purge);
    float t = .14 + edge * .2 + core * .26 + flare * (.24 + pulse * .2) + wall * seal * .55 + sweep * .55 + veins * .2;
    float a = .05 + h * .07 + edge * .3 + core * .5 + exp(-bd * 9.) * .08 + flare * (.14 + .3 * pulse * exp(-d * 3.)) + veins * .4 + wall * seal * .95 + sweep * .8;
    return vec3(t, a * (1. - purge * (1. - edge) * .7), h * .28);
}`);

def('ddos-surge-breaker', 'DDoS Surge Breaker', 1, 'Violent surges break into calm laminar lines.', (w, h, r) => {
    const n = clamp(floor(h / 21), 14, 50), rows = Array.from({ length: n }, (_, i) => ({ y: (i + 0.5) / n, s: r() * 50 }));
    let beat = 0;
    return (g, t, dt, e) => {
        const wall = w * 0.56 + 14 * sin(t * 0.6), rate = 0.42, b = floor(t * rate);
        if (b !== beat) { beat = b; e.spike(wall, h * hash(b), 0.6); }
        rows.forEach((q, i) => {
            const y0 = q.y * h, pts = [];
            for (let x = -10; x <= w + 12; x += 9) {
                const u = (x - wall) / w, calm = smooth(-0.13, 0.06, u), front = fract(t * rate - x / w * 0.9 - 0.08 * noise(i * 0.2, t)), burst = exp(-front * 4.2) * (1 - front);
                const wild = (noise(x * 0.012 - t * 2.1, i * 0.35, t * 0.5) * 42 + noise(x * 0.045 - t * 5, i * 0.9 + q.s) * 26) * (0.25 + burst * 2);
                const cur = e.on ? 22 * exp(-(pow(x - e.mx, 2) + pow(y0 - e.my, 2)) / 9000) * Math.sign(y0 - e.my) : 0;
                pts.push([x, y0 + wild * (1 - calm) + calm * 3 * sin(x * 0.006 + t * 0.5 + i * 0.2) + cur]);
            }
            const l = g.createLinearGradient(0, 0, w, 0), k = clamp(wall / w), off = i / n * 0.3, hot = 0.55 + 0.4 * exp(-fract(t * rate - k * 0.9) * 4);
            l.addColorStop(0, e.ink(0.58, 0.6, off)); l.addColorStop(k - 0.08, e.ink(hot + 0.1, 0.9, off)); l.addColorStop(min(1, k + 0.05), e.ink(0.44, 0.7, off)); l.addColorStop(1, e.ink(0.32, 0.5, off));
            stroke(g, l, 1.2, () => poly(g, pts, false));
            if (i % 3 === 0) { g.fillStyle = e.ink(0.12, 0.05, off); g.beginPath(); poly(g, pts, false); g.lineTo(w + 12, y0 + h * 0.09); g.lineTo(-10, y0 + h * 0.09); g.fill(); }
        });
        const hit = exp(-fract(t * rate - wall / w * 0.9) * 5);
        for (let i = 0; i < 4; i++) stroke(g, e.ink(0.6 + hit * 0.35, (0.55 - i * 0.12) * (0.4 + hit)), i ? 1 : 2.6, () => { for (let y = -10; y < h + 20; y += 16) { const x = wall + i * 11 + sin(y * 0.013 + t + i) * (5 + hit * 11); y < 0 ? g.moveTo(x, y) : g.lineTo(x, y); } });
    };
});

def('sentinel-swarm', 'Autonomous Sentinel Swarm', 1, 'Micro-drones hold cryptic formations and converge on threats.', (w, h, r) => {
    const n = clamp(floor(w * h / 11000), 60, 190), S = min(w, h) * 0.4, threats = [], done = [];
    const ds = Array.from({ length: n }, (_, i) => ({ x: w / 2 + (r() - 0.5) * S * 2.4, y: h / 2 + (r() - 0.5) * S * 2, vx: 0, vy: 0, i }));
    const forms = [
        (k, i) => { const c = i % 3; return [cos(k * TAU * 3 + c) * S * (0.45 + c * 0.42), sin(k * TAU * 3 + c) * S * (0.45 + c * 0.42)]; },
        (k) => { const s = floor(k * 9), u = fract(k * 9), a = (s % 3) * TAU / 3 - PI / 2 + floor(s / 3) * PI, b = a + TAU / 3, q = S * (1.25 - floor(s / 3) * 0.36); return [lerp(cos(a), cos(b), u) * q, lerp(sin(a), sin(b), u) * q]; },
        (k, i) => { const c = Math.ceil(sqrt(n * w / h)); return [((i % c) + 0.5 * (floor(i / c) % 2) - c / 2) * w / c, (floor(i / c) - n / c / 2) * h * c / n]; },
        (k) => { const a = k * TAU * 4, q = S * 1.3 * sqrt(k); return [cos(a) * q * 1.4, sin(a) * q]; },
        (k) => [sin(k * TAU) * S * 1.6, sin(k * TAU * 2) * S * 0.75],
    ];
    let wait = 1;
    return (g, t, dt, e) => {
        const form = forms[floor(t / 9) % forms.length], spin = t * 0.06, c = cos(spin), s = sin(spin);
        if ((wait -= dt) < 0 && threats.length < 4) { wait = 0.9 + r() * 1.6; threats.push({ x: r() * w, y: r() * h, a: r() * TAU, l: 0, hp: 1 }); }
        for (const q of threats) { q.l += dt; q.a += (r() - 0.5) * 8 * dt; q.x = clamp(q.x + cos(q.a) * 45 * dt, 0, w); q.y = clamp(q.y + sin(q.a) * 45 * dt, 0, h); q.near = 0; }
        for (const d of ds) {
            const f = form(d.i / n, d.i); let tx = w / 2 + f[0] * c - f[1] * s, ty = h / 2 + f[0] * s + f[1] * c, k = 2.2, best = S * 0.85;
            d.t = null;
            for (const q of threats) { const m = hypot(q.x - d.x, q.y - d.y); if (m < best) { best = m; d.t = q; const a = d.i * 2.4 + t * 3; tx = q.x + cos(a) * 26; ty = q.y + sin(a) * 26; k = 9; if (m < 42) q.near++; } }
            if (e.on) { const m = hypot(e.mx - d.x, e.my - d.y); if (m < 90) { tx = d.x + (d.x - e.mx) * 2; ty = d.y + (d.y - e.my) * 2; k = 7; } }
            d.vx += ((tx - d.x) * k - d.vx * 3.2) * dt; d.vy += ((ty - d.y) * k - d.vy * 3.2) * dt;
            const v = hypot(d.vx, d.vy), m = d.t ? 520 : 240; if (v > m) { d.vx *= m / v; d.vy *= m / v; }
            d.x += d.vx * dt; d.y += d.vy * dt;
        }
        stroke(g, e.ink(0.46, 0.5, 0.1), 0.9, () => { for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) { const a = ds[i], b = ds[j]; if (abs(a.x - b.x) < 66 && abs(a.y - b.y) < 66) seg(g, a.x, a.y, b.x, b.y); } });
        for (const d of ds) {
            const a = atan2(d.vy, d.vx), z = d.t ? 10 : 8;
            fill(g, e.ink(d.t ? 0.86 : 0.62, 1, d.i / n * 0.3), () => poly(g, [[d.x + cos(a) * z, d.y + sin(a) * z], [d.x + cos(a + 2.5) * z * 0.8, d.y + sin(a + 2.5) * z * 0.8], [d.x - cos(a) * z * 0.2, d.y - sin(a) * z * 0.2], [d.x + cos(a - 2.5) * z * 0.8, d.y + sin(a - 2.5) * z * 0.8]]));
        }
        for (let i = threats.length; i--;) {
            const q = threats[i]; q.hp -= min(q.near, 12) * dt * 0.2 + (q.l > 7 ? dt : 0);
            if (q.hp <= 0) { done.push({ x: q.x, y: q.y, l: 1 }); e.spike(q.x, q.y, 0.5); threats.splice(i, 1); continue; }
            const j = 1 + 0.4 * sin(t * 24); fill(g, e.ink(0.75, 0.25 * q.hp), () => ring(g, q.x, q.y, 20 * j)); fill(g, e.ink(1, 1), () => ring(g, q.x, q.y, 2 + 2.6 * q.hp));
            stroke(g, e.ink(0.95, 0.9), 1.2, () => { for (let k = 0; k < 6; k++) { const a = r() * TAU; seg(g, q.x, q.y, q.x + cos(a) * 15 * j, q.y + sin(a) * 15 * j); } });
        }
        for (let i = done.length; i--;) { const q = done[i]; q.l -= dt * 1.3; if (q.l <= 0) { done.splice(i, 1); continue; } stroke(g, e.ink(0.5 + q.l * 0.4, q.l), 2 * q.l, () => { ring(g, q.x, q.y, (1 - q.l) * 90); ring(g, q.x, q.y, (1 - q.l) * 54); }); }
    };
});

// ================================================================ 17-24 telemetry and anomalies
def('cryptic-lidar', 'Cryptic Lidar Sweep', 2, 'A polar sweep with phosphor trails, ghost echoes and silent pings.', `
vec3 fx(vec2 p, vec2 q) {
    vec2 c = p - .5 * uR; float r = length(c), a = atan(c.y, c.x), R = length(uR) * .5, sw = uT * .75, d = mod(sw - a, TAU);
    float trail = exp(-d * .95), beam = exp(-d * r * .22) * step(0., d) + exp(-(TAU - d) * r * .6);
    float rings = smoothstep(1.3, .2, abs(mod(r + 40., 80.) - 40.)), fine = smoothstep(1., .2, abs(mod(r + 8., 16.) - 8.)) * .22;
    float sa = abs(fract(a / TAU * 72. + .5) - .5) * TAU / 72. * r, tick = smoothstep(1.1, .2, sa) * step(mod(r, 80.), 9.);
    float spoke = smoothstep(1., .2, abs(fract(a / TAU * 12. + .5) - .5) * TAU / 12. * r);
    float ter = noise(vec2(cos(a), sin(a)) * r * .013 + 4.) + .5 * noise(vec2(cos(a), sin(a)) * r * .04), echo = smoothstep(.09, .0, abs(ter - .28)) * .8 + smoothstep(.05, .0, abs(ter - .5));
    float gr = hash(floor(p / 2.) + floor(uT * 12.)), blip = 0., ping = 0.;
    for (int i = 0; i < 9; i++) {
        float f = float(i), turn = floor((sw - f * .7) / TAU), id = f * 7. + floor(turn * .34 + f * .3);
        float ba = hash(vec2(id, 1.)) * TAU, br = (.12 + .8 * hash(vec2(id, 2.))) * R; vec2 bp = vec2(cos(ba), sin(ba)) * br;
        float bd = mod(sw - ba, TAU), l = exp(-bd * .75), m = distance(c, bp), ghost = distance(c, bp * 1.09 + 7.);
        blip += (smoothstep(6., 2., m) + exp(-m * .09) * .35 + smoothstep(5., 3., ghost) * .3) * l; ping += smoothstep(2., .3, abs(m - bd * 32.)) * exp(-bd * 1.7);
    }
    float cur = uM.z * smoothstep(1.5, .3, abs(distance(p, uM.xy) - 22.));
    float t = .3 + trail * .22 + beam * .38 + blip * .6 + ping * .4 + echo * trail * .16 + cur * .5;
    float al = trail * (.15 + gr * .12) + beam * .75 + (rings + tick + spoke * .35 + fine) * (.18 + trail * .5) + echo * trail * .75 + blip + ping * .8 + cur;
    return vec3(t, al * smoothstep(R * 1.12, R * .8, r), r / R * .3);
}`);

def('threat-globe', 'Wireframe Threat Globe', 2, 'Great-circle attacks are cut off mid-air by orbital pulses.', (w, h, r) => {
    const R = min(w, h) * 0.4, arcs = [], N = 36, sph = (la, lo) => [cos(la) * cos(lo), sin(la), cos(la) * sin(lo)];
    const lines = []; for (let i = -5; i <= 5; i++) lines.push(Array.from({ length: N * 2 + 1 }, (_, k) => sph(i * PI / 12, k * PI / N))); for (let i = 0; i < 12; i++) lines.push(Array.from({ length: N * 2 + 1 }, (_, k) => sph(k * PI / N, i * PI / 12)));
    const land = Array.from({ length: 3400 }, () => sph(Math.asin(r() * 2 - 1), r() * TAU)).filter((p) => noise(p[0] * 1.9 + 3, p[1] * 1.9, p[2] * 1.9 + 8) > 0.06);
    const stars = Array.from({ length: 90 }, () => [r() * w, r() * h, r()]);
    let wait = 0, yaw = 0;
    return (g, t, dt, e) => {
        yaw = lerp(yaw, e.on ? (e.mx / w - 0.5) * 1.4 : 0, min(1, dt * 2));
        const a = t * 0.16 + yaw, ca = cos(a), sa = sin(a), cb = cos(0.36), sb = sin(0.36);
        const put = (p, k = 1) => { const x = p[0] * ca - p[2] * sa, z = p[0] * sa + p[2] * ca; return [x * R * k, (p[1] * cb - z * sb) * R * k, p[1] * sb + z * cb]; };
        for (const s of stars) fill(g, e.ink(0.5, 0.2 + 0.4 * abs(sin(t * 0.6 + s[2] * 30))), () => ring(g, s[0], s[1], 0.6 + s[2]));
        g.translate(w / 2, h / 2);
        const gl = g.createRadialGradient(-R * 0.3, -R * 0.35, R * 0.1, 0, 0, R * 1.35);
        gl.addColorStop(0, e.ink(0.2, 0.22)); gl.addColorStop(0.72, e.ink(0.05, 0.12)); gl.addColorStop(0.76, e.ink(0.4, 0.2)); gl.addColorStop(1, e.ink(0.3, 0));
        fill(g, gl, () => ring(g, 0, 0, R * 1.35));
        const front = [], back = []; for (const l of lines) { let p = put(l[0]); for (let i = 1; i < l.length; i++) { const q = put(l[i]); (p[2] + q[2] > 0 ? front : back).push(p, q); p = q; } }
        [[back, 0.3, 0.2], [front, 0.48, 0.55]].forEach(([s, k, al]) => stroke(g, e.ink(k, al), 0.8, () => { for (let i = 0; i < s.length; i += 2) seg(g, s[i][0], s[i][1], s[i + 1][0], s[i + 1][1]); }));
        fill(g, e.ink(0.66, 0.85, 0.15), () => { for (const p of land) { const q = put(p); if (q[2] > 0) g.rect(q[0] - 1, q[1] - 1, 1 + q[2] * 1.6, 1 + q[2] * 1.6); } });
        stroke(g, e.ink(0.7, 0.8), 1.3, () => ring(g, 0, 0, R));
        const sats = [0, 1, 2, 3].map((i) => { const u = t * (0.42 + i * 0.07) + i * 1.7, c = 0.5 + i * 0.7; return [cos(u) * R * 1.32, (sin(u) * sin(c)) * R * 1.32, sin(u) * cos(c)]; });
        sats.forEach((s, i) => { stroke(g, e.ink(0.35, 0.28), 0.7, () => { const c = 0.5 + i * 0.7; for (let k = 0; k <= 60; k++) { const u = k / 60 * TAU; k ? g.lineTo(cos(u) * R * 1.32, sin(u) * sin(c) * R * 1.32) : g.moveTo(R * 1.32, 0); } }); fill(g, e.ink(0.85, 1), () => g.rect(s[0] - 2.5, s[1] - 2.5, 5, 5)); });
        if ((wait -= dt) < 0 && arcs.length < 9) { wait = 0.3 + r() * 0.7; arcs.push({ a: sph((r() - 0.5) * 2.2, r() * TAU), b: sph((r() - 0.5) * 2.2, r() * TAU), k: 0, stop: 0.42 + r() * 0.3, l: 1, v: 0.35 + r() * 0.3 }); }
        for (let i = arcs.length; i--;) {
            const q = arcs[i], cut = q.k >= q.stop;
            if (!cut) q.k += dt * q.v; else { if (q.l === 1) { const p = q.head; e.spike(p[0] + w / 2, p[1] + h / 2, 0.45); q.s = sats.reduce((m, s) => (hypot(s[0] - p[0], s[1] - p[1]) < hypot(m[0] - p[0], m[1] - p[1]) ? s : m)); } q.l -= dt * 0.9; }
            if (q.l <= 0) { arcs.splice(i, 1); continue; }
            const dot = clamp(q.a[0] * q.b[0] + q.a[1] * q.b[1] + q.a[2] * q.b[2], -0.999, 0.999), om = Math.acos(dot), so = sin(om), pts = [];
            for (let k = 0; k <= 30; k++) { const u = k / 30 * min(q.k, q.stop), m = sin((1 - u) * om) / so, n = sin(u * om) / so; pts.push(put([0, 1, 2].map((c) => q.a[c] * m + q.b[c] * n), 1 + 0.38 * sin(u * PI) * (om / 2 + 0.2))); }
            const p = q.head = pts[30], vis = p[2] > -0.3 || hypot(p[0], p[1]) > R ? 1 : 0.25;
            stroke(g, e.ink(0.6, 0.2 * q.l * vis), 6, () => poly(g, pts, false)); stroke(g, e.ink(0.84, q.l * vis), 1.5, () => poly(g, pts, false));
            if (!cut) fill(g, e.ink(1, vis), () => ring(g, p[0], p[1], 2.8));
            else { stroke(g, e.ink(0.95, max(0, q.l - 0.6) * 2.4), 1.6, () => seg(g, q.s[0], q.s[1], p[0], p[1])); stroke(g, e.ink(0.88, q.l), 1.4, () => { ring(g, p[0], p[1], (1 - q.l) * 34); ring(g, p[0], p[1], (1 - q.l) * 18); }); }
        }
    };
});

def('packet-spectrogram', 'Deep-Packet Waterfall Spectrogram', 2, 'Harmonic columns fall through a filter that removes the spikes.', `
vec3 fx(vec2 p, vec2 q) {
    float bw = 7., col = floor(p.x / bw), fx_ = col * bw / uR.x, bar = smoothstep(0., .12, fract(p.x / bw)) * smoothstep(1., .82, fract(p.x / bw));
    float line = uR.y * (.6 + .02 * sin(uT * .5)) + sin(p.x * .012 + uT * 1.3) * 5., row = floor(p.y / 3.) * 3., s = row * .0055 - uT * .62, v = 0.;
    float clean = smoothstep(-2., 30., p.y - line);
    for (int i = 0; i < 6; i++) { float f = float(i), c = .06 + .165 * f + .028 * sin(s * .55 + f * 2.1); v += exp(-pow((fx_ - c) * (92. - f * 5.), 2.)) * (.62 + .38 * sin(s * (2.2 + f * .7) + f * 9.)) * (1.05 - f * .09); }
    float bed = noise(vec2(col * .33, s * 2.6)) * .5 + .5, fz = noise(vec2(col * 1.7, s * 11.)) * .5 + .5; v += bed * bed * .34 + fz * .1;
    float id = floor(s * 1.7), at = hash(vec2(id, 5.)), on = step(.42, hash(vec2(id, 6.))), k = fract(s * 1.7);
    float spike = on * exp(-pow((fx_ - at) * 26., 2.)) * exp(-pow((k - .5) * 5., 2.)) * (.5 + .5 * hash(vec2(col, row))) + on * step(.8, hash(vec2(id, 8.))) * exp(-pow((k - .5) * 34., 2.)) * .8;
    v = mix(v + spike * 1.5, v * .62, clean);
    float ln = exp(-pow((p.y - line) / 1.5, 2.)), hal = exp(-abs(p.y - line) / 26.), cur = uM.z * exp(-pow((p.x - uM.x) / 5., 2.)) * .35;
    float t = .14 + v * .5 + spike * (1. - clean) * .4 + ln * .6 + hal * spike * .3;
    return vec3(t, bar * (v * v * .95 + v * .16 + cur) + ln + hal * .16, fx_ * .35 + clean * .1);
}`);

def('seismic-entropy', 'Seismic Entropy Ridges', 2, 'Stacked perspective ridgelines that react to entropy and the cursor.', (w, h) => {
    const n = 34;
    return (g, t, dt, e) => {
        for (let i = 0; i < n; i++) {
            const z = (i + fract(t * 0.35)) / n, id = i - floor(t * 0.35), p = pow(z, 1.7), y0 = h * (0.2 + p * 0.95), half = w * (0.36 + p * 0.5), amp = h * (0.07 + p * 0.17), pts = [];
            let top = 0;
            for (let k = 0; k <= 92; k++) {
                const u = k / 46 - 1, x = w / 2 + u * half, env = exp(-u * u * 3.4);
                let v = pow(max(0, noise(u * 4.2 + id * 0.37, id * 0.9, t * 0.18) + 0.25), 1.5) * 0.9 + abs(noise(u * 17, id * 3.1, t * 0.7)) * 0.2 + max(0, noise(t * 0.4, id * 0.21)) * abs(noise(u * 46, id, t * 6)) * 0.55;
                if (e.on) v += 0.75 * exp(-(pow((x - e.mx) / 90, 2) + pow((y0 - e.my) / 80, 2)));
                v = v * env + 0.012 * noise(u * 60, id); top = max(top, v); pts.push([x, y0 - v * amp]);
            }
            const base = () => { poly(g, pts, false); g.lineTo(w / 2 + half, y0 + h * 0.05); g.lineTo(w / 2 - half, y0 + h * 0.05); g.closePath(); };
            // Cut the ridges behind, then lay in thin obsidian: the layer itself stays transparent.
            g.globalCompositeOperation = 'destination-out'; fill(g, 'rgba(0,0,0,.93)', base); g.globalCompositeOperation = 'source-over';
            fill(g, e.ink(0.05, 0.12), base);
            const fade = smooth(0, 0.12, z), l = g.createLinearGradient(0, y0 - amp * max(top, 0.2), 0, y0 + 2), off = i / n * 0.25;
            l.addColorStop(0, e.ink(0.93, fade, off)); l.addColorStop(0.45, e.ink(0.64, fade * 0.95, off)); l.addColorStop(1, e.ink(0.34, fade * 0.7, off));
            stroke(g, l, 0.9 + p * 1.2, () => poly(g, pts, false));
        }
    };
});

def('neural-dampener', 'Neural Anomaly Dampener', 2, 'A synaptic graph fires ruby bursts and smothers erratic neurons.', (w, h, r) => {
    const L = clamp(round(w / 190), 5, 12), nodes = [], links = [], sig = [];
    for (let i = 0; i < L; i++) { const n = 4 + floor(r() * 5); for (let j = 0; j < n; j++) nodes.push({ l: i, x: (i + 0.5 + (r() - 0.5) * 0.5) * w / L, y: (j + 0.5 + (r() - 0.5) * 0.5) * h / n, f: 0, bad: 0, calm: 0, s: r() * 99, out: [] }); }
    nodes.forEach((a) => nodes.filter((b) => b.l === a.l + 1).sort((p, q) => abs(p.y - a.y) - abs(q.y - a.y)).slice(0, 3 + floor(r() * 2)).forEach((b) => { const k = { a, b, c: (r() - 0.5) * 70, heat: 0 }; links.push(k); a.out.push(k); }));
    let fire = 0, sick = 2;
    const send = (n, v) => { n.f = 1; for (const k of n.out) if (sig.length < 160 && r() < 0.62) sig.push({ k, p: 0, v }); };
    return (g, t, dt, e) => {
        if ((fire -= dt) < 0) { fire = 0.1 + r() * 0.22; const src = nodes.filter((n) => n.l < 2); send(src[floor(r() * src.length)], 0.55 + r() * 0.5); }
        if ((sick -= dt) < 0) { sick = 2.4 + r() * 2.5; const n = nodes[floor(r() * nodes.length)]; n.bad = 1; n.calm = 0; e.spike(n.x, n.y, 0.55); }
        const pos = (n) => [n.x + 9 * sin(t * 0.5 + n.s) + (n.bad ? (r() - 0.5) * 13 * n.bad : 0), n.y + 9 * cos(t * 0.43 + n.s) + (n.bad ? (r() - 0.5) * 13 * n.bad : 0)];
        for (const n of nodes) { n.p = pos(n); if (e.on && hypot(n.p[0] - e.mx, n.p[1] - e.my) < 46) n.f = max(n.f, 0.8); }
        for (const k of links) {
            const [ax, ay] = k.a.p, [bx, by] = k.b.p, mx = (ax + bx) / 2, bad = max(k.a.bad, k.b.bad); k.heat = max(0, k.heat - dt * 1.4);
            stroke(g, e.ink(0.33 + k.heat * 0.3 + bad * 0.3, 0.32 + k.heat * 0.4 + bad * 0.3, k.a.s * 0.004), 0.8 + k.heat, () => { g.moveTo(ax, ay); g.bezierCurveTo(mx, ay + k.c, mx, by - k.c, bx, by); });
        }
        for (let i = sig.length; i--;) {
            const s = sig[i], k = s.k; s.p += dt * s.v; k.heat = min(1, k.heat + dt * 2.4);
            if (s.p >= 1) { sig[i] = sig[sig.length - 1]; sig.pop(); if (k.b.f < 0.5) send(k.b, s.v); continue; }
            const [ax, ay] = k.a.p, [bx, by] = k.b.p, mx = (ax + bx) / 2, B = (u) => { const m = 1 - u; return [m * m * m * ax + 3 * m * m * u * mx + 3 * m * u * u * mx + u * u * u * bx, m * m * m * ay + 3 * m * m * u * (ay + k.c) + 3 * m * u * u * (by - k.c) + u * u * u * by]; };
            stroke(g, e.ink(0.8, 0.9), 2, () => { for (let q = 0; q < 6; q++) { const c = B(max(0, s.p - q * 0.022)); q ? g.lineTo(c[0], c[1]) : g.moveTo(c[0], c[1]); } });
            const c = B(s.p); fill(g, e.ink(0.97, 1), () => ring(g, c[0], c[1], 2.3));
        }
        for (const n of nodes) {
            const [x, y] = n.p; n.f = max(0, n.f - dt * 1.5);
            if (n.bad) {
                n.calm += dt * 0.7;
                stroke(g, e.ink(0.98, n.bad), 1.3, () => { for (let k = 0; k <= 26; k++) { const a = k / 26 * TAU, q = 16 + r() * 20 * n.bad; k ? g.lineTo(x + cos(a) * q, y + sin(a) * q) : g.moveTo(x + q, y); } });
                if (n.calm > 0.35) { const q = lerp(86, 15, smooth(0.35, 1, n.calm)); stroke(g, e.ink(0.62, 0.9), 2.2, () => ring(g, x, y, q)); stroke(g, e.ink(0.5, 0.35), 9, () => ring(g, x, y, q)); n.bad = min(n.bad, 1 - smooth(0.6, 1.1, n.calm)); if (n.bad < 0.02) n.bad = 0; }
            }
            fill(g, e.ink(0.5 + n.f * 0.3, 0.14 + n.f * 0.25), () => ring(g, x, y, 10 + n.f * 13)); fill(g, e.ink(0.5 + n.f * 0.45, 0.95), () => ring(g, x, y, 3 + n.f * 2.4)); stroke(g, e.ink(0.45, 0.5), 0.8, () => ring(g, x, y, 7.5));
        }
    };
});

def('dark-fiber', 'Dark-Fiber Pulse Veins', 2, 'Curving optical strands carry encrypted light both ways.', (w, h, r) => {
    const V = Array.from({ length: 5 }, (_, b) => ({ y0: (b + 0.5) / 5 + (r() - 0.5) * 0.2, y1: (b + 0.5) / 5 + (r() - 0.5) * 0.7, c1: r() * 1.6 - 0.3, c2: r() * 1.6 - 0.3, s: r() * 99 }));
    const fibers = V.flatMap((b, i) => Array.from({ length: 6 }, (_, k) => ({ b, k: k - 2.5, off: i * 0.1 + k * 0.02 })));
    const ps = Array.from({ length: 58 }, () => ({ f: floor(r() * fibers.length), p: r(), v: (0.07 + r() * 0.2) * (r() < 0.5 ? 1 : -1), l: 0.03 + r() * 0.07, hot: r() }));
    return (g, t, dt, e) => {
        const ctl = (f) => { const b = f.b, q = f.k * (11 + 5 * sin(t * 0.2 + b.s)), pull = e.on ? 0.12 : 0; return [-40, b.y0 * h + q, w * 0.33, lerp((b.c1 + 0.06 * sin(t * 0.23 + b.s)) * h + q * 3.2, e.my, pull), w * 0.66, lerp((b.c2 + 0.06 * cos(t * 0.19 + b.s)) * h - q * 3.2, e.my, pull), w + 40, b.y1 * h + q]; };
        const C = fibers.map(ctl), at = (c, u) => { const m = 1 - u, a = m * m * m, b = 3 * m * m * u, d = 3 * m * u * u, z = u * u * u; return [a * c[0] + b * c[2] + d * c[4] + z * c[6], a * c[1] + b * c[3] + d * c[5] + z * c[7]]; };
        C.forEach((c, i) => { const path = () => { g.moveTo(c[0], c[1]); g.bezierCurveTo(...c.slice(2)); }; if (i % 6 === 2) stroke(g, e.ink(0.3, 0.12, fibers[i].off), 60, path); stroke(g, e.ink(0.4, 0.42, fibers[i].off), 1, path); });
        for (const p of ps) {
            p.p += p.v * dt; if (p.p > 1.1 || p.p < -0.1) { p.f = floor(r() * fibers.length); p.p = p.v > 0 ? -0.05 : 1.05; }
            const c = C[p.f], pts = []; for (let i = 0; i <= 10; i++) pts.push(at(c, p.p - Math.sign(p.v) * p.l * i / 10));
            stroke(g, e.ink(0.55, 0.1, p.hot), 15, () => poly(g, pts, false)); stroke(g, e.ink(0.65, 0.28, p.hot), 6, () => poly(g, pts, false));
            stroke(g, e.ink(0.76, 0.9, p.hot), 1.9, () => poly(g, pts, false)); stroke(g, e.ink(0.98, 1), 2.2, () => poly(g, pts.slice(0, 3), false));
        }
    };
});

def('jamming-moire', 'Signal-Jamming Moiré', 2, 'Two fine wave grids slip out of phase into standing waves.', `
vec3 fx(vec2 p, vec2 q) {
    vec2 a = vec2(sin(uT * .11), cos(uT * .083)) * .34, b = -a * 1.1 + vec2(.05 * sin(uT * .29), 0.), m = uM.z * (uM.xy - .5 * uR) / min(uR.x, uR.y);
    a = mix(a, m, uM.z * .5); float k = min(uR.x, uR.y) / 7.5, w = 2.8 / k * TAU * .5;
    float d1 = length(q - a) + .012 * sin(atan(q.y - a.y, q.x - a.x) * 6. + uT * .4), d2 = length(q - b), l1 = .5 + .5 * sin(d1 * k * TAU * .5 - uT * 1.4), l2 = .5 + .5 * sin(d2 * k * TAU * .515 + uT * 1.1);
    vec2 r = rot(.05 * sin(uT * .13)) * q; float l3 = .5 + .5 * sin(r.y * k * 3.1);
    float s1 = smoothstep(.45, .95, l1), s2 = smoothstep(.45, .95, l2), beat = .5 + .5 * cos((d1 - d2 * 1.03) * k * TAU * .5 - uT * 2.5);
    float node = s1 * s2, t = .16 + beat * .24 + node * (.12 + beat * .28), al = (s1 + s2) * (.05 + beat * .15) + node * (.1 + beat * .5) + smoothstep(.8, 1., l3) * .07;
    return vec3(t, al * (1. - .35 * dot(q, q)), beat * .2 + d1 * .15);
}`);

def('heatmap-contour', 'Intrusion Heatmap Contour', 2, 'Topographic rings swell and relax around neutralised probes.', `
vec3 fx(vec2 p, vec2 q) {
    float h = noise(q * 1.7 + vec2(uT * .05, 0.)) * .5 + noise(q * 3.6 - uT * .06) * .24 + noise(q * 8. + uT * .05) * .05, hot = 0., rg = 0.;
    for (int i = 0; i < 7; i++) { vec4 u = uD[i]; float d = distance(p, u.xy), e = smoothstep(0., .8, u.z) * smoothstep(u.w, u.w * .45, u.z); float b = exp(-d * d / (2. * pow(70. + 34. * e, 2.))) * e; h += b * (.85 + .1 * sin(uT * 3. + float(i))); hot += b; rg += smoothstep(3., .5, abs(d - u.z * 95.)) * exp(-u.z * 1.5); }
    h += uM.z * .4 * exp(-pow(distance(p, uM.xy) / 90., 2.));
    float n = h * 11. - uT * .22, fw = max(fwidth(n), .001), f = abs(fract(n - .5) - .5) / fw, major = 1. - step(.5, mod(floor(n + .5), 5.));
    float line = smoothstep(1.5, .4, f - major * .5), band = fract(n), dots = smoothstep(.8, .3, length(fract(p / 13.) - .5) * 4.) ;
    hot = hot / (1. + hot * .55); float t = .18 + h * .16 + hot * .3 + line * .16 + rg * .45;
    return vec3(t, line * (.3 + .3 * major + hot * .5) + band * (.03 + hot * .14) + hot * hot * .2 + dots * (.05 + hot * .3) + rg * .8, h * .3);
}`, (w, h, r) => {
    const ps = Array.from({ length: 7 }, (_, i) => [r() * w, r() * h, i * 1.1, 6 + r() * 5]);
    return (u, t, dt, e) => ps.forEach((p, i) => { p[2] += dt; if (p[2] > p[3]) { p[0] = r() * w; p[1] = r() * h; p[2] = 0; p[3] = 6 + r() * 5; e.spike(p[0], p[1], 0.35); } u.set(p, i * 4); });
});

// ================================================================ 25-32 quantum, liquid and overflow
def('quantum-entanglement', 'Quantum Entanglement Collapse (QKD)', 3, 'Twin photon waves collapse into static when someone listens in.', (w, h, r) => {
    const cyc = 9; let seen = -1, eve = 0.5;
    return (g, t, dt, e) => {
        const k = fract(t / cyc) * cyc, id = floor(t / cyc), mid = h / 2;
        eve = 0.2 + 0.6 * hash(id, 3);
        if (k > 5 && seen !== id) { seen = id; e.spike(eve * w, mid, 1); }
        const hit = k > 5 ? k - 5 : -1, broken = (x) => (hit < 0 ? 0 : smooth(0, 0.12, hit * 0.75 - abs(x / w - eve)) * (1 - smooth(1.9, 3.2, hit + abs(x / w - eve))));
        const gap = h * (0.17 + 0.02 * sin(t * 0.4)), amp = h * 0.1, env = (x) => 0.45 + 0.55 * pow(sin(x / w * PI * 3 - t * 0.35), 2);
        const Y = (x, s, o) => { const b = broken(x), a = x * 0.021 - t * 2.4 + o; return mid + s * gap + s * sin(a) * amp * env(x) * (1 - b) + b * (r() - 0.5) * amp * 2.3 * (0.35 + 0.65 * hash(floor(x / 14), floor(t * 20))); };
        for (let x = 6; x < w; x += 19) { // entanglement threads
            const b = broken(x), q = 0.5 + 0.5 * sin(x * 0.021 - t * 2.4); if (b > 0.4) continue;
            stroke(g, e.ink(0.36 + q * 0.2, (0.1 + q * 0.3) * (1 - b), x / w * 0.3), 0.8, () => seg(g, x, Y(x, -1, 0), x, Y(x, 1, 0)));
        }
        for (const s of [-1, 1]) for (let i = 5; i >= 0; i--) {
            const path = () => { for (let x = -8; x <= w + 8; x += i ? 9 : 5) { const y = Y(x, s, i * 0.24); x < 0 ? g.moveTo(x, y) : g.lineTo(x, y); } };
            if (!i) stroke(g, e.ink(0.55, 0.16), 12, path);
            stroke(g, e.ink(i ? 0.52 - i * 0.05 : 0.82, i ? 0.46 - i * 0.06 : 0.95, i * 0.05 + (s > 0 ? 0.03 : 0)), i ? 1 : 2, path);
        }
        for (let i = 0; i < 13; i++) { const x = mod(i * w / 13 + t * 113, w), b = broken(x); for (const s of [-1, 1]) { const y = Y(x, s, 0); fill(g, e.ink(0.7, 0.25 * (1 - b)), () => ring(g, x, y, 9)); fill(g, e.ink(0.98, 1 - b), () => ring(g, x, y, 2.8)); } }
        if (hit >= 0 && hit < 3.4) {
            const l = 1 - hit / 3.4, x = eve * w; stroke(g, e.ink(0.97, l), 1.5, () => { g.moveTo(x, -10); for (let y = 0; y < h + 20; y += 22) g.lineTo(x + (r() - 0.5) * 26 * l, y); });
            fill(g, e.ink(0.8, l * 0.8), () => { for (let i = 0; i < 260; i++) { const u = r() * w; if (broken(u) > 0.3) { const y = mid + (r() - 0.5) * h * 0.72; g.rect(u, y, 1 + r() * 5, 1.4); } } });
        }
        const lock = k < 1.1 ? 1 - k / 1.1 : 0; if (lock && id) stroke(g, e.ink(0.8, lock), 2, () => { ring(g, w * (1 - lock), mid - gap, 26 * lock + 3); ring(g, w * (1 - lock), mid + gap, 26 * lock + 3); });
    };
});

def('curl-noise-mercury', 'Curl-Noise Mercury Entropy', 3, 'Liquid crimson ribbons fold through curl noise.', `
float pot(vec2 v) { return noise(v) + .5 * noise(v * 2.03 + 7.) + .22 * noise(v * 4.1 - 3.); }
vec3 fx(vec2 p, vec2 q) {
    vec2 v = q * 1.35 + vec2(uT * .03, 0.), m = (uM.xy - .5 * uR) / min(uR.x, uR.y), d = q - m; v += uM.z * vec2(-d.y, d.x) * exp(-dot(d, d) * 9.) * 1.3;
    for (int i = 0; i < 4; i++) { float e = .02, z = uT * .045 + float(i) * 1.7, a = pot(v + vec2(0., e) + z), b = pot(v - vec2(0., e) + z), c = pot(v + vec2(e, 0.) + z), f = pot(v - vec2(e, 0.) + z); v += vec2(a - b, f - c) / (2. * e) * .1; }
    float h = pot(v * 1.25 + uT * .03), rb = sin(h * 11. + uT * .35), e = .012; vec2 n = vec2(dFdx(h), dFdy(h)) / uK * 90.;
    vec3 N = normalize(vec3(-n, .55)), Lg = normalize(vec3(cos(uT * .17), sin(uT * .13) + .5, .75)); float sp = pow(max(dot(reflect(-Lg, N), vec3(0., 0., 1.)), 0.), 22.), rim = pow(1. - N.z, 1.6);
    float body = smoothstep(-.35, .9, rb), t = .02 + body * .3 + rim * .22 * body + sp * .6;
    return vec3(t, body * .5 + rim * .3 * body + sp * .6 + .02, h * .32 + .1 * rb);
}`);

def('obsidian-prism', 'Obsidian Prism Refraction', 3, 'Dark prisms split thin beams into razor-fine red bands.', (w, h, r) => {
    const D = hypot(w, h), S = min(w, h), prisms = [[0.3, 0.6, 0.17], [0.6, 0.34, 0.2], [0.8, 0.76, 0.13]].map(([x, y, s], i) => ({ x: x * w, y: y * h, s: s * S, a: r() * TAU, v: [0.16, -0.12, 0.2][i], off: i * 0.2, in: PI * (0.12 - i * 0.2) }));
    const dust = Array.from({ length: 70 }, () => [r() * w, r() * h, r()]);
    return (g, t, dt, e) => {
        for (const d of dust) fill(g, e.ink(0.45, 0.2 + 0.3 * sin(t * 0.7 + d[2] * 40)), () => ring(g, mod(d[0] + t * 5 * d[2], w), d[1] + 9 * sin(t * 0.3 + d[2] * 9), 0.7 + d[2]));
        for (const p of prisms) {
            const x = p.x + 14 * sin(t * 0.21 + p.off * 9), y = p.y + 14 * cos(t * 0.17 + p.off * 9), a = p.a + t * p.v + (e.on ? (e.mx / w - 0.5) * 0.8 : 0), inn = p.in + 0.1 * sin(t * 0.13 + p.off * 5), V = [0, 1, 2].map((i) => [x + cos(a + i * TAU / 3) * p.s, y + sin(a + i * TAU / 3) * p.s]);
            const glint = pow(abs(sin(a * 1.5)), 6), bend = 0.32 * sin(a * 3), spread = 0.2 + 0.2 * abs(cos(a * 1.5));
            const beam = (wd, k, al) => stroke(g, e.ink(k, al, p.off), wd, () => seg(g, x - cos(inn) * D, y - sin(inn) * D, x - cos(inn) * p.s * 0.3, y - sin(inn) * p.s * 0.3));
            beam(13, 0.4, 0.09); beam(4, 0.6, 0.24); beam(1.5, 0.9, 0.95);
            const ex = x + cos(inn) * p.s * 0.26, ey = y + sin(inn) * p.s * 0.26;
            for (let i = 0; i < 13; i++) {
                const u = i / 12 - 0.5, b = inn + bend + u * spread, l = g.createLinearGradient(ex, ey, ex + cos(b) * D * 0.75, ey + sin(b) * D * 0.75), tier = 0.88 - i * 0.045;
                l.addColorStop(0, e.ink(tier, 0.95, p.off + i * 0.05)); l.addColorStop(0.35, e.ink(tier - 0.12, 0.5, p.off + i * 0.05)); l.addColorStop(1, e.ink(tier - 0.3, 0, p.off + i * 0.05));
                stroke(g, l, 1.1 + 0.8 * sin(t * 0.9 + i) ** 2, () => seg(g, ex, ey, ex + cos(b) * D, ey + sin(b) * D));
                fill(g, l, () => { g.globalAlpha = 0.16; poly(g, [[ex, ey], [ex + cos(b) * D, ey + sin(b) * D], [ex + cos(b + spread / 12) * D, ey + sin(b + spread / 12) * D]]); }); g.globalAlpha = 1;
            }
            const f = g.createLinearGradient(V[0][0], V[0][1], (V[1][0] + V[2][0]) / 2, (V[1][1] + V[2][1]) / 2);
            f.addColorStop(0, e.ink(0.36, 0.3 + glint * 0.35, p.off)); f.addColorStop(0.5, e.ink(0.02, 0.35, p.off)); f.addColorStop(1, e.ink(0.2, 0.26, p.off));
            fill(g, f, () => poly(g, V)); stroke(g, e.ink(0.55, 0.2), 7, () => poly(g, V)); stroke(g, e.ink(0.8 + glint * 0.18, 0.95), 1.4, () => poly(g, V));
            stroke(g, e.ink(0.5, 0.4), 0.8, () => { for (const v of V) seg(g, x, y, v[0], v[1]); poly(g, V.map((v) => [lerp(x, v[0], 0.6), lerp(y, v[1], 0.6)])); });
        }
    };
});

def('origami-armor', 'Cybernetic Origami Armor', 3, 'Folding low-poly plates catch directional crimson rim light.', (w, h, r) => {
    const c = 74, nx = Math.ceil(w / c) + 2, ny = Math.ceil(h / c) + 2, P = [];
    for (let j = 0; j <= ny; j++) for (let i = 0; i <= nx; i++) P.push({ x: (i - 0.5 + (j % 2) * 0.5 + (r() - 0.5) * 0.55) * c - c / 2, y: (j - 0.5 + (r() - 0.5) * 0.55) * c, s: r() * 9 });
    const tris = []; for (let j = 0; j < ny; j++) for (let i = 0; i < nx; i++) { const a = j * (nx + 1) + i, b = a + 1, d = a + nx + 1, f = d + 1; j % 2 ? tris.push([a, b, d, r()], [b, f, d, r()]) : tris.push([a, b, d, r()], [b, f, d, r()]); }
    return (g, t, dt, e) => {
        for (const p of P) {
            const fold = abs(fract(p.x * 0.0028 + p.y * 0.0016 - t * 0.055) * 2 - 1); // a crease that travels across the plates
            p.z = noise(p.x * 0.0042, p.y * 0.0042, t * 0.16) * 105 + fold * 74 + 9 * sin(t * 0.8 + p.s) + (e.on ? 90 * exp(-(pow(p.x - e.mx, 2) + pow(p.y - e.my, 2)) / 20000) : 0);
            p.px = p.x + p.z * 0.09; p.py = p.y - p.z * 0.17;
        }
        const la = t * 0.23, lx = cos(la) * 0.75, ly = sin(la) * 0.75, lz = 0.5, edges = [[], [], []];
        for (const [a, b, d, s] of tris) {
            const A = P[a], B = P[b], C = P[d], ux = B.x - A.x, uy = B.y - A.y, uz = B.z - A.z, vx = C.x - A.x, vy = C.y - A.y, vz = C.z - A.z;
            let x = uy * vz - uz * vy, y = uz * vx - ux * vz, z = ux * vy - uy * vx; const m = hypot(x, y, z) || 1; x /= m; y /= m; z /= m;
            const lit = max(0, x * lx + y * ly + z * lz * 0.6), rim = pow(1 - abs(z), 1.4), spec = pow(lit, 7), k = lit * lit * 0.34 + rim * lit * 0.36 + spec * 0.42;
            fill(g, e.ink(k * 0.8, 0.16 + k * 0.66, s * 0.08 + A.x / w * 0.2), () => poly(g, [[A.px, A.py], [B.px, B.py], [C.px, C.py]]));
            edges[k > 0.42 ? 2 : k > 0.2 ? 1 : 0].push(A, B, C);
        }
        edges.forEach((q, i) => stroke(g, e.ink(0.3 + i * 0.29, 0.3 + i * 0.3), 0.7 + i * 0.45, () => { for (let k = 0; k < q.length; k += 3) { g.moveTo(q[k].px, q[k].py); g.lineTo(q[k + 1].px, q[k + 1].py); g.lineTo(q[k + 2].px, q[k + 2].py); } }));
    };
});

def('magnetic-flux', 'Magnetic Flux Cage', 3, 'Filings and field lines wrap drifting poles in a glowing cocoon.', (w, h, r) => {
    const S = min(w, h), gap = 27, poles = Array.from({ length: 6 }, (_, i) => ({ q: i % 2 ? -1 : 1, x: r(), y: r(), s: r() * 99 }));
    return (g, t, dt, e) => {
        const P = poles.map((p, i) => ({ q: p.q, x: i === 0 && e.on ? e.mx : w * (0.5 + 0.42 * sin(t * 0.07 * (1 + p.x) + p.s)), y: i === 0 && e.on ? e.my : h * (0.5 + 0.4 * cos(t * 0.09 * (1 + p.y) + p.s * 1.7)) }));
        const F = (x, y) => { let fx = 0, fy = 0; for (const p of P) { const dx = x - p.x, dy = y - p.y, d = dx * dx + dy * dy + 160, k = p.q / d; fx += dx * k; fy += dy * k; } return [fx, fy]; };
        const bins = [[], [], [], [], []];
        for (let y = gap / 2; y < h; y += gap) for (let x = gap / 2 + (round(y / gap) % 2) * gap / 2; x < w; x += gap) { const [fx, fy] = F(x, y), m = hypot(fx, fy) || 1e-9, k = clamp(m * S * 0.055), l = 5 + k * 7; bins[min(4, floor(k * 5))].push(x - fx / m * l, y - fy / m * l, x + fx / m * l, y + fy / m * l); }
        bins.forEach((b, i) => stroke(g, e.ink(0.3 + i * 0.12, 0.3 + i * 0.13, i * 0.05), 0.9 + i * 0.25, () => { for (let k = 0; k < b.length; k += 4) seg(g, b[k], b[k + 1], b[k + 2], b[k + 3]); }));
        P.forEach((p, i) => {
            if (p.q > 0) for (let k = 0; k < 16; k++) {
                const a = (k + 0.5) / 16 * TAU + i; let x = p.x + cos(a) * 13, y = p.y + sin(a) * 13; const pts = [[x, y]];
                for (let n = 0; n < 90; n++) { const [fx, fy] = F(x, y), m = hypot(fx, fy) || 1e-9; x += fx / m * 11; y += fy / m * 11; pts.push([x, y]); if (P.some((o) => o.q < 0 && hypot(o.x - x, o.y - y) < 13) || x < -90 || y < -90 || x > w + 90 || y > h + 90) break; }
                stroke(g, e.ink(0.5, 0.1, i * 0.08), 6, () => poly(g, pts, false)); stroke(g, e.ink(0.62, 0.62, i * 0.08 + k * 0.01), 1.1, () => poly(g, pts, false));
                const f = pts[floor(fract(t * 0.24 + k * 0.37) * pts.length)]; fill(g, e.ink(0.95, 0.95), () => ring(g, f[0], f[1], 1.9));
            }
            for (let k = 0; k < 4; k++) stroke(g, e.ink(0.75 - k * 0.1, 0.65 - k * 0.14), 1.5, () => ring(g, p.x, p.y, 11 + k * 8 + 2.5 * sin(t * 2.4 - k)));
        });
    };
});

def('pcb-trace', 'Procedural PCB Trace Etch', 3, 'Micro-circuits etch themselves, surge with a check and fade.', (w, h, r) => {
    const c = 17, nx = floor(w / c) + 1, ny = floor(h / c) + 1, D = [[1, 0], [1, 1], [0, 1], [-1, 1], [-1, 0], [-1, -1], [0, -1], [1, -1]], used = new Map(), max_ = clamp(floor(w * h / 11500), 34, 170), ts = [];
    const route = (id) => {
        for (let tries = 0; tries < 9; tries++) {
            let x = floor(r() * nx), y = floor(r() * ny), d = floor(r() * 4) * 2; const pts = [[x, y]], keys = [x + ',' + y], len = 9 + floor(r() * 30);
            if (used.has(keys[0])) continue;
            for (let i = 0; i < len; i++) {
                if (i > 2 && r() < 0.2) d = d % 2 ? mod(d + (r() < 0.5 ? 1 : -1), 8) : mod(d + (r() < 0.5 ? 1 : -1), 8);
                let k = (x + D[d][0]) + ',' + (y + D[d][1]); if (used.has(k) || keys.includes(k)) { d = mod(d + (r() < 0.5 ? 1 : -1), 8); k = (x + D[d][0]) + ',' + (y + D[d][1]); if (used.has(k) || keys.includes(k)) break; }
                x += D[d][0]; y += D[d][1]; pts.push([x, y]); keys.push(k);
            }
            if (pts.length < 6) continue;
            keys.forEach((k) => used.set(k, id)); return { id, pts: pts.map((p) => [p[0] * c, p[1] * c]), keys, p: 0, v: 9 + r() * 15, surge: -1, l: 1, off: r() * 0.35, wd: r() < 0.2 ? 2.8 : 1.4 };
        }
        return null;
    };
    let id = 0; for (let i = 0; i < max_; i++) { const q = route(id++); if (q) { q.p = r() * q.pts.length * 1.2; ts.push(q); } }
    return (g, t, dt, e) => {
        for (let i = 0; i < 2 && ts.length < max_; i++) { const q = route(id++); if (q) ts.push(q); }
        for (let i = ts.length; i--;) {
            const q = ts[i], n = q.pts.length; q.p += q.v * dt;
            if (q.p >= n && q.surge < 0) q.surge = 0;
            if (q.surge >= 0) { q.surge += dt * 32; if (q.surge > n + 8) q.l -= dt * 0.24; }
            if (q.l <= 0) { q.keys.forEach((k) => used.delete(k)); ts.splice(i, 1); continue; }
            const upto = min(n - 1, floor(q.p)), pts = q.pts.slice(0, upto + 1); if (q.p < n - 1) { const a = q.pts[upto], b = q.pts[upto + 1], u = fract(q.p); pts.push([lerp(a[0], b[0], u), lerp(a[1], b[1], u)]); }
            const near = e.on && q.pts.some((p) => abs(p[0] - e.mx) < 60 && abs(p[1] - e.my) < 60) ? 0.25 : 0;
            stroke(g, e.ink(0.42 + near, 0.75 * q.l, q.off), q.wd, () => poly(g, pts, false));
            stroke(g, e.ink(0.58, 0.9 * q.l, q.off), 1.5, () => ring(g, q.pts[0][0], q.pts[0][1], 4));
            const end = pts[pts.length - 1];
            if (q.surge < 0) { fill(g, e.ink(0.7, 0.3), () => ring(g, end[0], end[1], 8)); fill(g, e.ink(0.97, 1), () => ring(g, end[0], end[1], 2.4)); }
            else {
                stroke(g, e.ink(0.6, 0.9 * q.l, q.off), 1.5, () => ring(g, end[0], end[1], 4.6)); const a = clamp(floor(q.surge) - 9, 0, n - 1), b = clamp(floor(q.surge), 0, n - 1);
                if (b > a) { const s = q.pts.slice(a, b + 1); stroke(g, e.ink(0.7, 0.3), 9, () => poly(g, s, false)); stroke(g, e.ink(0.94, 1), q.wd + 0.9, () => poly(g, s, false)); }
                if (q.surge > n && q.surge < n + 8) fill(g, e.ink(0.95, 1 - (q.surge - n) / 8), () => ring(g, end[0], end[1], 4 + (q.surge - n) * 1.6));
            }
        }
    };
});

def('vault-aperture', 'Chromatic Vault Aperture', 3, 'Iris blades carry a split red spectrum that snaps into focus.', (w, h) => {
    const R = hypot(w, h) * 0.56; let focus = 0, x = w / 2, y = h / 2, was = false;
    return (g, t, dt, e) => {
        const auto = smooth(0.62, 0.66, fract(t / 8)) * (1 - smooth(0.94, 1, fract(t / 8))), near = e.on ? exp(-hypot(e.mx - x, e.my - y) / (min(w, h) * 0.32)) : 0, want = max(auto, near);
        focus = lerp(focus, want, min(1, dt * (want > focus ? 9 : 1.6))); if (focus > 0.85 !== was) { was = focus > 0.85; if (was) e.spike(x, y, 0.5); }
        x = lerp(x, e.on ? lerp(w / 2, e.mx, 0.25) : w / 2, min(1, dt * 2)); y = lerp(y, e.on ? lerp(h / 2, e.my, 0.25) : h / 2, min(1, dt * 2));
        const iris = (out, open, n, rot, k, al, o, body) => {
            for (let i = 0; i < n; i++) {
                const a = i / n * TAU + rot, b = a + TAU / n, c = a + 1.25, d = b + 1.25, p = [[cos(a) * out, sin(a) * out], [cos((a + b) / 2) * out * 1.012, sin((a + b) / 2) * out * 1.012], [cos(b) * out, sin(b) * out], [cos(d) * open, sin(d) * open], [cos(c) * open, sin(c) * open]];
                if (body) fill(g, e.ink(0.18 * (0.5 + 0.5 * sin(a * 2 + t * 0.3)), 0.085, o), () => poly(g, p)); stroke(g, e.ink(k, al, o), 1.1 + focus * 0.5, () => poly(g, p));
            }
        };
        g.translate(x, y);
        for (let q = 5; q >= 0; q--) {
            const out = R * (0.17 + q * 0.17), open = out * (0.36 + 0.3 * (0.5 + 0.5 * sin(t * 0.5 - q * 0.75))) * (1 - focus * 0.22), rot = t * (q % 2 ? -0.09 : 0.12) + (1 - focus) * 0.35 * sin(t * 0.4 + q), split = (1 - focus) * (5 + q * 2.6), n = 7 + q * 2;
            for (const [s, k] of [[-1, 0.34], [1, 0.48]]) { g.save(); g.translate(s * split * cos(t * 0.5 + q), s * split * sin(t * 0.5 + q)); g.scale(1 + s * split * 0.0016, 1 + s * split * 0.0016); iris(out, open, n, rot, k, 0.42, 0.2 * s + q * 0.06, false); g.restore(); }
            iris(out, open, n, rot, 0.6 + focus * 0.3, 0.6 + focus * 0.4, q * 0.06, true);
            stroke(g, e.ink(0.45, 0.45), 1, () => { ring(g, 0, 0, out * 1.03); for (let i = 0; i < n * 6; i++) { const a = i / (n * 6) * TAU - rot; seg(g, cos(a) * out * 1.03, sin(a) * out * 1.03, cos(a) * out * (i % 6 ? 1.05 : 1.075), sin(a) * out * (i % 6 ? 1.05 : 1.075)); } });
        }
        const s = R * 0.05 * (1 + focus * 0.4), l = g.createRadialGradient(0, 0, 0, 0, 0, s * 3.4); l.addColorStop(0, e.ink(0.6 + focus * 0.4, 0.9)); l.addColorStop(0.25, e.ink(0.6, 0.4)); l.addColorStop(1, e.ink(0.4, 0)); fill(g, l, () => ring(g, 0, 0, s * 3.4));
    };
});

def('hash-avalanche', 'Ink-Bleed Hash Avalanche', 3, 'One flipped bit floods the grid with crimson state inversions.', (w, h, r) => {
    const c = 17, nx = Math.ceil(w / c), ny = Math.ceil(h / c), n = nx * ny, E = new Float32Array(n), bit = Uint8Array.from({ length: n }, () => r() * 2), hot = new Float32Array(n);
    let front = [], wait = 0.1, step = 0, budget = 0, wx = 0, wy = 0;
    const flip = (i, v) => { bit[i] ^= 1; E[i] = v; hot[i] = v; front.push(i); };
    return (g, t, dt, e) => {
        if ((wait -= dt) < 0 && !front.length) { wait = 0.7 + r() * 1.3; const i = floor(r() * n); flip(i, 1); budget = n * (0.35 + r() * 0.45); wx = (r() - 0.5) * 0.5; wy = (r() - 0.5) * 0.5; e.spike((i % nx) * c, floor(i / nx) * c, 0.8); }
        if (e.on && r() < dt * 9) { const i = clamp(floor(e.my / c), 0, ny - 1) * nx + clamp(floor(e.mx / c), 0, nx - 1); if (E[i] < 0.3) { flip(i, 0.8); budget = max(budget, 90); } }
        for (step += dt * 34; step >= 1; step--) {
            const next = front; front = [];
            for (const i of next) {
                if (budget <= 0) break; const x = i % nx, y = floor(i / nx); let kept = false;
                for (const [a, b] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
                    const u = x + a, v = y + b; if (u < 0 || v < 0 || u >= nx || v >= ny) continue; const j = v * nx + u; if (E[j] > 0.22) continue;
                    if (r() < 0.36 + a * wx + b * wy + 0.24 * noise(u * 0.16, v * 0.16, t * 0.3)) { flip(j, 0.75 + r() * 0.25); budget--; } else kept = true;
                }
                if (kept && r() < 0.72) front.push(i); // ink lingers at the edge before it soaks on
            }
            if (budget <= 0) front = [];
        }
        const bins = Array.from({ length: 8 }, () => []);
        for (let i = 0; i < n; i++) { E[i] *= exp(-dt * 0.5); hot[i] *= exp(-dt * 4.5); if (E[i] > 0.05) bins[min(7, floor(E[i] * 4.6 + hot[i] * 3.6))].push(i); }
        bins.forEach((b, k) => fill(g, e.ink(0.05 + k * k * 0.0194, 0.2 + k * 0.1, k * 0.05), () => { for (const i of b) { const s = c * (0.42 + min(1, E[i] * 1.3) * 0.62), x = (i % nx + 0.5) * c, y = (floor(i / nx) + 0.5) * c; bit[i] ? g.rect(x - s / 2, y - s / 2, s, s) : ring(g, x, y, s / 2); } }));
        fill(g, e.ink(0.4, 0.42), () => { for (let i = 0; i < n; i++) if (E[i] <= 0.05) { const x = (i % nx + 0.5) * c, y = (floor(i / nx) + 0.5) * c; bit[i] ? g.rect(x - 1.6, y - 1.6, 3.2, 3.2) : g.rect(x - 0.6, y - 0.6, 1.2, 1.2); } });
    };
});

// ================================================================ shared WebGL2 renderer
// Browsers allow about 16 contexts per page, so every shader layer of every instance uses this one.
const GLSL_HEAD = `#version 300 es
precision highp float;
#define TAU 6.2831853
#define PI 3.1415927
out vec4 fragColor;
uniform vec2 uR; uniform float uT, uK, uH, uPh; uniform vec3 uPal[8]; uniform vec4 uD[16]; uniform vec3 uM;
float hash(vec2 p) { vec3 q = fract(vec3(p.xyx) * .1031); q += dot(q, q.yzx + 33.33); return fract((q.x + q.y) * q.z); }
float noise(vec2 p) { vec2 i = floor(p), f = fract(p); f = f * f * f * (f * (f * 6. - 15.) + 10.); return mix(mix(hash(i), hash(i + vec2(1., 0.)), f.x), mix(hash(i + vec2(0., 1.)), hash(i + 1.), f.x), f.y) * 2. - 1.; }
mat2 rot(float a) { float c = cos(a), s = sin(a); return mat2(c, -s, s, c); }
vec3 ink(float t, float o) {
    float f = fract(uPh + o) * 8.; int i = int(f); vec3 d = mix(uPal[i % 8], uPal[(i + 1) % 8], fract(f));
    if (t <= .5) return mix(vec3(74., 4., 14.) / 255., d, max(t, 0.) * 2.);
    vec3 h = mix(d, vec3(248., 62., 58.) / 255., min((t - .5) / .3, 1.) * .75);
    return mix(h, vec3(255., 228., 230.) / 255., clamp((t - .8) / .2, 0., 1.));
}
`;
const GLSL_MAIN = `
void main() { vec2 p = vec2(gl_FragCoord.x, uH - gl_FragCoord.y) * uK; vec3 v = fx(p, (p - .5 * uR) / min(uR.x, uR.y)); float a = clamp(v.y, 0., 1.); fragColor = vec4(ink(clamp(v.x, 0., 1.), v.z) * a, a); }`;
const CONTEXTS = new Map(); // one for hardware, one for software if asked for; null: unavailable
let GL = null; // the one in use

function openGL(software) {
    software = !!software;
    if (CONTEXTS.has(software)) return (GL = CONTEXTS.get(software));
    const canvas = document.createElement('canvas');
    // Software WebGL is slower than the 2D fallback, so it counts as unavailable unless asked for.
    const gl = canvas.getContext('webgl2', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false, failIfMajorPerformanceCaveat: !software });
    CONTEXTS.set(software, null);
    if (!gl) return (GL = null);
    canvas.addEventListener('webglcontextlost', () => CONTEXTS.delete(software)); // the next frame opens a new one
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    GL = { gl, canvas, programs: new Map() }; CONTEXTS.set(software, GL);
    return GL;
}

function program(def_) {
    const { gl, programs } = GL;
    let p = programs.get(def_.id);
    if (p !== undefined) return p;
    const build = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); return s; };
    const id = gl.createProgram(), fs = build(gl.FRAGMENT_SHADER, GLSL_HEAD + def_.make + GLSL_MAIN);
    gl.attachShader(id, build(gl.VERTEX_SHADER, '#version 300 es\nlayout(location=0) in vec2 a; void main() { gl_Position = vec4(a, 0., 1.); }'));
    gl.attachShader(id, fs); gl.linkProgram(id);
    if (!gl.getProgramParameter(id, gl.LINK_STATUS) && !gl.isContextLost()) {
        console.error(`RauthBackground: ${def_.id}: ${gl.getShaderInfoLog(fs) || gl.getProgramInfoLog(id)}`);
        p = null;
    } else {
        p = { id }; for (const u of ['uR', 'uT', 'uK', 'uH', 'uPh', 'uPal', 'uD', 'uM']) p[u] = gl.getUniformLocation(id, u);
    }
    programs.set(def_.id, p);
    return p;
}

// ================================================================ options
const BLENDS = ['screen', 'lighter', 'overlay', 'difference', 'color-dodge', 'exclusion', 'source-over'];
const FALLBACK = 'hex-glyph-tide'; // shown for a shader preset when WebGL2 is missing
const MAX_LAYERS = 4;
const DEFAULTS = {
    foregroundCanvas: null, foregroundTarget: null, interactive: true, maxFps: 60, maxPixelRatio: 2, reducedMotion: 'static', softwareWebGL: false,
    colorDrift: { enabled: true, palette: PROFILES['red-spectrum'], speed: 0.25 },
    overflow: { trailDecay: 0.14, bloom: 0.65, edge: 0.5, chromaticBleed: 0.25, bufferSpill: true },
    layers: [{ preset: FALLBACK }],
};
const num = (v, d, a, b) => (Number.isFinite(v) ? clamp(v, a, b) : d);
const palette = (p) => (Array.isArray(p) ? p : PROFILES[p]);

function normalizeLayer(l) {
    if (!PRESETS.has(l.preset)) throw new RangeError(`RauthBackground: unknown preset "${l.preset}"`);
    if (l.blend && !BLENDS.includes(l.blend)) throw new RangeError(`RauthBackground: unknown blend mode "${l.blend}"`);
    if (l.drift && !palette(l.drift)) throw new RangeError(`RauthBackground: unknown drift profile "${l.drift}"`);
    return {
        preset: l.preset, blend: l.blend || 'screen', opacity: num(l.opacity, 1, 0, 1), speed: num(l.speed, 1, 0, 5), scale: num(l.scale, 1, 0.2, 4),
        drift: l.drift || null, driftSpeed: num(l.driftSpeed, 1, 0, 10), driftOffset: num(l.driftOffset, 0, -10, 10), mute: !!l.mute, solo: !!l.solo,
    };
}
function normalize(o, base = DEFAULTS) {
    const c = { ...base, ...o }, d = { ...base.colorDrift, ...o.colorDrift }, f = { ...base.overflow, ...o.overflow };
    if (!palette(d.palette)?.length) throw new RangeError('RauthBackground: unknown colour palette');
    c.colorDrift = { enabled: d.enabled !== false, palette: d.palette, speed: num(d.speed, 0.25, 0, 10) };
    c.overflow = { trailDecay: num(f.trailDecay, 0.14, 0.02, 1), bloom: num(f.bloom, 0.65, 0, 1.5), edge: num(f.edge, 0.5, 0, 1), chromaticBleed: num(f.chromaticBleed, 0.25, 0, 1), bufferSpill: f.bufferSpill !== false };
    c.maxFps = num(c.maxFps, 60, 5, 240); c.maxPixelRatio = num(c.maxPixelRatio, 2, 0.25, 2);
    c.layers = c.layers.slice(0, MAX_LAYERS).map(normalizeLayer);
    return c;
}

// ================================================================ compositor
// Resolution and frame-rate steps of the guard; the last one keeps a machine without a GPU usable.
const QUALITY = [1, 0.75, 0.55, 0.4], QUALITY_FPS = [240, 240, 30, 15], MAX_PIXELS = 3.2e6;
const find = (t) => (typeof t === 'string' ? document.querySelector(t) : t);

function mount(target, options = {}) {
    const canvas = find(target);
    if (!canvas) return null; // a page without the canvas simply has no background
    let cfg = normalize(options);
    const main = canvas.getContext('2d'), fg = find(cfg.foregroundCanvas), fctx = fg && fg.getContext('2d');
    const buffer = () => { const c = document.createElement('canvas'), g = c.getContext('2d'); return { c, g }; };
    const frame = buffer(), glow = [buffer(), buffer(), buffer(), buffer()];
    const mouse = { x: 0, y: 0, on: false }, rand = rng(0xA11CE), motion = root.matchMedia && root.matchMedia('(prefers-reduced-motion: reduce)');
    let W = 0, H = 0, k = 1, layers = [], raf = 0, last = 0, time = 0, paused = false, dead = false, energy = 0;
    let quality = 0, slow = 0, frames = 0, fps = 0, cost = 0, hot = null, spill = null, nextSpill = 6, sparks = [];

    const still = () => cfg.reducedMotion !== 'ignore' && !!motion && motion.matches;
    const lutFor = (l) => makeLut(palette(l.drift || cfg.colorDrift.palette));

    // Keep the state of a layer that survives a change, so sliders do not restart it.
    function build() {
        const old = layers;
        layers = cfg.layers.map((c) => {
            const i = old.findIndex((l) => l && l.c.preset === c.preset), l = i < 0 ? { t: 0, acc: 0, trail: buffer(), run: null, vw: 0, vh: 0, uni: new Float32Array(64) } : old[i];
            if (i >= 0) old[i] = null;
            l.c = c; l.lut = lutFor(c); l.pal = new Float32Array(24); l.lutKey = null;
            for (let q = 0; q < 8; q++) l.pal.set(l.lut[q * LUT / 8].map((v) => v / 255), q * 3);
            return l;
        });
    }

    function resize() {
        const w = canvas.clientWidth, h = canvas.clientHeight;
        if (!w || !h) return false;
        const ratio = min(root.devicePixelRatio || 1, cfg.maxPixelRatio), nk = min(ratio, sqrt(MAX_PIXELS / (w * h))) * QUALITY[quality];
        if (w === W && h === H && nk === k) return true;
        W = w; H = h; k = nk;
        const pw = max(1, round(W * k)), ph = max(1, round(H * k)), size = (c, d) => { c.width = max(1, round(pw / d)); c.height = max(1, round(ph / d)); };
        size(canvas, 1); size(frame.c, 1); glow.forEach((b, i) => size(b.c, 2 << i)); layers.forEach((l) => { size(l.trail.c, 2); l.sized = k; });
        if (fg) { fg.width = round(W); fg.height = round(H); }
        return true;
    }

    // ---- one layer into the transparent frame buffer
    function render(l, dt) {
        const c = l.c, g = frame.g, pw = frame.c.width, ph = frame.c.height, over = cfg.overflow.edge * 0.2, vw = W * (1 + 2 * over) / c.scale, vh = H * (1 + 2 * over) / c.scale;
        const shaderOk = PRESETS.get(c.preset).shader && openGL(cfg.softwareWebGL) && program(PRESETS.get(c.preset));
        const p = PRESETS.get(c.preset).shader && !shaderOk ? PRESETS.get(FALLBACK) : PRESETS.get(c.preset);
        if (l.p !== p || abs(vw - l.vw) > 1 || abs(vh - l.vh) > 1) {
            l.p = p; l.vw = vw; l.vh = vh; const r = rng(p.id.length * 7919 + p.id.charCodeAt(0) * 131);
            l.run = p.shader ? p.uniforms && p.uniforms(vw, vh, r) : p.make(vw, vh, r);
        }
        if (l.sized !== k) { l.trail.c.width = max(1, round(pw / 2)); l.trail.c.height = max(1, round(ph / 2)); l.sized = k; }
        const step = dt * c.speed, dr = cfg.colorDrift; l.t += step;
        const wob = time * dr.speed * c.driftSpeed, phase = c.driftOffset + (dr.enabled ? wob * 0.1 + 0.05 * sin(wob * 0.9 + c.driftOffset * TAU) : 0);
        const X = (x) => x * c.scale - over * W, Y = (y) => y * c.scale - over * H;
        const e = {
            ink: (tier, a = 1, off = 0) => css(tone(l.lut, phase + off, tier), a), on: mouse.on && cfg.interactive,
            mx: (mouse.x + over * W) / c.scale, my: (mouse.y + over * H) / c.scale,
            spike: (x, y, s) => { energy = min(1, energy + s * 0.5 * c.opacity); hot = { x: X(x), y: Y(y), s }; },
        };
        g.setTransform(1, 0, 0, 1, 0, 0); g.globalAlpha = 1; g.globalCompositeOperation = 'source-over'; g.clearRect(0, 0, pw, ph);
        if (p.shader) shade(l, p, step, phase, e, over);
        else {
            g.save(); g.setTransform(k * c.scale, 0, 0, k * c.scale, -over * W * k, -over * H * k); g.lineCap = g.lineJoin = 'round';
            l.run(g, l.t, step, e); g.restore();
        }
        trail(l, dt);
    }

    function shade(l, p, step, phase, e, over) {
        const { gl, canvas: gc } = GL, pr = program(p), pw = frame.c.width, ph = frame.c.height;
        if (gc.width < pw || gc.height < ph) { gc.width = max(gc.width, pw); gc.height = max(gc.height, ph); }
        if (l.run) l.run(l.uni, l.t, step, e);
        gl.viewport(0, 0, pw, ph); gl.useProgram(pr.id); gl.disable(gl.BLEND);
        // Shaders see the same overscanned space as 2D presets: one unit is one CSS pixel at scale 1.
        gl.uniform2f(pr.uR, l.vw, l.vh); gl.uniform1f(pr.uT, l.t + 20); gl.uniform1f(pr.uK, l.vw / pw); gl.uniform1f(pr.uH, ph); gl.uniform1f(pr.uPh, mod(phase, 1));
        gl.uniform3fv(pr.uPal, l.pal); gl.uniform4fv(pr.uD, l.uni); gl.uniform3f(pr.uM, e.mx, e.my, e.on ? 1 : 0);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        frame.g.drawImage(gc, 0, gc.height - ph, pw, ph, 0, 0, pw, ph);
    }

    // Phosphor persistence as a running average, so still parts keep their brightness at any decay.
    function trail(l, dt) {
        const d = cfg.overflow.trailDecay; if (d >= 1) return;
        const { c, g } = l.trail; l.acc = 1 - (1 - l.acc) * pow(1 - d, dt * 60);
        if (l.acc > 0.14) { // small steps would round to nothing in 8 bits and leave ghosts
            g.globalCompositeOperation = 'destination-out'; g.globalAlpha = l.acc; g.fillRect(0, 0, c.width, c.height);
            g.globalCompositeOperation = 'lighter'; g.globalAlpha = min(1, l.acc * 1.5); g.drawImage(frame.c, 0, 0, c.width, c.height); l.acc = 0;
        }
        const f = frame.g; f.setTransform(1, 0, 0, 1, 0, 0); f.globalCompositeOperation = 'destination-over'; f.globalAlpha = 0.6; f.drawImage(c, 0, 0, frame.c.width, frame.c.height); f.globalAlpha = 1; f.globalCompositeOperation = 'source-over';
    }

    // ---- overflow passes on the fused picture
    function bloom() {
        const o = cfg.overflow, pw = canvas.width, ph = canvas.height; if (!o.bloom && !o.chromaticBleed) return;
        let src = canvas;
        for (const b of glow) { b.g.globalCompositeOperation = 'copy'; b.g.drawImage(src, 0, 0, b.c.width, b.c.height); src = b.c; }
        if (o.chromaticBleed) { // two ghosts of the picture, further apart on a threat spike
            const s = (1.2 + energy * 13 * o.chromaticBleed) * k; main.globalCompositeOperation = 'lighter'; main.globalAlpha = o.chromaticBleed * (0.16 + energy * 0.5);
            main.drawImage(glow[0].c, -s, 0, pw, ph); main.drawImage(glow[0].c, s, s * 0.3, pw, ph);
        }
        if (o.bloom) {
            for (let i = 3; i > 0; i--) { const b = glow[i - 1]; b.g.globalCompositeOperation = 'lighter'; b.g.globalAlpha = 0.75; b.g.drawImage(glow[i].c, 0, 0, b.c.width, b.c.height); b.g.globalAlpha = 1; }
            main.globalCompositeOperation = 'lighter'; main.globalAlpha = min(1, o.bloom * (0.3 + energy * 0.12)); main.drawImage(glow[1].c, 0, 0, pw, ph);
        }
        main.globalAlpha = 1;
    }

    function burst(x = W / 2, y = H / 2, s = 1) {
        spill = { x, y, s, age: 0, bits: Array.from({ length: 34 }, () => ({ a: rand() * TAU, d: 40 + rand() * 190, c: Array.from({ length: 2 + floor(rand() * 6) }, () => HEX[floor(rand() * 16)]).join(''), z: 9 + rand() * 7 })), cuts: Array.from({ length: 6 }, () => [(rand() - 0.5) * 220, 3 + rand() * 20, (rand() - 0.5) * 90]) };
        energy = min(1, energy + 0.4 * s);
    }
    function drawSpill(dt) {
        if (cfg.overflow.bufferSpill && (nextSpill -= dt) < 0) { nextSpill = 7 + rand() * 9; if (hot) burst(hot.x, hot.y, 0.7); }
        if (!spill) return;
        spill.age += dt / 0.95; const p = spill.age; if (p >= 1) { spill = null; return; }
        const { x, y, s } = spill, env = sin(PI * pow(p, 0.6)) * s, lut = layers[0].lut, ph = time * 0.05; // out fast, then snapped back
        for (const [dy, h, dx] of spill.cuts) {
            const y0 = clamp((y + dy) * k, 0, canvas.height - 1), hh = min(h * k, canvas.height - y0), w = min(W, 520) * k, x0 = clamp(x * k - w / 2, 0, max(0, canvas.width - w)), ww = min(w, canvas.width);
            if (hh > 0) { main.globalCompositeOperation = 'lighter'; main.globalAlpha = 0.5 * env; main.drawImage(canvas, x0, y0, ww, hh, x0 + dx * env * k, y0, ww, hh); }
        }
        main.globalAlpha = 1; main.save(); main.setTransform(k, 0, 0, k, 0, 0);
        const R = 40 + 210 * env, l = main.createRadialGradient(x, y, 0, x, y, R); l.addColorStop(0, css(tone(lut, ph, 0.6), 0.3 * env)); l.addColorStop(0.5, css(tone(lut, ph + 0.2, 0.4), 0.14 * env)); l.addColorStop(1, css(tone(lut, ph, 0.2), 0));
        fill(main, l, () => ring(main, x, y, R));
        for (const b of spill.bits) { font(main, b.z); main.fillStyle = css(tone(lut, ph + b.a * 0.05, 0.62 + 0.35 * env), env); main.fillText(b.c, x + cos(b.a) * b.d * env, y + sin(b.a) * b.d * env * 0.7); }
        main.restore();
    }

    function base() {
        const w = canvas.width, h = canvas.height;
        if (cfg.layers.some((c) => !c.mute && (c.blend === 'difference' || c.blend === 'exclusion'))) {
            // Subtracting two reds can leave cyan; put the hue back and keep the lightness.
            main.globalCompositeOperation = 'hue'; main.globalAlpha = 1; main.fillStyle = '#DC2626'; main.fillRect(0, 0, w, h);
        }
        const g = main.createRadialGradient(w / 2, h * 0.45, 0, w / 2, h * 0.45, hypot(w, h) * 0.6); g.addColorStop(0, '#0A0305'); g.addColorStop(1, '#050203');
        main.globalCompositeOperation = 'destination-over'; main.fillStyle = g; main.fillRect(0, 0, w, h); main.globalCompositeOperation = 'source-over';
    }

    // ---- sparks, glyphs and mist that leave the card's border outwards; the inside is always cleared
    function foreground(dt) {
        if (!fg) return;
        fctx.clearRect(0, 0, fg.width, fg.height);
        // Measured every frame: the card moves on scroll and grows with a message, and must stay clear.
        const el = find(cfg.foregroundTarget), a = el && el.getBoundingClientRect(), b = fg.getBoundingClientRect(), card = a && { x: a.left - b.left, y: a.top - b.top, w: a.width, h: a.height };
        if (!card || !card.w) { sparks = []; return; }
        const rate = (16 + energy * 60) * (0.3 + cfg.overflow.edge * 1.4);
        for (let n = rate * dt; n > 0 && sparks.length < 110; n--) {
            if (rand() > n) continue;
            const u = rand() * 2 * (card.w + card.h), kind = rand(); let x, y, a;
            if (u < card.w) { x = card.x + u; y = card.y; a = -PI / 2; } else if (u < 2 * card.w) { x = card.x + u - card.w; y = card.y + card.h; a = PI / 2; } else if (u < 2 * card.w + card.h) { x = card.x; y = card.y + u - 2 * card.w; a = PI; } else { x = card.x + card.w; y = card.y + u - 2 * card.w - card.h; a = 0; }
            a += (rand() - 0.5) * 1.5; const v = kind < 0.25 ? 7 : 14 + rand() * 38; sparks.push({ x, y, vx: cos(a) * v, vy: sin(a) * v - 5, l: 1, d: 0.35 + rand() * 0.6, kind, c: HEX[floor(rand() * 16)] + HEX[floor(rand() * 16)], o: rand() });
        }
        const lut = layers.length ? layers[0].lut : makeLut(PROFILES['red-spectrum']), ph = time * cfg.colorDrift.speed * 0.1;
        for (let i = sparks.length; i--;) {
            const s = sparks[i]; s.l -= dt * s.d; if (s.l <= 0) { sparks[i] = sparks[sparks.length - 1]; sparks.pop(); continue; }
            s.x += s.vx * dt; s.y += s.vy * dt; const a = sin(PI * s.l), col = (t, al) => css(tone(lut, ph + s.o * 0.4, t), al);
            if (s.kind < 0.25) { const R = 20 + 34 * (1 - s.l), g = fctx.createRadialGradient(s.x, s.y, 0, s.x, s.y, R); g.addColorStop(0, col(0.5, 0.16 * a)); g.addColorStop(1, col(0.3, 0)); fill(fctx, g, () => ring(fctx, s.x, s.y, R)); }
            else if (s.kind < 0.5) { font(fctx, 10); fctx.fillStyle = col(0.66, 0.75 * a); fctx.fillText(s.c, s.x, s.y); }
            else stroke(fctx, col(0.6 + s.l * 0.35, a), 1.2, () => seg(fctx, s.x, s.y, s.x - s.vx * 0.14, s.y - s.vy * 0.14));
        }
        const m = 7; fctx.clearRect(card.x + m, card.y + m, card.w - 2 * m, card.h - 2 * m);
    }

    function draw(dt) {
        time += dt; energy *= exp(-dt * 2.6);
        main.setTransform(1, 0, 0, 1, 0, 0); main.globalAlpha = 1; main.globalCompositeOperation = 'source-over'; main.clearRect(0, 0, canvas.width, canvas.height);
        const solo = layers.some((l) => l.c.solo);
        for (const l of layers) {
            if (l.c.mute || (solo && !l.c.solo) || !l.c.opacity) continue;
            render(l, dt);
            // The fusion buffer starts transparent, so dodge and overlay also show where nothing lies below.
            main.globalCompositeOperation = l.c.blend; main.globalAlpha = l.c.opacity; main.drawImage(frame.c, 0, 0); main.globalAlpha = 1;
        }
        bloom(); if (layers.length) drawSpill(dt); base(); foreground(dt);
    }

    // ---- clock
    function tick(now) {
        raf = 0; if (dead || paused) return;
        raf = requestAnimationFrame(tick);
        const gap = 1000 / min(cfg.maxFps, QUALITY_FPS[quality]), ms = now - last;
        if (ms < gap - 2) return;
        last = now;
        if (!canvas.getClientRects().length || !resize()) return; // hidden by the page
        const t0 = performance.now(); draw(min(ms, 50) / 1000); cost = lerp(cost, performance.now() - t0, 0.1);
        fps = fps ? lerp(fps, 1000 / ms, 0.06) : 1000 / ms;
        // Guard: after two slow seconds, draw fewer pixels. The cap keeps one long gap, as after a hidden tab, from counting.
        if (++frames > 45) { slow = ms > gap * 1.45 ? slow + min(ms, 250) : max(0, slow - ms * 0.6); if (slow > 2000 && quality < QUALITY.length - 1) { quality++; slow = 0; frames = 0; } }
    }
    function start() {
        cancelAnimationFrame(raf); raf = 0; if (dead || paused) return;
        if (still()) { if (resize()) for (let i = 0; i < 45; i++) draw(1 / 30); if (fctx) fctx.clearRect(0, 0, fg.width, fg.height); return; } // one settled picture
        last = performance.now(); raf = requestAnimationFrame(tick);
    }

    const onMove = (ev) => { const b = canvas.getBoundingClientRect(); mouse.x = ev.clientX - b.left; mouse.y = ev.clientY - b.top; mouse.on = mouse.x >= 0 && mouse.y >= 0 && mouse.x <= b.width && mouse.y <= b.height && ev.pointerType !== 'touch'; };
    const onDown = (ev) => { onMove(ev); if (cfg.interactive && cfg.overflow.bufferSpill && !spill && mouse.on) burst(mouse.x, mouse.y); };
    const onLeave = () => { mouse.on = false; }, onResize = () => { if (still()) start(); };
    const events = [[root, 'pointermove', onMove], [root, 'pointerdown', onDown], [root, 'resize', onResize], [document.documentElement, 'pointerleave', onLeave]];
    events.forEach(([o, n, f]) => o.addEventListener(n, f, { passive: true }));
    if (motion && motion.addEventListener) motion.addEventListener('change', start);
    build(); start();

    return {
        canvas,
        get config() { return cfg; },
        get stats() { return { fps, cost, quality: QUALITY[quality], webgl: !!GL }; },
        update(o) { cfg = normalize(o, cfg); build(); if (still() || !raf) start(); return this; },
        burst,
        pause() { paused = true; cancelAnimationFrame(raf); raf = 0; },
        resume() { if (paused) { paused = false; frames = slow = 0; start(); } },
        destroy() { dead = true; cancelAnimationFrame(raf); events.forEach(([o, n, f]) => o.removeEventListener(n, f)); if (motion && motion.removeEventListener) motion.removeEventListener('change', start); },
    };
}

const api = {
    mount, defaults: DEFAULTS, profiles: PROFILES, blends: BLENDS, categories: CATEGORIES, maxLayers: MAX_LAYERS,
    presets: [...PRESETS.values()].map(({ id, name, category, text, shader }) => ({ id, name, category, text, shader })),
};
root.RauthBackground = api;
if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
