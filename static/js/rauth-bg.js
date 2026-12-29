// RauthBackground: all-red generative presets and a compositor that fuses up to four of them.
// No dependencies. Pixel fields use WebGL2; the glyph tide is Canvas 2D and stands in without a GPU.
// The live look is in login-bg.js, the options are in docs/background.md.
(function (root) {
'use strict';
const { sin, cos, abs, min, max, floor, round, hypot, PI, sqrt, exp, pow } = Math;
const TAU = PI * 2;
const HEX = '0123456789ABCDEF';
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

const seg = (g, x1, y1, x2, y2) => { g.moveTo(x1, y1); g.lineTo(x2, y2); };
const ring = (g, x, y, r) => { g.moveTo(x + r, y); g.arc(x, y, max(r, 0), 0, TAU); };
function stroke(g, style, width, path) {
    g.strokeStyle = style; g.lineWidth = width; g.beginPath(); path(); g.stroke();
}
function fill(g, style, path) { g.fillStyle = style; g.beginPath(); path(); g.fill(); }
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
// 2D:     def(id, (w, h, r) => (g, t, dt, e) => draw)
// shader: def(id, glsl [, (w, h, r) => (u, t, dt, e) => fill u])
// e = { ink(tier, alpha, offset), spike(x, y, strength), mx, my, on }
const PRESETS = new Map();
function def(id, make, uniforms) {
    PRESETS.set(id, { id, make, uniforms, shader: typeof make === 'string' });
}

// Horizontal and diagonal currents of hex glyphs that mutate in flight.
def('hex-glyph-tide', (w, h, r) => {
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

// Shared by the two fields below: layered noise, and a swirl around the pointer.
const FIELD = `
float F(vec2 p);
float fbm(vec2 p) { float a = .5, s = 0.; for (int i = 0; i < 4; i++) { s += a * noise(p); p = rot(.6) * p * 2.03 + 3.1; a *= .5; } return s; }
vec2 stir(vec2 q) { vec2 d = q - (uM.xy - .5 * uR) / min(uR.x, uR.y); return q + uM.z * vec2(-d.y, d.x) * exp(-dot(d, d) * 10.) * .8; }`;

// Discharge crawls through a fluid.
def('plasma-veins', `${FIELD}
vec3 glow(vec2 q, float w) { float h = abs(F(q)), c = exp(-h * w), a = exp(-h * w * .22); return vec3(.18 + a * .28 + c * c * .5, a * .32 + c * .7, a * .25); }
float F(vec2 p) {
    float t = uT;
    float s = 9.;
    for (float i = 0.; i < 4.; i++) { vec2 v = p * (1.1 + i * .5) + i * 7.; v += .5 * vec2(fbm(v + t * .06), fbm(v + 4. - t * .05)); s = min(s, abs(noise(v + t * .03)) * (1. + i * .5)); } return s;
}
vec3 fx(vec2 p, vec2 q) { q = stir(q); return glow(q, 24.); }`);

// Dust lit from inside, folding slowly.
def('crimson-nebula', `${FIELD}
vec3 smoke(vec2 q, float lo, float hi) { float h = F(q), b = smoothstep(lo, hi, h); return vec3(.04 + b * .4 + b * b * b * b * .2, b * .7, h * .3); }
float F(vec2 p) {
    float t = uT;
    vec2 v = p * 1.5;
    vec2 a = vec2(fbm(v + t * .02), fbm(v + 5.2)), b = vec2(fbm(v + 3. * a + 1.7 - t * .025), fbm(v + 3. * a + 8.3));
    return fbm(v + 3.2 * b) * .9 + .55 * dot(a, a) + .22 * b.y;
}
vec3 fx(vec2 p, vec2 q) { q = stir(q); return smoke(q, -.3, .62); }`);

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
    mount, defaults: DEFAULTS, profiles: PROFILES, blends: BLENDS, maxLayers: MAX_LAYERS,
    presets: [...PRESETS.values()].map(({ id, shader }) => ({ id, shader })),
};
root.RauthBackground = api;
if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
