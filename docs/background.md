# Sign-in background

`static/js/rauth-bg.js` draws the animated background of the sign-in page. It has no dependencies, contains 32 presets and can fuse up to four of them. `static/js/login-bg.js` holds the look that is live. It is a separate file because the content security policy forbids inline scripts.

## Change the look

Replace the content of `static/js/login-bg.js` with another config and rebuild. A single preset is enough:

```js
RauthBackground.mount('#matrix-bg', {
    reducedMotion: 'ignore', // login.js already honours the system setting
    layers: [{ preset: 'aegis-hex-barrier' }],
});
```

The maintainer's preview studio lives in `.bg-preview/`, which is not in the repository. Its **Copy config** button produces this file.

## Options

| Option | Default | Meaning |
|---|---|---|
| `layers` | hex tide | 1 to 4 layers, drawn in order |
| `colorDrift` | `{ enabled: true, palette, speed: 0.25 }` | Colours the layers move through. `palette` is a profile name or a list of `#rrggbb` colours. Colours outside the red family are pulled back to red. |
| `overflow.trailDecay` | `0.14` | 0.02 to 1. Lower leaves longer trails, 1 leaves none. |
| `overflow.bloom` | `0.65` | 0 to 1.5, glow around bright parts |
| `overflow.edge` | `0.5` | 0 to 1. How far the picture extends past the canvas (0.5 is 10 % on each side), and how many particles leave the card's border |
| `overflow.chromaticBleed` | `0.25` | 0 to 1, red ghosts that move apart on an impact |
| `overflow.bufferSpill` | `true` | Occasional bursts of hex fragments, also on a click |
| `foregroundCanvas`, `foregroundTarget` | none | A canvas above the card and the card's selector. Particles leave the card outwards; the inside of the card is always kept clear. |
| `interactive` | `true` | React to the pointer |
| `maxFps`, `maxPixelRatio` | `60`, `2` | Upper limits |
| `reducedMotion` | `'static'` | `'static'` shows one still picture if the system asks for reduced motion. `'ignore'` leaves that decision to the page. |
| `softwareWebGL` | `false` | Allow WebGL without a GPU (slow) |

A layer takes `preset`, `blend` (`screen`, `lighter`, `overlay`, `difference`, `color-dodge`, `exclusion`, `source-over`), `opacity`, `speed`, `scale`, `drift` (a profile or a list of colours), `driftSpeed`, `driftOffset`, `mute` and `solo`.

`mount` returns `update(options)`, `burst(x, y)`, `pause()`, `resume()`, `destroy()`, `config` and `stats`. It returns `null` if the page has no such canvas. The canvas needs a size from CSS. `RauthBackground.presets`, `.profiles` and `.blends` list the valid names.

## Slow machines

Eight presets need WebGL2. Without a GPU they are replaced by `hex-glyph-tide`. If frames stay slow for about two seconds, the engine lowers its resolution, then its frame rate, down to 40 % and 15 frames per second.

## Add a preset

Add a `def(...)` block in `rauth-bg.js`. Draw on the transparent buffer only, take every colour from `e.ink(tier, alpha, offset)`, and scale motion by `t` and `dt`. `tests/rauth-bg.test.mjs` runs every 2D preset and checks these rules.
