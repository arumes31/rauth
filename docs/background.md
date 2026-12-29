# Sign-in background

`static/js/rauth-bg.js` draws the animated background of the sign-in page. It has no dependencies and fuses up to four layers. `static/js/login-bg.js` holds the look that is live. It is a separate file because the content security policy forbids inline scripts.

## Presets

| Preset | Draws with | Look |
|---|---|---|
| `plasma-veins` | WebGL2 | Bright veins crawling through a fluid |
| `crimson-nebula` | WebGL2 | Slowly folding red dust |
| `hex-glyph-tide` | Canvas 2D | Streams of hex characters, also the fallback without a GPU |

The live look is `plasma-veins` with a faint `crimson-nebula` over it, without any reaction to the mouse. To change it, edit `static/js/login-bg.js` and rebuild.

## Options

| Option | Default | Meaning |
|---|---|---|
| `layers` | hex tide | 1 to 4 layers, drawn in order |
| `colorDrift` | `{ enabled: true, palette, speed: 0.25 }` | Colours the layers move through. `palette` is a profile name or a list of `#rrggbb` colours. Colours outside the red family are pulled back to red. |
| `overflow.trailDecay` | `0.14` | 0.02 to 1. Lower leaves longer trails, 1 leaves none. |
| `overflow.bloom` | `0.65` | 0 to 1.5, glow around bright parts |
| `overflow.edge` | `0.5` | 0 to 1. How far the picture extends past the canvas (0.5 is 10 % on each side), and how many particles leave the card's border |
| `overflow.chromaticBleed` | `0.25` | 0 to 1, red ghosts that move apart on an impact |
| `overflow.bufferSpill` | `true` | A burst of hex fragments on a click |
| `foregroundCanvas`, `foregroundTarget` | none | A canvas above the card and the card's selector. Particles leave the card outwards; the inside of the card is always kept clear. |
| `interactive` | `true` | React to the pointer and to clicks |
| `maxFps`, `maxPixelRatio` | `60`, `2` | Upper limits |
| `reducedMotion` | `'static'` | `'static'` shows one still picture if the system asks for reduced motion. `'ignore'` leaves that decision to the page. |
| `softwareWebGL` | `false` | Allow WebGL without a GPU (slow) |

A layer takes `preset`, `blend` (`screen`, `lighter`, `overlay`, `difference`, `color-dodge`, `exclusion`, `source-over`), `opacity`, `speed`, `scale` (no effect on the two WebGL2 presets, which always fill the canvas), `drift` (a profile or a list of colours), `driftSpeed`, `driftOffset`, `mute` and `solo`.

`mount` returns `update(options)`, `burst(x, y)`, `pause()`, `resume()`, `destroy()`, `config` and `stats`. It returns `null` if the page has no such canvas. The canvas needs a size from CSS. `RauthBackground.presets`, `.profiles` and `.blends` list the valid names.

## Slow machines

The two WebGL2 presets need a GPU. Without one they are replaced by `hex-glyph-tide`. If frames stay slow for about two seconds, the engine lowers its resolution, then its frame rate, down to 40 % and 15 frames per second.

## Add a preset

Add a `def(...)` block in `rauth-bg.js`. Draw on the transparent buffer only, take every colour from `e.ink(tier, alpha, offset)`, and scale motion by `t` and `dt`. `tests/rauth-bg.test.mjs` runs every 2D preset and checks these rules. It has no WebGL, so check a shader preset in a browser.
