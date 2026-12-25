# README graphics

GitHub shows these files through `<img>` tags, so none of them may need a script, a web font or a second file. Run every command below from the repository root.

| File | How it is made |
|:---|:---|
| `banner-*.svg`, `features-*.svg`, `how-it-works-*.svg` | By hand, see [SVGs](#svgs) |
| `social-preview.svg`, [`../social-preview.png`](../social-preview.png) | See [Social preview](#social-preview) |
| [`assets/readme/screenshots`](../../assets/readme/screenshots) | See [Screenshots](#screenshots) |
| `demo-tour.webp`, `demo-tour-still.webp` | Slideshow of four screenshots, see [Demo tour](#demo-tour) |

## SVGs

- Animate only `opacity`, `transform` and `stroke-dashoffset`. Intros play once, loops last 4 to 12 seconds, and every file stays under 1 MB.
- Keep the `prefers-reduced-motion` rule. With it on, the file must still look finished.
- `features-*` and `how-it-works-*` hold each label twice: class `d` for desktop, class `m` for images narrower than 600 px. Change both.
- Edit the dark file and derive the light one from it. The two banners differ in more than colour, so edit both.

```bash
for f in features how-it-works; do
  sed 's/#2a0c0c/#ffffff/g;s/#f3e6e6/#2a0c0c/g;s/#5c2020/#f3c4c4/g;s/#ef4444/#dc2626/g;s/#c9a0a0/#7a3b3b/g' \
    .github/assets/$f-dark.svg > .github/assets/$f-light.svg
done
```

## Social preview

```bash
npx playwright screenshot --viewport-size="1280,640" "file://$PWD/.github/assets/social-preview.svg" .github/social-preview.png
```

GitHub does not read this file. Upload it under **Settings → General → Social preview**.

## Screenshots

Use a throwaway stack with example data only, never a real deployment: `example.com` hosts, made-up names, and [documentation IP ranges](https://www.rfc-editor.org/rfc/rfc5737). Follow the [quick start](../../README.md#quick-start) with `PUBLIC_URL=http://localhost:5980` and `COOKIE_DOMAIN=localhost`, then add some users and rules.

Save this as `tour.mjs`, and run `npm install --no-save playwright && npx playwright install chromium && node tour.mjs`:

```js
import { chromium } from 'playwright';

const app = 'http://localhost:5980';
const look = { viewport: { width: 1440, height: 900 }, colorScheme: 'dark' };
const pages = {
  overview: '/rauthmgmt#overview',
  users: '/rauthmgmt#users',
  'live-feed': '/rauthmgmt#live-feed',
  'public-access': '/rauthmgmt#bypass',
  'ip-feeds': '/rauthmgmt#ip-feeds',
  'audit-log': '/rauthmgmt#audit',
  profile: '/rauthprofile',
};
const browser = await chromium.launch({ headless: false });

// Sign in by hand in the window that opens. This part is not recorded.
const login = await browser.newContext(look);
const page = await login.newPage();
await page.goto(`${app}/rauthmgmt`);
await page.waitForURL((url) => url.pathname === '/rauthmgmt', { timeout: 0 });

const demo = await browser.newContext({
  ...look, storageState: await login.storageState(), recordVideo: { dir: 'tour', size: look.viewport },
});
const tab = await demo.newPage();
for (const [name, path] of Object.entries(pages)) {
  await tab.goto(app + path);
  await tab.waitForTimeout(2000);
  await tab.screenshot({ path: `assets/readme/screenshots/${name}.png` });
}
await demo.close(); // writes the video to tour/
await browser.close();
```

Look at each picture at full size before you commit it, and commit only the pages that changed. `login.png` is the same page without a session, and `public-access.png` is scrolled to the rule list.

## Demo tour

Rebuild the slideshow after one of its four screenshots changed:

```bash
docker run --rm -v "$PWD:/src" -w /src python:3.14-slim sh -c 'apt-get update -qq && apt-get install -qq -y fonts-dejavu-core && pip install -q pillow && python .github/assets/build-screenshot-tour.py'
```

`tour.mjs` also records a video. To use it instead, convert it to both formats:

```bash
cp "$(ls -t tour/*.webm | head -n 1)" tour.webm   # the newest recording
docker run --rm -v "$PWD:/work" -w /work linuxserver/ffmpeg -i tour.webm -vf scale=1280:-2 -c:v libx264 -pix_fmt yuv420p -movflags +faststart tour.mp4
docker run --rm -v "$PWD:/work" -w /work linuxserver/ffmpeg -i tour.webm -vf fps=5,scale=960:-2 -loop 0 tour.webp
```

GitHub plays an MP4 only as an attachment: drop the file into the text box of an issue and put the URL it returns on its own line in the README. Keep the WebP next to it, because other sites and offline copies do not play the attachment.
