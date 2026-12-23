// Draw the brand pictures from the HTML files in this folder.
//
// Usage: node render.mjs [output folder]
// Needs Node and the puppeteer package. Any browser that takes a screenshot at
// a device scale of 2 gives the same picture.
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import puppeteer from 'puppeteer';

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.argv[2] ?? join(here, '..'));
// file, theme, output, width and height in CSS pixels
const PICTURES = [
  ['banner.html', 'dark', 'banner-dark.png', 1280, 400],
  ['banner.html', 'light', 'banner-light.png', 1280, 400],
  ['how-it-works.html', 'dark', 'how-it-works-dark.png', 1280, 610],
  ['how-it-works.html', 'light', 'how-it-works-light.png', 1280, 610],
  ['social.html', 'dark', '../social-preview.png', 1280, 640],
];

const browser = await puppeteer.launch({ args: ['--no-sandbox', '--allow-file-access-from-files'] });
const page = await browser.newPage();
for (const [file, theme, name, width, height] of PICTURES) {
  await page.setViewport({ width, height, deviceScaleFactor: 2 });
  await page.goto('about:blank');
  await page.goto(`${pathToFileURL(join(here, file))}#${theme}`, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  await new Promise((r) => setTimeout(r, 400));
  await page.screenshot({ path: join(out, name), omitBackground: true });
}
await browser.close();
