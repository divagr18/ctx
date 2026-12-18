#!/usr/bin/env node
/**
 * Zero-dependency renderer for all ctx launch graphics (6 options x 2 sizes + 5 social banners + contact sheet).
 * Uses headless Chrome or Edge already installed on the machine.
 *
 * Usage (from repo root): node docs/assets/src/launch/render.mjs [filter]
 */
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { jobs, LAUNCH_OPTIONS, MARK } from './cards.mjs';

const execFileAsync = promisify(execFile);
const SRC = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(SRC, '..', '..');
const filter = process.argv[2];

const BROWSER_CANDIDATES = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
];
const BROWSER = BROWSER_CANDIDATES.find((p) => existsSync(p));
if (!BROWSER) {
  throw new Error('Chrome or Edge is required to render launch graphics');
}

const BASE_CSS = readFileSync(join(SRC, 'base.css'), 'utf8');
const ART_JS = readFileSync(join(SRC, 'art.js'), 'utf8');
const FONTS_LINK =
  '<link rel="preconnect" href="https://fonts.googleapis.com">' +
  '<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=block" rel="stylesheet">';

function pageHtml(job) {
  return `<!doctype html><html><head><meta charset="utf-8">${FONTS_LINK}
<style>${BASE_CSS}</style><style>${job.css ?? ''}</style>
<style>.stage{zoom:${job.k}}</style></head>
<body>${job.body}
<div style="position:absolute;left:-9999px;top:0"><span style="font:650 20px 'Space Grotesk'">a</span><span style="font:500 20px 'Space Grotesk'">a</span><span style="font:400 20px Inter">a</span><span style="font:400 20px 'IBM Plex Mono'">a</span></div>
<script>${ART_JS}</script>
<script>const K=${job.k};(async()=>{try{await document.fonts.ready;await document.fonts.load("650 100px 'Space Grotesk'");${job.script ?? ''}}catch(e){console.error(e)}})();</script>
</body></html>`;
}

async function renderOne(tmpDir, idx, job) {
  const w = Math.round(job.w * job.k);
  const h = Math.round(job.h * job.k);
  const htmlPath = join(tmpDir, `job-${idx}.html`);
  writeFileSync(htmlPath, pageHtml(job), 'utf8');
  const outPath = join(ASSETS, job.out);
  mkdirSync(dirname(outPath), { recursive: true });
  await execFileAsync(BROWSER, [
    '--headless=new',
    '--disable-gpu',
    '--hide-scrollbars',
    '--force-device-scale-factor=1',
    `--window-size=${w},${h}`,
    '--virtual-time-budget=8000',
    `--screenshot=${outPath}`,
    pathToFileURL(htmlPath).href,
  ]);
  console.log(`${job.out}  ${w}x${h}  ${Math.round(statSync(outPath).size / 1024)} KB`);
}

async function renderContactSheet(tmpDir) {
  const dataUri = (rel) => `data:image/png;base64,${readFileSync(join(ASSETS, rel)).toString('base64')}`;
  const W = 1920;
  const inner = W - 120;
  const cardW = Math.floor((inner - 56) / 3);
  const sheetCss = `
    body{background:#080808;color:#f3f1ee;font-family:Inter,sans-serif;-webkit-font-smoothing:antialiased}
    .sheet{padding:52px 60px 56px;width:${W}px}
    .sheet header{display:flex;align-items:center;justify-content:space-between;padding-bottom:24px;border-bottom:1px solid #292929;margin-bottom:32px}
    .sheet header .brand{font-size:32px}
    .sheet header .t{font:13px 'IBM Plex Mono';text-transform:uppercase;letter-spacing:.05em;color:#9b9b9b}
    .row{display:flex;gap:28px;align-items:flex-end;flex-wrap:nowrap}
    figure{margin:0}
    figure img{display:block;border:1px solid #303030}
    figcaption{display:flex;justify-content:space-between;gap:16px;margin-top:14px;font:14px 'IBM Plex Mono';color:#8a8a8a;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap;align-items:center}
    figcaption b{display:flex;align-items:center;font:500 20px 'Space Grotesk';letter-spacing:-.5px;text-transform:none;color:#e6e3dd}
    .num{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;background:#ff5b35;color:#100b09;font:500 14px 'IBM Plex Mono';margin-right:12px}`;
  const optFig = (o) => {
    const rel = `launch/launch-${o.id}-${o.slug}-1200x675.png`;
    return `<figure><img src="${dataUri(rel)}" width="${cardW}"><figcaption><b><span class="num">${o.id}</span>${o.title}</b><span>1200x675 · 1600x900</span></figcaption></figure>`;
  };
  const body = `<div class="sheet">
    <header><div class="brand">${MARK}ctx</div><span class="t">Launch graphic · 6 options · github.com/divagr18/ctx</span></header>
    <div class="row" style="margin-bottom:36px">${LAUNCH_OPTIONS.slice(0, 3).map(optFig).join('')}</div>
    <div class="row">${LAUNCH_OPTIONS.slice(3).map(optFig).join('')}</div>
  </div>`;
  await renderOne(tmpDir, 999, { out: 'launch-options.png', w: W, h: 1000, k: 1, css: sheetCss, body });
}

const tmpDir = mkdtempSync(join(tmpdir(), 'ctx-launch-render-'));
try {
  const list = jobs().filter((j) => !filter || j.out.includes(filter));
  // Render in batches of 4 concurrent headless Chrome instances for speed.
  for (let i = 0; i < list.length; i += 4) {
    await Promise.all(list.slice(i, i + 4).map((j, off) => renderOne(tmpDir, i + off, j)));
  }
  if (!filter) {
    await renderContactSheet(tmpDir);
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
