/* Launch card definitions for ctx (github.com/divagr18/ctx).
   Produces all 6 launch graphic options (1200x675 & 1600x900) plus 5 platform banners
   (X header, LinkedIn, Facebook cover, YouTube, 1920x1080) and the launch-options sheet. */

export const COPY = {
  heroH1: ['Three words', 'to move all', 'your context', 'anywhere'],
  subhead:
    'Save your **notes, files, diffs, and screenshots** in one command under a **3-word address**. Recall, copy with auto-redaction, or share to **Claude, Cursor, your browser, or another PC**.',
  url: 'github.com/divagr18/ctx',
  install: 'ctx "bug" trace.log',
  codeFile: 'ctx.sh',
  codeLines: [
    '# Save anything.',
    '$ ctx "Investigating a bug" trace.log screenshot.png',
    '# ✓ cedar.glass.orbit',
    '',
    '# Add anything.',
    '$ git diff | ctx add',
    '',
    '# Take it anywhere.',
    '$ ctx copy   # or: ctx share',
  ],
};

export const MARK =
  '<svg class="mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">' +
  '<rect x="2" y="5" width="8" height="6"/>' +
  '<rect x="12" y="5" width="8" height="6"/>' +
  '<rect x="22" y="5" width="8" height="6"/>' +
  '<rect x="2" y="14" width="28" height="4"/>' +
  '<rect x="2" y="21" width="13" height="6"/>' +
  '<rect x="17" y="21" width="13" height="6"/>' +
  '</svg>';

const icon = (paths, size) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`;
const ARROW_UP_RIGHT = (s) => icon('<path d="M7 7h10v10"/><path d="M7 17 17 7"/>', s);
const COPY_ICON = (s) => icon('<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>', s);

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const emphasis = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
const brand = () => `<div class="brand">${MARK}ctx</div>`;
const urlLink = (s) => `<span>${esc(COPY.url)} ${ARROW_UP_RIGHT(s)}</span>`;

function codeLine(text) {
  if (text.startsWith('#')) {
    return `<span class="c-comment">${esc(text)}</span>`;
  }
  return text
    .split(/(ctx:\/\/[a-z.]+|--[a-z-]+|\bctx\b)/g)
    .map((p) => {
      const cls = p.startsWith('ctx://')
        ? 'c-accent'
        : p.startsWith('--')
          ? 'c-string'
          : p === 'ctx'
            ? 'c-keyword'
            : '';
      return cls ? `<span class="${cls}">${esc(p)}</span>` : esc(p);
    })
    .join('');
}

const LEFT_CSS = `
  .s { width:1200px; height:675px; }
  .lcol { position:absolute; left:64px; top:54px; bottom:52px; width:520px; display:flex; flex-direction:column; z-index:5; }
  .lcol .brand { font-size:32px; }
  .lcol h1 { font-family:var(--display); font-weight:650; font-size:56px; line-height:.98; letter-spacing:-.06em; text-transform:uppercase; margin:auto 0 0 -2px; }
  .lcol h1 > span { color:#b0b0b0; }
  .lcol h1 .period { color:var(--accent); }
  .lcol p { font-size:21px; line-height:1.5; color:#a3a3a3; letter-spacing:-.3px; margin-top:26px; max-width:516px; text-wrap:pretty; }
  .lcol p strong { font-weight:inherit; color:var(--bright); }
  .lcol .meta { display:flex; align-items:center; gap:24px; margin-top:auto; font-family:var(--mono); font-size:13px; text-transform:uppercase; letter-spacing:.03em; color:#ddd; white-space:nowrap; }
  .lcol .meta > span { display:flex; align-items:center; }
  .lcol .meta svg { margin-left:8px; color:var(--accent); }
  .lcol .meta code { font-family:var(--mono); text-transform:none; color:#8f8f8f; letter-spacing:0; }
  .lcol .meta code::before { content:'$ '; color:#555; }`;

const leftColumn = `
  <div class="lcol">
    ${brand()}
    <h1>${esc(COPY.heroH1[0])}<br>${esc(COPY.heroH1[1])}<br><span>${esc(COPY.heroH1[2])}<br>${esc(COPY.heroH1[3])}<span class="period">.</span></span></h1>
    <p>${emphasis(COPY.subhead)}</p>
    <div class="meta">${urlLink(16)}<code>ctx "note" trace.log</code></div>
  </div>`;

const canvasJob = (fn, opts) => ({
  body: `<canvas class="art" id="art"></canvas>`,
  script: `Art.${fn}(document.getElementById('art'), Object.assign(${JSON.stringify(opts)}, { W: 1200, H: 675, k: K }));`,
});

const LAUNCH = [
  {
    id: 1,
    slug: 'dither',
    title: 'Dithered field',
    ...canvasJob('dither', { seed: 7, cell: 7, cx: 905, cy: 338, R: 430, markSize: 236, fadeFrom: 560, fadeTo: 760, hotChance: 0.006 }),
  },
  {
    id: 2,
    slug: 'light-field',
    title: 'Ember light field',
    ...canvasJob('lightField', { seed: 11, fadeFrom: 470, fadeTo: 820, grain: 18 }),
  },
  {
    id: 3,
    slug: 'torus',
    title: 'Pixel torus',
    ...canvasJob('torus', { angle: 0.62, clock: 9.4, scale: 330, cx: 1072, cy: 338, rings: 104, segments: 28 }),
    extra: `<div class="cross" style="left:612px;top:62px;font-size:22px">+</div><div class="cross" style="left:640px;bottom:58px;font-size:22px">+</div>`,
  },
  {
    id: 4,
    slug: 'swarm',
    title: 'Context to order',
    ...canvasJob('swarm', {
      seed: 42,
      count: 400,
      bias: 0.45,
      grid: { x: 648, y: 124, cols: 9, rows: 17, pitch: 25, cell: 15 },
      hot: ['1,2', '4,5', '2,9', '6,11', '0,14', '3,15', '5,7', '7,3', '3,12'],
    }),
  },
  {
    id: 5,
    slug: 'code',
    title: 'Terminal window',
    css: `
    .field { position:absolute; left:560px; right:0; top:0; bottom:0; --dot-p:14px; --dot-r:1.3px;
      --dot-mask: radial-gradient(ellipse 70% 75% at 70% 50%, #000 30%, transparent 78%); }
    .big { position:absolute; width:140px; height:140px; right:80px; top:40px; transform:rotate(-12deg); }
    .big svg { width:100%; height:100%; display:block; }
    .code-wrap { position:absolute; left:612px; top:200px; width:544px; }
    .offset { position:absolute; left:14px; top:14px; right:-14px; bottom:-14px; border:1px solid #262626; background:#080808; }
    .code { position:relative; }
    .code-top { padding:13px 16px; font-size:12.5px; }
    .code-top > span { gap:10px; }
    .code-ts { font-size:10px; padding:4px 5px; }
    .code-top .copybtn { display:flex; gap:8px; align-items:center; font-size:11px; color:#a1a1a1; text-transform:uppercase; }
    .code-body { padding:20px 0 22px; }
    .code pre { font-size:13px; line-height:1.85; }
    .code-line { min-height:26px; padding-right:18px; }
    .code-ln { width:44px; padding-right:16px; }
    .cursor { display:inline-block; width:8px; height:16px; background:var(--accent); vertical-align:-3px; margin-left:3px; }`,
    body: `
    <div class="dots field"></div>
    <div class="big">${MARK}</div>
    <div class="code-wrap">
      <div class="offset"></div>
      <div class="code">
        <div class="code-top"><span><span class="code-ts">SH</span> ${esc(COPY.codeFile)}</span><span class="copybtn">${COPY_ICON(14)} Copy</span></div>
        <div class="code-body"><pre><code>${COPY.codeLines
          .map((l, i) => `<div class="code-line"><span class="code-ln">${i + 1}</span><span>${codeLine(l)}${i === COPY.codeLines.length - 1 ? '<span class="cursor"></span>' : ''}</span></div>`)
          .join('')}</code></pre></div>
      </div>
    </div>
    <div class="cross" style="left:596px;top:148px;font-size:22px">+</div>
    <div class="cross" style="right:40px;bottom:54px;font-size:22px">+</div>`,
  },
  {
    id: 6,
    slug: 'big-type',
    title: 'Big type mosaic',
    ...canvasJob('bigType', {
      seed: 3,
      pitch: 9,
      cell: 7,
      minX: 612,
      ox: 612,
      floor: '#121212',
      dark: 176,
      idle: 0.03,
      oy: 0,
      lines: [
        { text: 'CON', size: 300, x: 626, y: 205 },
        { text: 'TEX', size: 300, x: 626, y: 448 },
        { text: 'T.', size: 300, x: 626, y: 690 },
      ],
      band: { y0: 324, y1: 360 },
    }),
  },
];

function ditherBanner(v) {
  const css = `
  .s { width:${v.w}px; height:${v.h}px; }
  .bcol { position:absolute; left:${v.x}px; top:${v.cy}px; transform:translateY(-50%); width:${v.colW}px; display:flex; flex-direction:column; z-index:5; }
  .bcol .brand { font-size:${v.brand}px; }
  .bcol h1 { font-family:var(--display); font-weight:650; font-size:${v.h1}px; line-height:.98; letter-spacing:-.06em; text-transform:uppercase; margin:${v.h1Gap}px 0 0 ${-v.h1 * 0.036}px; }
  .bcol h1 > span { color:#b0b0b0; }
  .bcol h1 .period { color:var(--accent); }
  .bcol p { font-size:${v.p ?? 20}px; line-height:1.5; color:#a3a3a3; letter-spacing:-.3px; margin-top:${v.pGap ?? 22}px; max-width:${v.pMax ?? 500}px; text-wrap:pretty; }
  .bcol p strong { font-weight:inherit; color:var(--bright); }
  .bcol .meta { display:flex; align-items:center; gap:${v.meta * 2}px; margin-top:${v.metaGap}px; font-family:var(--mono); font-size:${v.meta}px; text-transform:uppercase; letter-spacing:.03em; color:#ddd; white-space:nowrap; }
  .bcol .meta > span { display:flex; align-items:center; }
  .bcol .meta svg { margin-left:${Math.round(v.meta * 0.6)}px; color:var(--accent); }
  .bcol .meta code { font-family:var(--mono); text-transform:none; color:#8f8f8f; letter-spacing:0; }
  .bcol .meta code::before { content:'$ '; color:#555; }`;
  const meta = `<div class="meta">${urlLink(v.meta + 3)}${v.install === false ? '' : `<code>ctx "note" trace.log</code>`}</div>`;
  const body = `
  <div class="stage s">
    <canvas class="art" id="art"></canvas>
    <div class="bcol">
      ${brand()}
      <h1>${esc(COPY.heroH1[0])}<br>${esc(COPY.heroH1[1])}<br><span>${esc(COPY.heroH1[2])}<br>${esc(COPY.heroH1[3])}<span class="period">.</span></span></h1>
      ${v.subhead ? `<p>${emphasis(COPY.subhead)}</p>` : ''}
      ${v.meta ? meta : ''}
    </div>
  </div>`;
  const art = { seed: 7, cell: 7, hotChance: 0.006, ...v.art, W: v.w, H: v.h };
  return { css, body, script: `Art.dither(document.getElementById('art'), Object.assign(${JSON.stringify(art)}, { k: K }));` };
}

const DITHER_BANNERS = [
  {
    name: 'x-header-1500x500',
    w: 1500, h: 500, k: 1, x: 452, cy: 250, colW: 520,
    brand: 30, h1: 50, h1Gap: 24, meta: 13, metaGap: 26, install: true,
    art: { cx: 1228, cy: 250, R: 430, markSize: 196, fadeFrom: 930, fadeTo: 1060 },
  },
  {
    name: 'linkedin-1584x396',
    w: 1584, h: 396, k: 1, x: 440, cy: 198, colW: 520,
    brand: 28, h1: 46, h1Gap: 20, meta: 12, metaGap: 20, install: true,
    art: { cx: 1262, cy: 198, R: 360, markSize: 164, fadeFrom: 900, fadeTo: 1030 },
  },
  {
    name: 'facebook-cover-1640x624',
    w: 1640, h: 624, k: 1, x: 300, cy: 312, colW: 540,
    brand: 30, h1: 50, h1Gap: 24, subhead: true, p: 19, pGap: 20, pMax: 500, meta: 13, metaGap: 24, install: true,
    art: { cx: 1105, cy: 312, R: 400, markSize: 210, fadeFrom: 830, fadeTo: 990 },
  },
  {
    name: 'youtube-2560x1440',
    w: 1280, h: 720, k: 2, x: 262, cy: 358, colW: 440,
    brand: 24, h1: 42, h1Gap: 11, meta: 0,
    art: { cx: 910, cy: 360, R: 340, markSize: 190, fadeFrom: 690, fadeTo: 800, cell: 5.5 },
  },
];

function readmeBanner(theme) {
  const light = theme === 'light';
  const bg = light ? '#f7f6f2' : '#080808';
  const ink = light ? '#111111' : '#f5f3ef';
  const sub = light ? '#57544f' : '#b8b4ad';
  const comment = light ? '#78746d' : '#7d7a74';
  const hot = light ? '#c53b12' : '#ff6b42';
  const css = `
    html, body, .stage { background:${bg}; }
    .s { width:1200px; height:380px; }
    .bcol { position:absolute; left:60px; top:50%; transform:translateY(-50%); color:${ink}; z-index:5; }
    .bcol .brand { font-size:36px; letter-spacing:-.03em; color:${ink}; }
    .bcol h1 { font:700 46px/1.08 var(--display); letter-spacing:-.025em; margin:18px 0 22px; color:${ink}; }
    .bcol h1 > span { color:${sub}; }
    .bcol code { display:block; font:500 20px/1.58 var(--mono); white-space:pre; }
    .bcol code .p { color:${sub}; }
    .bcol code .c { color:${comment}; }
    .bcol b { color:${hot}; font-weight:500; }
  `;
  const body = `
    <div class="stage s">
      <canvas class="art" id="art"></canvas>
      <div class="bcol">
        ${brand()}
        <h1>Move your context<br><span>anywhere in three words<b>.</b></span></h1>
        <code><span class="p">$</span> ctx "Checkout bug" trace.log  <span class="p">-&gt;</span> <b>cedar.glass.orbit</b></code>
        <code><span class="p">$</span> ctx <b>cedar.glass.orbit</b>         <span class="c"># recall &amp; copy anywhere</span></code>
        <code><span class="p">$</span> ctx <b>share</b>                     <span class="c"># encrypted transfer</span></code>
      </div>
    </div>`;
  const art = { W: 1200, H: 380, cx: 970, cy: 190, scale: 178, rings: 102, segments: 32,
    angle: 0.49, clock: 9.4, bg, light };
  return { css, body, script: `Art.torus(document.getElementById('art'), { ...${JSON.stringify(art)}, k: K });` };
}

function socialPreviewTorus() {
  const bg = '#080808';
  const ink = '#f5f3ef';
  const sub = '#b8b4ad';
  const comment = '#7d7a74';
  const hot = '#ff6b42';
  const css = `
    html, body, .stage { background:${bg}; }
    .s { width:1280px; height:640px; }
    .bcol { position:absolute; left:88px; top:50%; transform:translateY(-50%); color:${ink}; z-index:5; }
    .bcol .brand { font-size:44px; letter-spacing:-.03em; color:${ink}; }
    .bcol h1 { font:700 54px/1.08 var(--display); letter-spacing:-.025em; margin:26px 0 30px; color:${ink}; }
    .bcol h1 > span { color:${sub}; }
    .bcol code { display:block; font:500 19px/1.68 var(--mono); white-space:pre; }
    .bcol code .p { color:${sub}; }
    .bcol code .c { color:${comment}; }
    .bcol b { color:${hot}; font-weight:500; }
    .bcol .meta { display:flex; align-items:center; gap:18px; margin-top:34px; font:500 14px var(--mono); letter-spacing:.04em; text-transform:uppercase; color:${sub}; }
    .bcol .meta > span { display:flex; align-items:center; color:${ink}; }
    .bcol .meta svg { margin-left:7px; color:${hot}; }
    .bcol .meta .sep { color:#4a4845; }
  `;
  const body = `
    <div class="stage s">
      <canvas class="art" id="art"></canvas>
      <div class="bcol">
        ${brand()}
        <h1>Move your context<br><span>anywhere in three words<b>.</b></span></h1>
        <code><span class="p">$</span> ctx "Checkout bug" trace.log  <span class="p">-&gt;</span> <b>cedar.glass.orbit</b></code>
        <code><span class="p">$</span> ctx <b>cedar.glass.orbit</b>         <span class="c"># recall &amp; copy</span></code>
        <code><span class="p">$</span> ctx <b>share</b>                     <span class="c"># encrypted transfer</span></code>
        <div class="meta">${urlLink(15)}<span class="sep">·</span>LOCAL-FIRST<span class="sep">·</span>E2EE<span class="sep">·</span>CLI · MCP</div>
      </div>
    </div>`;
  const art = {
    W: 1280,
    H: 640,
    cx: 992,
    cy: 320,
    scale: 165,
    rings: 108,
    segments: 32,
    angle: 0.5,
    clock: 9.4,
    bg,
    light: false,
  };
  return {
    css,
    body,
    script: `Art.torus(document.getElementById('art'), { ...${JSON.stringify(art)}, k: K });`,
  };
}

export function jobs() {
  const out = [];
  const add = (dir, name, w, h, k, def) => out.push({ out: dir ? `${dir}/${name}` : name, w, h, k, ...def });

  add('', 'banner-dark.png', 1200, 380, 2, readmeBanner('dark'));
  add('', 'banner-light.png', 1200, 380, 2, readmeBanner('light'));
  add('', 'social-preview.png', 1280, 640, 1, socialPreviewTorus());

  for (const o of LAUNCH) {
    const def = { css: LEFT_CSS + (o.css ?? ''), body: `<div class="stage s">${o.body}${o.extra ?? ''}${leftColumn}</div>`, script: o.script };
    add('launch', `launch-${o.id}-${o.slug}-1200x675.png`, 1200, 675, 1, def);
    add('launch', `launch-${o.id}-${o.slug}-1600x900.png`, 1200, 675, 4 / 3, def);
    if (o.id === 1) {
      for (const b of DITHER_BANNERS) add('launch/banners', `launch-1-dither-${b.name}.png`, b.w, b.h, b.k, ditherBanner(b));
      add('launch/banners', 'launch-1-dither-1920x1080.png', 1200, 675, 1.6, def);
    }
  }
  return out;
}

export const LAUNCH_OPTIONS = LAUNCH.map((o) => ({ id: o.id, slug: o.slug, title: o.title }));
