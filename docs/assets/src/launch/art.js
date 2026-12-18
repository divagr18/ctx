/* ctx launch promo art. Deterministic canvas generators adapted from the original
   launch engine (Bayer 8x8 ordered dither, ember light field, 3D pixel torus,
   swarm-to-order grid, and big type mosaic). Authored in base space, drawn at k x. */
(function () {
  const ORANGE = [255, 91, 53];
  // ctx bus mark in 32x32 mark units: 3 source blocks, center bus bar, 2 scoped blocks.
  const MARK_RECTS = [
    [2, 5, 8, 6],
    [12, 5, 8, 6],
    [22, 5, 8, 6],
    [2, 14, 28, 4],
    [2, 21, 13, 6],
    [17, 21, 13, 6],
  ];

  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const lerp = (a, b, t) => a + (b - a) * t;
  function smoothstep(a, b, x) { const t = clamp((x - a) / (b - a)); return t * t * (3 - 2 * t); }

  function makeNoise(seed) {
    const hash = (x, y) => {
      let h = (Math.imul(x | 0, 374761393) + Math.imul(y | 0, 668265263) + Math.imul(seed, 1442695041)) | 0;
      h = Math.imul(h ^ (h >>> 13), 1274126177);
      h ^= h >>> 16;
      return (h >>> 0) / 4294967296;
    };
    function noise(x, y) {
      const xi = Math.floor(x), yi = Math.floor(y);
      const xf = x - xi, yf = y - yi;
      const u = xf * xf * (3 - 2 * xf), v = yf * yf * (3 - 2 * yf);
      const a = hash(xi, yi), b = hash(xi + 1, yi), c = hash(xi, yi + 1), d = hash(xi + 1, yi + 1);
      return lerp(lerp(a, b, u), lerp(c, d, u), v);
    }
    function fbm(x, y, oct = 4) {
      let s = 0, amp = 0.5, f = 1, n = 0;
      for (let i = 0; i < oct; i++) { s += amp * noise(x * f + i * 17.3, y * f - i * 9.1); n += amp; amp *= 0.5; f *= 2.03; }
      return s / n;
    }
    return { noise, fbm };
  }

  function setup(canvas, W, H, k) {
    canvas.width = Math.round(W * k);
    canvas.height = Math.round(H * k);
    canvas.style.width = W + 'px';
    canvas.style.height = H + 'px';
    return canvas.getContext('2d');
  }

  function markDistance(x, y) {
    let best = Infinity;
    for (const [rx, ry, rw, rh] of MARK_RECTS) {
      const dx = Math.max(rx - x, 0, x - (rx + rw));
      const dy = Math.max(ry - y, 0, y - (ry + rh));
      best = Math.min(best, Math.hypot(dx, dy));
    }
    return best;
  }
  function inMarkRect(x, y, index) {
    const [rx, ry, rw, rh] = MARK_RECTS[index];
    return x >= rx && x <= rx + rw && y >= ry && y <= ry + rh;
  }

  const BAYER8 = (() => {
    const m = [
      [0, 48, 12, 60, 3, 51, 15, 63], [32, 16, 44, 28, 35, 19, 47, 31],
      [8, 56, 4, 52, 11, 59, 7, 55], [40, 24, 36, 20, 43, 27, 39, 23],
      [2, 50, 14, 62, 1, 49, 13, 61], [34, 18, 46, 30, 33, 17, 45, 29],
      [10, 58, 6, 54, 9, 57, 5, 53], [42, 26, 38, 22, 41, 25, 37, 21],
    ];
    return m.map((row) => row.map((v) => (v + 0.5) / 64));
  })();

  /* 1. Dithered monochrome field with the ctx bus mark at its centre. */
  function dither(canvas, o) {
    const { W, H, k = 1 } = o;
    const ctx = setup(canvas, W, H, k);
    const { fbm } = makeNoise(o.seed ?? 7);
    const rng = mulberry32((o.seed ?? 7) * 31 + 5);
    const cell = o.cell ?? 7;
    const cellPx = Math.max(3, Math.round(cell * k));
    const dotPx = Math.max(2, Math.round(cellPx * 0.64));
    const cols = Math.ceil(canvas.width / cellPx) + 1;
    const rows = Math.ceil(canvas.height / cellPx) + 1;
    const cx = o.cx ?? W * 0.77, cy = o.cy ?? H * 0.5;
    const R = o.R ?? H * 0.62;
    const markSize = o.markSize ?? H * 0.4;
    const mx = cx - markSize / 2, my = cy - markSize / 2;
    const fadeFrom = o.fadeFrom ?? W * 0.46, fadeTo = o.fadeTo ?? W * 0.66;

    ctx.fillStyle = o.bg ?? '#080808';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const blobs = o.blobs ?? [
      { x: cx + R * 0.08, y: cy - R * 0.05, r: R * 0.62, w: 1 },
      { x: cx + R * 0.55, y: cy + R * 0.55, r: R * 0.42, w: 0.8 },
      { x: cx - R * 0.45, y: cy + R * 0.42, r: R * 0.3, w: 0.55 },
      { x: cx + R * 0.35, y: cy - R * 0.7, r: R * 0.28, w: 0.5 },
    ];
    function height(x, y) {
      const wx = x + (fbm(x * 0.0026, y * 0.0026) - 0.5) * R * 0.55;
      const wy = y + (fbm(x * 0.0026 + 40, y * 0.0026 + 40) - 0.5) * R * 0.55;
      let f = 0;
      for (const b of blobs) { const d2 = ((wx - b.x) ** 2 + (wy - b.y) ** 2) / (b.r * b.r); f += b.w * Math.exp(-d2 * 1.4); }
      return f;
    }
    const L = (() => { const v = [-0.62, -0.58, 0.53]; const n = Math.hypot(...v); return v.map((c) => c / n); })();
    const TONES = o.tones ?? ['#2c2c2c', '#6f6f6f', '#b9b7b3'];
    const markColor = o.markColor ?? '#f3f1ee';
    const floorDotColor = o.floorDotColor ?? '#141414';

    for (let j = 0; j < rows; j++) {
      for (let i = 0; i < cols; i++) {
        const px = i * cellPx, py = j * cellPx;
        const x = (px + cellPx / 2) / k, y = (py + cellPx / 2) / k;
        const mu = ((x - mx) / markSize) * 32, mv = ((y - my) / markSize) * 32;
        const dMark = markDistance(mu, mv) * (markSize / 32);
        if (dMark === 0) {
          // Highlight the bus rail (rect 3) in vermilion #ff5b35!
          const hot = inMarkRect(mu, mv, 3);
          ctx.fillStyle = hot ? '#ff5b35' : markColor;
          ctx.fillRect(px, py, dotPx, dotPx);
          continue;
        }
        const e = 2.5;
        const h0 = height(x, y);
        const hx = height(x + e, y) - height(x - e, y);
        const hy = height(x, y + e) - height(x, y - e);
        const nrm = [-hx * 120, -hy * 120, 1];
        const nl = Math.hypot(...nrm);
        const lambert = clamp((nrm[0] * L[0] + nrm[1] * L[1] + nrm[2] * L[2]) / nl);
        let v = smoothstep(0.12, 0.95, h0) * (0.2 + 0.95 * lambert ** 1.6);
        v += (fbm(x * 0.03, y * 0.03, 2) - 0.5) * 0.12 * smoothstep(0.05, 0.4, h0);
        const moat = smoothstep(cell * 1.6, cell * 4.2, dMark);
        const glow = Math.exp(-Math.max(0, dMark - cell * 4.2) / (markSize * 0.16)) * 0.22;
        v = v * moat + glow * moat;
        v *= smoothstep(fadeFrom, fadeTo, x);
        v = clamp(v);
        const t = v * TONES.length;
        const base = Math.floor(t);
        const level = Math.min(TONES.length, base + (t - base > BAYER8[j & 7][i & 7] ? 1 : 0));
        if (level === 0) {
          if (x > fadeFrom && (i + j) % 2 === 0 && o.floorDots !== false) {
            const floorFade = smoothstep(fadeFrom, fadeTo, x);
            if (floorFade > BAYER8[j & 7][i & 7]) {
              ctx.fillStyle = floorDotColor;
              ctx.fillRect(px, py, dotPx, dotPx);
            }
          }
          continue;
        }
        let fill = TONES[level - 1];
        if (level === TONES.length && rng() < (o.hotChance ?? 0.012)) fill = '#ff5b35';
        ctx.fillStyle = fill;
        ctx.fillRect(px, py, dotPx, dotPx);
      }
    }
  }

  /* 2. Ember light field */
  function lightField(canvas, o) {
    const { W, H, k = 1 } = o;
    const ctx = setup(canvas, W, H, k);
    const rng = mulberry32(o.seed ?? 11);
    ctx.fillStyle = '#080808';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(k, k);
    const ox = o.ox ?? 0, oy = o.oy ?? 0, s = o.s ?? 1;
    const P = (x, y) => [ox + x * s, oy + y * s];

    function curve(pts, width, color, blur, alpha = 1, op = 'screen') {
      ctx.save();
      ctx.globalCompositeOperation = op;
      ctx.filter = `blur(${blur * k}px)`;
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.lineCap = 'round';
      ctx.beginPath();
      const [a, b, c, d] = pts.map((p) => P(p[0], p[1]));
      ctx.moveTo(a[0], a[1]);
      ctx.bezierCurveTo(b[0], b[1], c[0], c[1], d[0], d[1]);
      ctx.stroke();
      ctx.restore();
    }
    function blob(x, y, rx, ry, color, blur, alpha = 1, op = 'screen') {
      ctx.save();
      ctx.globalCompositeOperation = op;
      ctx.filter = `blur(${blur * k}px)`;
      ctx.globalAlpha = alpha;
      ctx.fillStyle = color;
      ctx.beginPath();
      const [px, py] = P(x, y);
      ctx.ellipse(px, py, rx * s, ry * s, -0.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
    const mix = (A, B, t) => A.map((a, i) => lerp(a, B[i], t));
    const rgb = (c, a = 1) => `rgba(${c.map(Math.round).join(',')},${a})`;
    const A = [[520, 820], [760, 520], [900, 760], [1290, 90]];
    const B = [[700, 900], [980, 560], [1010, 820], [1340, 330]];
    const C = [[640, -60], [900, 260], [1010, 120], [1320, -40]];

    blob(1020, 520, 470, 250, '#3a0e05', 110, 1);
    blob(1180, 170, 260, 140, '#2a0a04', 90, 0.9);
    curve(A, 210, '#8f2610', 90, 0.9);
    curve(B, 160, '#ff5b35', 70, 0.75);
    curve(C, 120, '#6a1c0c', 70, 0.8);

    const EMBER = [255, 91, 53], HOT = [255, 150, 105], SILK = [248, 236, 224];
    for (let n = 0; n < 34; n++) {
      const t = n / 33;
      const pts = A.map((p, i) => [lerp(p[0], B[i][0], t) + Math.sin(t * 9 + i) * 6, lerp(p[1], B[i][1], t)]);
      const shine = Math.pow(Math.sin(t * Math.PI), 3) * (0.55 + 0.45 * Math.sin(t * 17));
      const col = mix(EMBER, t > 0.45 && t < 0.72 ? SILK : HOT, clamp(shine));
      curve(pts, 3 + shine * 5, rgb(col), 2.5 + (1 - shine) * 6, 0.1 + shine * 0.55);
    }
    for (let n = 0; n < 18; n++) {
      const t = n / 17;
      const pts = C.map((p, i) => [lerp(p[0], A[i][0], t * 0.35) + i * 4, lerp(p[1], A[i][1], t * 0.35)]);
      const shine = Math.pow(Math.sin(t * Math.PI), 2);
      curve(pts, 2 + shine * 3, rgb(mix(EMBER, HOT, shine)), 4, 0.08 + shine * 0.22);
    }
    curve([[760, 760], [930, 600], [1030, 640], [1280, 420]], 60, 'rgba(8,8,8,0.85)', 36, 1, 'source-over');
    curve([[760, 760], [930, 600], [1030, 640], [1280, 420]], 7, rgb(SILK), 5, 0.75);
    blob(1050, 560, 90, 40, rgb(SILK), 40, 0.35);
    ctx.restore();

    ctx.save();
    ctx.scale(k, k);
    const fade = ctx.createLinearGradient(o.fadeFrom ?? W * 0.43, 0, o.fadeTo ?? W * 0.7, 0);
    fade.addColorStop(0, 'rgba(8,8,8,1)');
    fade.addColorStop(1, 'rgba(8,8,8,0)');
    ctx.fillStyle = fade;
    ctx.fillRect(0, 0, W, H);
    ctx.restore();

    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const d = img.data;
    const amt = o.grain ?? 16;
    for (let p = 0; p < d.length; p += 4) {
      const g = (rng() - 0.5) * amt;
      d[p] = clamp(d[p] + g, 0, 255); d[p + 1] = clamp(d[p + 1] + g, 0, 255); d[p + 2] = clamp(d[p + 2] + g, 0, 255);
    }
    ctx.putImageData(img, 0, 0);
  }

  /* 3. Pixel torus */
  function torusProject(u, v, angle) {
    const radius = 1 + 0.34 * Math.cos(v);
    const x = radius * Math.cos(u);
    const y = radius * Math.sin(u);
    const z = 0.34 * Math.sin(v);
    const rx = x * Math.cos(angle) - z * Math.sin(angle);
    const rz = x * Math.sin(angle) + z * Math.cos(angle);
    return { x: rx, y: y * 0.72 - rz * 0.69, depth: y * 0.69 + rz * 0.72 };
  }
  function torusSeed(i, j) { const s = Math.sin(i * 127.1 + j * 311.7) * 43758.5453; return s - Math.floor(s); }

  function torus(canvas, o) {
    const { W, H, k = 1 } = o;
    const ctx = setup(canvas, W, H, k);
    ctx.setTransform(k, 0, 0, k, 0, 0);
    ctx.fillStyle = o.bg ?? '#080808';
    ctx.fillRect(0, 0, W, H);
    const RINGS = o.rings ?? 96, SEGMENTS = o.segments ?? 26;
    const angle = o.angle ?? 0.3, clock = o.clock ?? 0;
    const scale = o.scale ?? 340;
    const dot = scale / 235;
    const pts = [];
    for (let i = 0; i < RINGS; i++) {
      for (let j = 0; j < SEGMENTS; j++) {
        const u = (i / RINGS) * Math.PI * 2;
        const v = (j / SEGMENTS) * Math.PI * 2;
        const p = torusProject(u, v, angle);
        const s = torusSeed(i, j);
        const band = Math.max(0.5 + 0.5 * Math.cos(u * 2 - clock * 0.55 + v * 0.5), 0.5 + 0.5 * Math.cos(u * 3 + clock * 0.35 + 1.7));
        const own = 0.5 + 0.5 * Math.sin(clock * (0.6 + s * 1.4) + s * 40);
        const heat = smoothstep(0.78, 0.95, band * 0.62 + own * 0.38 + (s - 0.5) * 0.12);
        pts.push({ x: p.x, y: p.y, z: p.depth, heat, size: (2.3 + (p.depth + 1.5) * 0.95) * dot });
      }
    }
    pts.sort((a, b) => a.z - b.z);
    for (const p of pts) {
      const grey = o.light ? 212 - (p.z + 1.4) * 65 : 65 + (p.z + 1.4) * 55;
      const r = Math.round(grey + (ORANGE[0] - grey) * p.heat);
      const g = Math.round(grey + (ORANGE[1] - grey) * p.heat);
      const b = Math.round(grey + (ORANGE[2] - grey) * p.heat);
      ctx.fillStyle = `rgb(${r},${g},${b})`;
      const x = (o.cx ?? W * 0.86) + p.x * scale;
      const y = (o.cy ?? H * 0.5) + p.y * scale - p.size / 2;
      ctx.fillRect(Math.round(x * k) / k, Math.round(y * k) / k, p.size, p.size);
    }
  }

  /* 4. Context convergence (scattered tabs/logs/files streaming into ordered capsules) */
  function swarm(canvas, o) {
    const { W, H, k = 1 } = o;
    const ctx = setup(canvas, W, H, k);
    ctx.setTransform(k, 0, 0, k, 0, 0);
    ctx.fillStyle = '#080808';
    ctx.fillRect(0, 0, W, H);
    const rng = mulberry32(o.seed ?? 42);
    const g = o.grid;
    const px = (i) => Math.round(g.x + i * g.pitch);
    const py = (j) => Math.round(g.y + j * g.pitch);
    const INK = '#d9d6d0';

    const frontier = [];
    for (let j = 0; j < g.rows; j++) frontier[j] = g.cols - 1 - Math.floor(rng() * 3.4);
    const hotSet = new Set(o.hot ?? []);

    for (let j = 0; j < g.rows; j++) for (let i = 0; i < g.cols; i++) {
      if (i < frontier[j]) {
        ctx.fillStyle = hotSet.has(`${i},${j}`) ? '#ff5b35' : INK;
        ctx.fillRect(px(i), py(j), g.cell, g.cell);
      } else {
        ctx.strokeStyle = '#303030'; ctx.lineWidth = 1;
        ctx.strokeRect(px(i) + 0.5, py(j) + 0.5, g.cell - 1, g.cell - 1);
      }
    }

    const gridRight = g.x + g.cols * g.pitch;
    const x0 = gridRight + 8, span = W + 30 - x0;
    const agents = [];
    const N = o.count ?? 380;
    for (let n = 0; n < N; n++) {
      const row = Math.floor(rng() * g.rows);
      const d = 0.02 + 0.98 * Math.pow(rng(), o.bias ?? 0.7);
      agents.push({ row, d, sy: -40 + rng() * (H + 80), jx: rng(), b: rng() });
    }
    agents.sort((a, b) => b.d - a.d);
    for (const a of agents) {
      const lane = py(a.row);
      const pos = (d) => {
        const settle = smoothstep(0.04, 0.95, d);
        return { x: x0 + d * span + (a.jx - 0.5) * 26 * d, y: lerp(lane, a.sy, settle) };
      };
      const size = Math.max(3, Math.round(lerp(g.cell, 4, Math.pow(a.d, 0.38))));
      const tone = Math.round(lerp(215, 72, Math.pow(a.d, 0.75)) * (0.8 + 0.2 * a.b));
      const col = `rgb(${tone},${tone},${Math.round(tone * 0.97)})`;
      const steps = a.d < 0.5 ? 4 : 2;
      for (let s = steps; s >= 1; s--) {
        const q = pos(Math.min(1.1, a.d + s * 0.028));
        ctx.globalAlpha = 0.05 + 0.08 * (steps - s + 1) / steps;
        ctx.fillStyle = col;
        ctx.fillRect(Math.round(q.x), Math.round(q.y + (size < g.cell ? (g.cell - size) / 2 : 0)), size, size);
      }
      ctx.globalAlpha = 1;
      const p = pos(a.d);
      const hot = a.d < 0.3 && a.b > 0.9;
      ctx.fillStyle = hot ? '#ff5b35' : col;
      ctx.fillRect(Math.round(p.x), Math.round(p.y + (size < g.cell ? (g.cell - size) / 2 : 0)), size, size);
    }
  }

  /* 6. Big type mosaic */
  function bigType(canvas, o) {
    const { W, H, k = 1 } = o;
    const ctx = setup(canvas, W, H, k);
    ctx.setTransform(k, 0, 0, k, 0, 0);
    ctx.fillStyle = '#080808';
    ctx.fillRect(0, 0, W, H);
    const rng = mulberry32(o.seed ?? 3);
    const { fbm } = makeNoise(o.seed ?? 3);
    const S = 2;
    const mask = document.createElement('canvas');
    mask.width = W * S; mask.height = H * S;
    const m = mask.getContext('2d');
    m.scale(S, S);
    m.fillStyle = '#000'; m.fillRect(0, 0, W, H);
    m.fillStyle = '#fff';
    for (const line of o.lines) {
      m.font = `650 ${line.size}px 'Space Grotesk'`;
      m.letterSpacing = `${line.size * (line.tracking ?? -0.06)}px`;
      m.textAlign = line.align ?? 'left';
      m.textBaseline = 'alphabetic';
      m.fillText(line.text, line.x, line.y);
    }
    const data = m.getImageData(0, 0, W * S, H * S).data;
    const at = (x, y) => {
      const X = Math.floor(x * S), Y = Math.floor(y * S);
      return X < 0 || Y < 0 || X >= W * S || Y >= H * S ? 0 : data[(Y * W * S + X) * 4];
    };
    const pitch = o.pitch ?? 9, cell = o.cell ?? 7;
    const band = o.band;
    for (let y = o.oy ?? 0; y < H; y += pitch) {
      for (let x = o.ox ?? 0; x < W; x += pitch) {
        const cx = x + cell / 2, cy = y + cell / 2;
        if (cx < (o.minX ?? 0)) continue;
        const inside = at(cx, cy) > 127;
        if (!inside) {
          if (o.floor) { ctx.fillStyle = o.floor; ctx.fillRect(x, y, cell, cell); }
          continue;
        }
        let fill;
        if (band && cy >= band.y0 && cy < band.y1) fill = '#ff5b35';
        else {
          const light = fbm(cx * 0.004, cy * 0.004, 3);
          let tone = lerp(o.dark ?? 150, 238, smoothstep(0.3, 0.72, light));
          if (rng() < (o.idle ?? 0.035)) tone = 88;
          tone = Math.round(tone);
          fill = `rgb(${tone},${Math.round(tone * 0.99)},${Math.round(tone * 0.965)})`;
        }
        ctx.fillStyle = fill;
        ctx.fillRect(x, y, cell, cell);
      }
    }
  }

  window.Art = { dither, lightField, torus, swarm, bigType, mulberry32 };
})();
