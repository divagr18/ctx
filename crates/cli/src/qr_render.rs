#![forbid(unsafe_code)]

//! Pure-Rust scannable terminal QR code encoder & renderer (Phase 9.3).
//!
//! Implements ISO/IEC 18004 Byte-mode QR Codes (Versions 1..=10, ECC Level L, up to 271 bytes)
//! with Reed-Solomon GF(256) error correction, finder/timing/alignment patterns, 2-module quiet
//! zones, Unicode half-block terminal output, and graceful narrow-terminal / `--plain` fallback.

/// Encoded square QR matrix (`true` = dark module, `false` = light module).
#[derive(Debug, Clone)]
pub struct QrMatrix {
    #[allow(dead_code)]
    pub version: usize,
    pub size: usize,
    modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    fn set(&mut self, x: usize, y: usize, val: bool) {
        self.modules[y * self.size + x] = val;
    }
}

/// Version table for ECC Level L (Byte mode):
/// `(version, total_codewords, ec_codewords_per_block, blocks_g1, data_cw_g1, blocks_g2, data_cw_g2, alignment_centers)`
#[allow(clippy::type_complexity)]
const VERSION_TABLE: &[(usize, usize, usize, usize, usize, usize, usize, &[usize])] = &[
    (1, 26, 7, 1, 19, 0, 0, &[]),
    (2, 44, 10, 1, 34, 0, 0, &[6, 18]),
    (3, 70, 15, 1, 55, 0, 0, &[6, 22]),
    (4, 100, 20, 1, 80, 0, 0, &[6, 26]),
    (5, 134, 26, 1, 108, 0, 0, &[6, 30]),
    (6, 172, 18, 2, 68, 0, 0, &[6, 34]),
    (7, 196, 20, 2, 78, 0, 0, &[6, 22, 38]),
    (8, 242, 24, 2, 97, 0, 0, &[6, 24, 42]),
    (9, 292, 30, 2, 116, 0, 0, &[6, 26, 46]),
    (10, 346, 18, 2, 68, 2, 69, &[6, 28, 50]),
];

/// GF(256) multiplication with primitive polynomial `0x11d`.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    res
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &c) in poly.iter().enumerate() {
            next[i] ^= c;
            next[i + 1] ^= gf_mul(c, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen = rs_generator(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter().skip(1)) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn append_bits(bits: &mut Vec<bool>, val: u32, len: usize) {
    for i in (0..len).rev() {
        bits.push(((val >> i) & 1) != 0);
    }
}

/// Encodes `payload` bytes into a valid ISO/IEC 18004 QR Code matrix (ECC Level L).
pub fn encode_qr(payload: &[u8]) -> Option<QrMatrix> {
    // Select smallest version whose Byte-mode capacity fits `payload`.
    let spec = VERSION_TABLE
        .iter()
        .find(|&&(ver, _, _, b1, d1, b2, d2, _)| {
            let total_data_cw = b1 * d1 + b2 * d2;
            let char_count_bits = if ver <= 9 { 8 } else { 16 };
            let needed_bits = 4 + char_count_bits + payload.len() * 8;
            needed_bits <= total_data_cw * 8
        })?;

    let (ver, _total_cw, ec_len, b1, d1, b2, d2, align) = *spec;
    let total_data_cw = b1 * d1 + b2 * d2;
    let char_count_bits = if ver <= 9 { 8 } else { 16 };

    let mut bits = Vec::with_capacity(total_data_cw * 8);
    append_bits(&mut bits, 0b0100, 4); // Byte mode indicator
    append_bits(&mut bits, payload.len() as u32, char_count_bits);
    for &byte in payload {
        append_bits(&mut bits, u32::from(byte), 8);
    }
    let terminator = (total_data_cw * 8 - bits.len()).min(4);
    append_bits(&mut bits, 0, terminator);
    while bits.len() % 8 != 0 {
        bits.push(false);
    }

    let mut data_cw = Vec::with_capacity(total_data_cw);
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for &bit in chunk {
            b = (b << 1) | u8::from(bit);
        }
        data_cw.push(b);
    }
    let pad = [0xec_u8, 0x11_u8];
    let mut pad_idx = 0usize;
    while data_cw.len() < total_data_cw {
        data_cw.push(pad[pad_idx & 1]);
        pad_idx += 1;
    }

    // Split into RS blocks and compute ECC codewords.
    let mut data_blocks = Vec::with_capacity(b1 + b2);
    let mut ec_blocks = Vec::with_capacity(b1 + b2);
    let mut offset = 0usize;
    for _ in 0..b1 {
        let blk = &data_cw[offset..offset + d1];
        offset += d1;
        ec_blocks.push(rs_remainder(blk, ec_len));
        data_blocks.push(blk);
    }
    for _ in 0..b2 {
        let blk = &data_cw[offset..offset + d2];
        offset += d2;
        ec_blocks.push(rs_remainder(blk, ec_len));
        data_blocks.push(blk);
    }

    // Interleave data codewords, then EC codewords.
    let max_d = d1.max(d2);
    let mut stream = Vec::new();
    for i in 0..max_d {
        for blk in &data_blocks {
            if let Some(&b) = blk.get(i) {
                stream.push(b);
            }
        }
    }
    for i in 0..ec_len {
        for blk in &ec_blocks {
            stream.push(blk[i]);
        }
    }

    let size = 17 + 4 * ver;
    let mut mat = QrMatrix {
        version: ver,
        size,
        modules: vec![false; size * size],
    };
    let mut is_fn = vec![false; size * size];

    let set_fn = |m: &mut QrMatrix, f: &mut [bool], x: usize, y: usize, val: bool| {
        m.set(x, y, val);
        f[y * m.size + x] = true;
    };

    // 1. Finder patterns + 1-module separators.
    for &(fx, fy) in &[
        (0isize, 0isize),
        (size as isize - 7, 0),
        (0, size as isize - 7),
    ] {
        for dy in -1..=7 {
            for dx in -1..=7 {
                let x = fx + dx;
                let y = fy + dy;
                if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                    continue;
                }
                let in_finder = (0..=6).contains(&dx) && (0..=6).contains(&dy);
                let dark = in_finder
                    && (dx == 0
                        || dx == 6
                        || dy == 0
                        || dy == 6
                        || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
                set_fn(&mut mat, &mut is_fn, x as usize, y as usize, dark);
            }
        }
    }

    // 2. Timing patterns.
    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        set_fn(&mut mat, &mut is_fn, i, 6, dark);
        set_fn(&mut mat, &mut is_fn, 6, i, dark);
    }

    // 3. Alignment patterns.
    for &ay in align {
        for &ax in align {
            if is_fn[ay * size + ax] {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dist = dx.abs().max(dy.abs());
                    set_fn(
                        &mut mat,
                        &mut is_fn,
                        (ax as isize + dx) as usize,
                        (ay as isize + dy) as usize,
                        dist != 1,
                    );
                }
            }
        }
    }

    // 4. Reserve format information strips + dark module.
    for i in 0..=8 {
        if i != 6 {
            is_fn[8 * size + i] = true;
            is_fn[i * size + 8] = true;
        }
    }
    for i in (size - 8)..size {
        is_fn[8 * size + i] = true;
        is_fn[i * size + 8] = true;
    }
    set_fn(&mut mat, &mut is_fn, 8, size - 8, true);

    // 5. Reserve version information bits for v7+.
    if ver >= 7 {
        let vbits = version_info_bits(ver);
        for i in 0..18 {
            let bit = ((vbits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_fn(&mut mat, &mut is_fn, a, b, bit);
            set_fn(&mut mat, &mut is_fn, b, a, bit);
        }
    }

    // 6. Place data + ECC bits in standard upward/downward 2-column zigzag.
    let mut bit_idx = 0usize;
    let total_bits = stream.len() * 8;
    let mut col = size as isize - 1;
    let mut upward = true;
    while col >= 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..size {
            let row = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (col - dx) as usize;
                if is_fn[row * size + x] {
                    continue;
                }
                let dark = if bit_idx < total_bits {
                    ((stream[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                } else {
                    false
                };
                bit_idx += 1;
                mat.set(x, row, dark);
            }
        }
        upward = !upward;
        col -= 2;
    }

    // 7. Apply mask 0 `(row + col) % 2 == 0` and write BCH format info for ECC-L (01) + Mask 0 (000).
    let mask_id = 0u32;
    for y in 0..size {
        for x in 0..size {
            if !is_fn[y * size + x] && (x + y) % 2 == 0 {
                let cur = mat.get(x, y);
                mat.set(x, y, !cur);
            }
        }
    }
    write_format_bits(&mut mat, 0b01, mask_id);

    Some(mat)
}

fn version_info_bits(ver: usize) -> u32 {
    let mut rem = (ver as u32) << 12;
    for i in (12..18).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x1f25 << (i - 12);
        }
    }
    ((ver as u32) << 12) | rem
}

fn write_format_bits(mat: &mut QrMatrix, ecc_bits: u32, mask_bits: u32) {
    let data = (ecc_bits << 3) | mask_bits;
    let mut rem = data << 10;
    for i in (10..15).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x537 << (i - 10);
        }
    }
    let bits = ((data << 10) | rem) ^ 0x5412;
    let s = mat.size;
    let bit = |i: usize| ((bits >> i) & 1) != 0;

    for i in 0..=5 {
        mat.set(8, i, bit(i));
    }
    mat.set(8, 7, bit(6));
    mat.set(8, 8, bit(7));
    mat.set(7, 8, bit(8));
    for i in 9..15 {
        mat.set(14 - i, 8, bit(i));
    }

    for i in 0..8 {
        mat.set(s - 1 - i, 8, bit(i));
    }
    for i in 8..15 {
        mat.set(8, s - 15 + i, bit(i));
    }
}

/// Renders a scannable Unicode half-block QR code with a 2-module quiet zone for terminals.
/// Falls back cleanly to a readable notice if `plain` is true or `max_cols` is too narrow.
pub fn render_terminal_qr(payload: &str, max_cols: usize, plain: bool) -> Result<String, String> {
    if plain {
        return Err("plain mode active; showing text handoff payload instead of Unicode QR".into());
    }
    let Some(mat) = encode_qr(payload.as_bytes()) else {
        return Err("handoff payload exceeds terminal QR version 10 capacity (271 bytes)".into());
    };
    let quiet = 2usize;
    let total = mat.size + quiet * 2;
    if total + 2 > max_cols {
        return Err(format!(
            "terminal width ({max_cols} cols) is narrower than QR code ({} cols); widen window or type the share code manually",
            total + 2
        ));
    }

    let sample = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + mat.size || y >= quiet + mat.size {
            false // light quiet zone
        } else {
            mat.get(x - quiet, y - quiet)
        }
    };

    // High-contrast inverted rendering for dark terminals: light modules use '█' (bright),
    // dark modules use space ' ' — or better: standard black-on-white via Unicode half-blocks
    // where light=█ and dark=' ' produces crisp white quiet zones around dark QR modules on dark terminals!
    let mut out = String::new();
    let mut y = 0usize;
    while y < total {
        out.push_str("  ");
        for x in 0..total {
            let top_light = !sample(x, y);
            let bot_light = if y + 1 < total {
                !sample(x, y + 1)
            } else {
                true
            };
            let ch = match (top_light, bot_light) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_ctx_qr_payload_with_finder_patterns() {
        let payload =
            "ctx-qr:v1?mode=live&code=amber.velvet.north.quartz&relay=wss%3A%2F%2Fshare.divagr.com";
        let mat = encode_qr(payload.as_bytes()).expect("encode qr");
        assert!(mat.version >= 4 && mat.version <= 10);
        assert_eq!(mat.size, 17 + 4 * mat.version);
        // Verify top-left finder outer border and center 3x3 dark square.
        assert!(mat.get(0, 0));
        assert!(mat.get(6, 6));
        assert!(!mat.get(1, 1));
        assert!(mat.get(3, 3));
    }

    #[test]
    fn renders_half_block_qr_and_honors_narrow_and_plain_fallbacks() {
        let payload = "ctx-qr:v1?mode=live&code=a.b.c.d";
        let rendered = render_terminal_qr(payload, 100, false).expect("render");
        assert!(rendered.contains('█'));
        assert!(rendered.contains('▀') || rendered.contains('▄'));

        assert!(render_terminal_qr(payload, 100, true).is_err());
        assert!(render_terminal_qr(payload, 20, false).is_err());
    }
}
