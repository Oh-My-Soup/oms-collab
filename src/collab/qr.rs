//! Pure-Rust ISO/IEC 18004 QR Code encoder and Unicode half-block terminal renderer.
//!
//! Encodes UTF-8 payloads in byte mode using the smallest QR version (`1..=40`) that fits
//! at the chosen [`QrLevel`], evaluates all eight ISO data masks by penalty score, and
//! renders two module rows per terminal line with Unicode half-block glyphs (` `, `▀`, `▄`, `█`).

use crate::error::CollabError;

/// Standard ISO/IEC 18004 quiet zone width around the QR symbol, in modules.
pub const QR_QUIET_ZONE: usize = 4;

/// Maximum UTF-8 byte capacity of a Version 40 QR code at [`QrLevel::Low`] (`CS-37`).
pub const MAX_QR_INPUT_BYTES: usize = 2953;

/// QR Code error-correction level (~7%, ~15%, ~25%, or ~30% codeword recovery).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QrLevel {
    /// ~7% recovery (`L`).
    Low,
    /// ~15% recovery (`M`).
    Medium,
    /// ~25% recovery (`Q`).
    Quartile,
    /// ~30% recovery (`H`).
    High,
}

impl QrLevel {
    const fn format_bits(self) -> u16 {
        match self {
            Self::Low => 1,
            Self::Medium => 0,
            Self::Quartile => 3,
            Self::High => 2,
        }
    }

    const fn table_row(self) -> usize {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::Quartile => 2,
            Self::High => 3,
        }
    }
}

/// Terminal foreground ink polarity when rendering half-block QR codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QrInk {
    /// Dark QR modules draw as foreground ink (light terminal background).
    Dark,
    /// Light QR modules (including quiet zone) draw as foreground ink (dark terminal background).
    Light,
}

/// Encoded ISO/IEC 18004 QR symbol (`size x size` row-major boolean matrix, `true` = dark).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrSymbol {
    /// Symbol version (`1..=40`).
    pub version: u8,
    /// Error-correction level.
    pub level: QrLevel,
    /// Winning ISO data mask (`0..=7`).
    pub mask: u8,
    /// Module grid dimension (`version * 4 + 17`).
    pub size: usize,
    /// Row-major `size * size` module bitmap (`true` = dark).
    pub modules: Vec<bool>,
}

impl QrSymbol {
    /// Inspect module `(x, y)` (`true` = dark), returning `false` for out-of-bounds coordinates.
    pub fn module_at(&self, x: usize, y: usize) -> bool {
        if x >= self.size || y >= self.size {
            return false;
        }
        y.checked_mul(self.size)
            .and_then(|row_off| row_off.checked_add(x))
            .and_then(|idx| self.modules.get(idx))
            .copied()
            .unwrap_or(false)
    }
}

/// Error-correction codewords per block by `[level_row][version]` (index 0 unused).
const ECC_PER_BLOCK: [[u8; 41]; 4] = [
    [
        0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28,
        30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    ],
    [
        0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30,
        30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
];

/// Error-correction block count by `[level_row][version]` (index 0 unused).
const BLOCKS: [[u8; 41]; 4] = [
    [
        0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13,
        14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
    ],
    [
        0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21,
        23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
    ],
    [
        0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29,
        34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68,
    ],
    [
        0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32,
        35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81,
    ],
];

/// Render `text` as a scannable Unicode half-block QR code using [`QrLevel::Medium`] and
/// [`QrInk::Dark`].
pub fn render_qr_unicode(text: &str) -> Result<String, CollabError> {
    render_qr_unicode_with_options(text, QrLevel::Medium, QrInk::Dark)
}

/// Render `text` as a Unicode half-block QR code with explicit error-correction level and ink.
pub fn render_qr_unicode_with_options(
    text: &str,
    level: QrLevel,
    ink: QrInk,
) -> Result<String, CollabError> {
    let symbol = encode_qr(text, level)?;
    Ok(qr_half_blocks(&symbol, ink).join("\n"))
}

/// Encode `text` (UTF-8, byte mode) into the smallest ISO/IEC 18004 [`QrSymbol`] at `level`.
pub fn encode_qr(text: &str, level: QrLevel) -> Result<QrSymbol, CollabError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(CollabError::InvalidArgument(
            "QR input text must not be empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_QR_INPUT_BYTES {
        return Err(CollabError::QrInputTooLarge {
            bytes: bytes.len(),
            max_bytes: MAX_QR_INPUT_BYTES,
        });
    }

    for version in 1_u8..=40_u8 {
        let Some(data) = encode_data(bytes, version, level) else {
            continue;
        };
        let size = usize::from(version).saturating_mul(4).saturating_add(17);
        let mut grid = QrGrid::new(size);
        draw_function_patterns(&mut grid, version);
        let interleaved = interleave(&data, version, level);
        draw_codewords(&mut grid, &interleaved);

        let mut best_mask = 0_u8;
        let mut best_score = u64::MAX;
        for mask in 0_u8..8_u8 {
            apply_mask(&mut grid, mask);
            draw_format(&mut grid, level.format_bits(), mask);
            let score = penalty_score(&grid);
            if score < best_score {
                best_mask = mask;
                best_score = score;
            }
            apply_mask(&mut grid, mask);
        }
        apply_mask(&mut grid, best_mask);
        draw_format(&mut grid, level.format_bits(), best_mask);
        return Ok(QrSymbol {
            version,
            level,
            mask: best_mask,
            size,
            modules: grid.modules,
        });
    }

    let max_at_level = data_codewords(40, level).saturating_sub(3);
    Err(CollabError::QrInputTooLarge {
        bytes: bytes.len(),
        max_bytes: max_at_level,
    })
}

/// Convert a [`QrSymbol`] plus its 4-module quiet zone into Unicode half-block terminal lines.
pub fn qr_half_blocks(symbol: &QrSymbol, ink: QrInk) -> Vec<String> {
    let span = symbol.size.saturating_add(QR_QUIET_ZONE.saturating_mul(2));
    let is_inked = |x: usize, y: usize| -> bool {
        let dark = x
            .checked_sub(QR_QUIET_ZONE)
            .zip(y.checked_sub(QR_QUIET_ZONE))
            .is_some_and(|(mx, my)| symbol.module_at(mx, my));
        match ink {
            QrInk::Dark => dark,
            QrInk::Light => !dark,
        }
    };

    let row_count = span.saturating_add(1) / 2;
    let mut rows = Vec::with_capacity(row_count);
    let mut y = 0;
    while y < span {
        let mut line = String::with_capacity(span.saturating_mul(3));
        let next_y = y.saturating_add(1);
        for x in 0..span {
            let top = is_inked(x, y);
            let bottom = next_y < span && is_inked(x, next_y);
            let glyph = match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            line.push(glyph);
        }
        rows.push(line);
        y = y.saturating_add(2);
    }
    rows
}

struct QrGrid {
    size: usize,
    modules: Vec<bool>,
    reserved: Vec<bool>,
}

impl QrGrid {
    fn new(size: usize) -> Self {
        let total = size.saturating_mul(size);
        Self {
            size,
            modules: vec![false; total],
            reserved: vec![false; total],
        }
    }

    fn index(&self, x: usize, y: usize) -> Option<usize> {
        if x >= self.size || y >= self.size {
            return None;
        }
        y.checked_mul(self.size)?.checked_add(x)
    }

    fn get(&self, x: usize, y: usize) -> bool {
        self.index(x, y)
            .and_then(|idx| self.modules.get(idx))
            .copied()
            .unwrap_or(false)
    }

    fn is_reserved(&self, x: usize, y: usize) -> bool {
        self.index(x, y)
            .and_then(|idx| self.reserved.get(idx))
            .copied()
            .unwrap_or(true)
    }

    fn set_module(&mut self, x: usize, y: usize, dark: bool) {
        if let Some(idx) = self.index(x, y) {
            if let Some(slot) = self.modules.get_mut(idx) {
                *slot = dark;
            }
        }
    }

    fn set_fixed(&mut self, x: usize, y: usize, dark: bool) {
        if let Some(idx) = self.index(x, y) {
            if let Some(slot) = self.modules.get_mut(idx) {
                *slot = dark;
            }
            if let Some(slot) = self.reserved.get_mut(idx) {
                *slot = true;
            }
        }
    }
}

fn raw_data_modules(version: u8) -> usize {
    let ver = usize::from(version);
    let mut modules = ver
        .saturating_mul(16)
        .saturating_add(128)
        .saturating_mul(ver)
        .saturating_add(64);
    if ver >= 2 {
        let aligns = (ver / 7).saturating_add(2);
        let align_cost = aligns
            .saturating_mul(25)
            .saturating_sub(10)
            .saturating_mul(aligns)
            .saturating_sub(55);
        modules = modules.saturating_sub(align_cost);
        if ver >= 7 {
            modules = modules.saturating_sub(36);
        }
    }
    modules
}

fn ecc_per_block(version: u8, level: QrLevel) -> usize {
    ECC_PER_BLOCK
        .get(level.table_row())
        .and_then(|row| row.get(usize::from(version)))
        .copied()
        .map_or(0, usize::from)
}

fn block_count(version: u8, level: QrLevel) -> usize {
    BLOCKS
        .get(level.table_row())
        .and_then(|row| row.get(usize::from(version)))
        .copied()
        .map_or(1, usize::from)
}

fn data_codewords(version: u8, level: QrLevel) -> usize {
    let raw_bytes = raw_data_modules(version) / 8;
    let total_ecc = ecc_per_block(version, level).saturating_mul(block_count(version, level));
    raw_bytes.saturating_sub(total_ecc)
}

fn gf_multiply(lhs: u8, rhs: u8) -> u8 {
    let mut product: u16 = 0;
    let lhs_wide = u16::from(lhs);
    let rhs_wide = u16::from(rhs);
    for shift in (0_u8..8_u8).rev() {
        let carry = (product >> 7) & 1;
        product = (product << 1) ^ (carry.saturating_mul(0x11d));
        let bit = (rhs_wide >> shift) & 1;
        product ^= bit.saturating_mul(lhs_wide);
    }
    u8::try_from(product & 0xff).unwrap_or(0)
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut divisor = vec![0_u8; degree];
    if let Some(last) = divisor.last_mut() {
        *last = 1;
    }
    let mut root: u8 = 1;
    for _ in 0..degree {
        for idx in 0..degree {
            let cur = divisor.get(idx).copied().unwrap_or(0);
            let next_val = divisor.get(idx.saturating_add(1)).copied().unwrap_or(0);
            let updated = if idx.saturating_add(1) < degree {
                gf_multiply(cur, root) ^ next_val
            } else {
                gf_multiply(cur, root)
            };
            if let Some(slot) = divisor.get_mut(idx) {
                *slot = updated;
            }
        }
        root = gf_multiply(root, 0x02);
    }
    divisor
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut remainder = vec![0_u8; divisor.len()];
    if remainder.is_empty() {
        return remainder;
    }
    for &byte in data {
        let head = remainder.first().copied().unwrap_or(0);
        let factor = byte ^ head;
        remainder.rotate_left(1);
        if let Some(last) = remainder.last_mut() {
            *last = 0;
        }
        for (slot, &div_byte) in remainder.iter_mut().zip(divisor.iter()) {
            *slot ^= gf_multiply(div_byte, factor);
        }
    }
    remainder
}

fn interleave(data: &[u8], version: u8, level: QrLevel) -> Vec<u8> {
    let blocks = block_count(version, level);
    let ecc_len = ecc_per_block(version, level);
    let raw_codewords = raw_data_modules(version) / 8;
    let short_blocks = blocks.saturating_sub(raw_codewords.checked_rem(blocks).unwrap_or(0));
    let short_len = raw_codewords.checked_div(blocks).unwrap_or(0);
    let divisor = rs_divisor(ecc_len);

    let mut data_blocks: Vec<Vec<u8>> = Vec::with_capacity(blocks);
    let mut ecc_blocks: Vec<Vec<u8>> = Vec::with_capacity(blocks);
    let mut offset: usize = 0;
    for block_idx in 0..blocks {
        let extra = usize::from(block_idx >= short_blocks);
        let len = short_len.saturating_sub(ecc_len).saturating_add(extra);
        let end = offset.saturating_add(len).min(data.len());
        let slice = data.get(offset..end).unwrap_or(&[]);
        offset = end;
        ecc_blocks.push(rs_remainder(slice, &divisor));
        data_blocks.push(slice.to_vec());
    }

    let mut out = Vec::with_capacity(raw_codewords);
    let max_data_len = short_len.saturating_sub(ecc_len).saturating_add(1);
    for pos in 0..max_data_len {
        for block in &data_blocks {
            if let Some(&byte) = block.get(pos) {
                out.push(byte);
            }
        }
    }
    for pos in 0..ecc_len {
        for block in &ecc_blocks {
            if let Some(&byte) = block.get(pos) {
                out.push(byte);
            }
        }
    }
    out
}

fn encode_data(bytes: &[u8], version: u8, level: QrLevel) -> Option<Vec<u8>> {
    let capacity_bits = data_codewords(version, level).saturating_mul(8);
    let count_bits: u32 = if version <= 9 { 8 } else { 16 };
    let max_len = 1_usize.checked_shl(count_bits)?;
    if bytes.len() >= max_len {
        return None;
    }

    let mut bits: Vec<u8> = Vec::with_capacity(capacity_bits);
    let push_bits = |bits: &mut Vec<u8>, value: usize, width: u32| {
        for shift in (0..width).rev() {
            let bit = u8::try_from((value >> shift) & 1).unwrap_or(0);
            bits.push(bit);
        }
    };

    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, bytes.len(), count_bits);
    for &byte in bytes {
        push_bits(&mut bits, usize::from(byte), 8);
    }
    if bits.len() > capacity_bits {
        return None;
    }

    let terminator = 4_usize.min(capacity_bits.saturating_sub(bits.len()));
    push_bits(&mut bits, 0, u32::try_from(terminator).unwrap_or(0));

    let rem_bits = bits.len() % 8;
    if rem_bits != 0 {
        let pad_zeroes = 8_usize.saturating_sub(rem_bits);
        push_bits(&mut bits, 0, u32::try_from(pad_zeroes).unwrap_or(0));
    }

    let mut pad_byte: usize = 0xec;
    while bits.len() < capacity_bits {
        push_bits(&mut bits, pad_byte, 8);
        pad_byte ^= 0xec ^ 0x11;
    }

    let mut out = Vec::with_capacity(bits.len() / 8);
    let (chunks, _) = bits.as_chunks::<8>();
    for chunk in chunks {
        let mut byte = 0_u8;
        for &bit in chunk {
            byte = (byte << 1) | (bit & 1);
        }
        out.push(byte);
    }
    Some(out)
}

fn alignment_centers(version: u8, size: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let ver = usize::from(version);
    let count = (ver / 7).saturating_add(2);
    let step = if version == 32 {
        26
    } else {
        let numer = ver.saturating_mul(4).saturating_add(4);
        let denom = count.saturating_mul(2).saturating_sub(2);
        let ceil_div = numer
            .saturating_add(denom.saturating_sub(1))
            .checked_div(denom)
            .unwrap_or(0);
        ceil_div.saturating_mul(2)
    };
    let mut centers = vec![6];
    let mut pos = size.saturating_sub(7);
    while centers.len() < count {
        centers.insert(1, pos);
        pos = pos.saturating_sub(step);
    }
    centers
}

fn draw_function_patterns(grid: &mut QrGrid, version: u8) {
    let size = grid.size;
    for idx in 0..size {
        grid.set_fixed(6, idx, idx.is_multiple_of(2));
        grid.set_fixed(idx, 6, idx.is_multiple_of(2));
    }

    let finder_centers = [
        (3_isize, 3_isize),
        (
            isize::try_from(size.saturating_sub(4)).unwrap_or(0),
            3_isize,
        ),
        (
            3_isize,
            isize::try_from(size.saturating_sub(4)).unwrap_or(0),
        ),
    ];
    let size_signed = isize::try_from(size).unwrap_or(0);
    for (cx, cy) in finder_centers {
        for dy in -4_isize..=4_isize {
            for dx in -4_isize..=4_isize {
                let px = cx.saturating_add(dx);
                let py = cy.saturating_add(dy);
                if px < 0 || py < 0 || px >= size_signed || py >= size_signed {
                    continue;
                }
                let ring = dx.abs().max(dy.abs());
                let ux = usize::try_from(px).unwrap_or(0);
                let uy = usize::try_from(py).unwrap_or(0);
                grid.set_fixed(ux, uy, ring != 2 && ring != 4);
            }
        }
    }

    let centers = alignment_centers(version, size);
    let corner_edge = size.saturating_sub(7);
    for &cy in &centers {
        for &cx in &centers {
            let is_corner =
                (cx == 6 && (cy == 6 || cy == corner_edge)) || (cx == corner_edge && cy == 6);
            if is_corner {
                continue;
            }
            for dy in -2_isize..=2_isize {
                for dx in -2_isize..=2_isize {
                    let px = isize::try_from(cx).unwrap_or(0).saturating_add(dx);
                    let py = isize::try_from(cy).unwrap_or(0).saturating_add(dy);
                    if let (Ok(ux), Ok(uy)) = (usize::try_from(px), usize::try_from(py)) {
                        grid.set_fixed(ux, uy, dx.abs().max(dy.abs()) != 1);
                    }
                }
            }
        }
    }

    draw_format(grid, 0, 0);

    if version >= 7 {
        let mut remainder = u32::from(version);
        for _ in 0..12 {
            let high = (remainder >> 11) & 1;
            remainder = (remainder << 1) ^ (high.saturating_mul(0x1f25));
        }
        let bits = (u32::from(version) << 12) | remainder;
        for bit_idx in 0_usize..18_usize {
            let dark = ((bits >> bit_idx) & 1) == 1;
            let col = size.saturating_sub(11).saturating_add(bit_idx % 3);
            let row = bit_idx / 3;
            grid.set_fixed(col, row, dark);
            grid.set_fixed(row, col, dark);
        }
    }
}

fn draw_format(grid: &mut QrGrid, level_format: u16, mask: u8) {
    let size = grid.size;
    let data = (level_format << 3) | u16::from(mask);
    let mut remainder = data;
    for _ in 0..10 {
        let high = (remainder >> 9) & 1;
        remainder = (remainder << 1) ^ (high.saturating_mul(0x537));
    }
    let bits = ((data << 10) | remainder) ^ 0x5412;
    let bit_at = |idx: usize| -> bool { ((bits >> idx) & 1) == 1 };

    for idx in 0..=5 {
        grid.set_fixed(8, idx, bit_at(idx));
    }
    grid.set_fixed(8, 7, bit_at(6));
    grid.set_fixed(8, 8, bit_at(7));
    grid.set_fixed(7, 8, bit_at(8));
    for idx in 9..15 {
        grid.set_fixed(14_usize.saturating_sub(idx), 8, bit_at(idx));
    }
    for idx in 0..8 {
        grid.set_fixed(size.saturating_sub(1).saturating_sub(idx), 8, bit_at(idx));
    }
    for idx in 8..15 {
        grid.set_fixed(8, size.saturating_sub(15).saturating_add(idx), bit_at(idx));
    }
    grid.set_fixed(8, size.saturating_sub(8), true);
}

fn draw_codewords(grid: &mut QrGrid, codewords: &[u8]) {
    let size = grid.size;
    let total_bits = codewords.len().saturating_mul(8);
    let mut bit_idx = 0;
    let mut right = size.saturating_sub(1);

    loop {
        if right == 6 {
            right = 5;
        }
        let upward = (right.saturating_add(1) & 2) == 0;
        for vertical in 0..size {
            let y = if upward {
                size.saturating_sub(1).saturating_sub(vertical)
            } else {
                vertical
            };
            for offset in 0..2 {
                let x = right.saturating_sub(offset);
                if grid.is_reserved(x, y) || bit_idx >= total_bits {
                    continue;
                }
                let byte = codewords.get(bit_idx >> 3).copied().unwrap_or(0);
                let shift = 7_usize.saturating_sub(bit_idx & 7);
                let dark = ((byte >> shift) & 1) == 1;
                grid.set_module(x, y, dark);
                bit_idx = bit_idx.saturating_add(1);
            }
        }
        if right < 2 {
            break;
        }
        right = right.saturating_sub(2);
    }
}

fn mask_predicate(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => x.saturating_add(y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => x.saturating_add(y).is_multiple_of(3),
        4 => (x / 3).saturating_add(y / 2).is_multiple_of(2),
        5 => {
            let prod = x.saturating_mul(y);
            (prod % 2).saturating_add(prod % 3) == 0
        }
        6 => {
            let prod = x.saturating_mul(y);
            (prod % 2).saturating_add(prod % 3).is_multiple_of(2)
        }
        _ => {
            let sum = x.saturating_add(y);
            let prod = x.saturating_mul(y);
            (sum % 2).saturating_add(prod % 3).is_multiple_of(2)
        }
    }
}

fn apply_mask(grid: &mut QrGrid, mask: u8) {
    for y in 0..grid.size {
        for x in 0..grid.size {
            if !grid.is_reserved(x, y) && mask_predicate(mask, x, y) {
                let current = grid.get(x, y);
                grid.set_module(x, y, !current);
            }
        }
    }
}

fn finder_like_hits(runs: [usize; 7]) -> u64 {
    let [r0, r1, r2, r3, r4, r5, r6] = runs;
    let core = r1 > 0 && r2 == r1 && r3 == r1.saturating_mul(3) && r4 == r1 && r5 == r1;
    let four_units = r1.saturating_mul(4);
    let left_hit = u64::from(core && r0 >= four_units && r6 >= r1);
    let right_hit = u64::from(core && r6 >= four_units && r0 >= r1);
    left_hit.saturating_add(right_hit)
}

fn line_penalty(size: usize, cell: impl Fn(usize) -> bool) -> u64 {
    let mut penalty: u64 = 0;
    let mut color = false;
    let mut run: usize = 0;
    let mut runs = [0_usize; 7];

    let push_run = |runs: &mut [usize; 7], length: usize| {
        runs.rotate_right(1);
        let [head, second, ..] = runs;
        *head = if *second == 0 {
            length.saturating_add(size)
        } else {
            length
        };
    };

    for idx in 0..size {
        let cur = cell(idx);
        if cur == color {
            run = run.saturating_add(1);
            if run == 5 {
                penalty = penalty.saturating_add(3);
            } else if run > 5 {
                penalty = penalty.saturating_add(1);
            }
            continue;
        }
        push_run(&mut runs, run);
        if !color {
            penalty = penalty.saturating_add(finder_like_hits(runs).saturating_mul(40));
        }
        color = cur;
        run = 1;
    }

    if color {
        push_run(&mut runs, run);
        run = 0;
    }
    push_run(&mut runs, run.saturating_add(size));
    penalty.saturating_add(finder_like_hits(runs).saturating_mul(40))
}

fn penalty_score(grid: &QrGrid) -> u64 {
    let size = grid.size;
    let mut score: u64 = 0;

    for y in 0..size {
        score = score.saturating_add(line_penalty(size, |x| grid.get(x, y)));
    }
    for x in 0..size {
        score = score.saturating_add(line_penalty(size, |y| grid.get(x, y)));
    }

    for y in 0..size.saturating_sub(1) {
        let ny = y.saturating_add(1);
        for x in 0..size.saturating_sub(1) {
            let nx = x.saturating_add(1);
            let dark = grid.get(x, y);
            if dark == grid.get(nx, y) && dark == grid.get(x, ny) && dark == grid.get(nx, ny) {
                score = score.saturating_add(3);
            }
        }
    }

    let dark_count = grid.modules.iter().filter(|&&dark| dark).count();
    let total = grid.modules.len().max(1);
    let diff = dark_count
        .saturating_mul(20)
        .abs_diff(total.saturating_mul(10));
    let steps = diff
        .saturating_add(total.saturating_sub(1))
        .checked_div(total)
        .unwrap_or(0)
        .saturating_sub(1);
    score.saturating_add(u64::try_from(steps).unwrap_or(u64::MAX).saturating_mul(10))
}
