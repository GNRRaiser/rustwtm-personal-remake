//! The Kestrel logo, drawn in code so every size is crisp: a hovering
//! kestrel, wings raised, in rufous orange on a dark tile.
//! (Replaces Kestrel's gauge logo in this personal build.)
//!
//! Used for the window and tray icons; the tests also write the committed
//! `assets/kestrel.ico` (embedded in the executables) and `assets/logo.svg`.

const BG_TOP: [f32; 3] = [0.17, 0.18, 0.28];
const BG_BOTTOM: [f32; 3] = [0.09, 0.10, 0.17];
const RUFOUS_TOP: [f32; 3] = [0.96, 0.62, 0.27];
const RUFOUS_BOTTOM: [f32; 3] = [0.82, 0.34, 0.15];

/// The bird's outline in unit coordinates (0..1, y down), clockwise from
/// the top of the head: raised wings, a narrow body and a fanned tail.
const BIRD: [(f32, f32); 20] = [
    (0.500, 0.250),
    (0.540, 0.285),
    (0.555, 0.360),
    (0.700, 0.300),
    (0.880, 0.205),
    (0.810, 0.340),
    (0.740, 0.410),
    (0.600, 0.500),
    (0.560, 0.630),
    (0.620, 0.800),
    (0.500, 0.830),
    (0.380, 0.800),
    (0.440, 0.630),
    (0.400, 0.500),
    (0.260, 0.410),
    (0.190, 0.340),
    (0.120, 0.205),
    (0.300, 0.300),
    (0.445, 0.360),
    (0.460, 0.285),
];

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [0, 1, 2].map(|i| a[i] + (b[i] - a[i]) * t)
}

/// Coverage of a shape with signed distance `d` (negative inside), with
/// one-pixel anti-aliasing.
fn cover(d: f32, px: f32) -> f32 {
    (0.5 - d / px).clamp(0.0, 1.0)
}

fn rounded_square(x: f32, y: f32, r: f32) -> f32 {
    let qx = (x - 0.5).abs() - (0.5 - r);
    let qy = (y - 0.5).abs() - (0.5 - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

/// Signed distance from (x, y) to a closed polygon (negative inside).
fn polygon(x: f32, y: f32, points: &[(f32, f32)]) -> f32 {
    let mut d = f32::MAX;
    let mut inside = false;
    let mut j = points.len() - 1;
    for i in 0..points.len() {
        let (a, b) = (points[i], points[j]);
        let (ex, ey) = (b.0 - a.0, b.1 - a.1);
        let (wx, wy) = (x - a.0, y - a.1);
        let h = ((wx * ex + wy * ey) / (ex * ex + ey * ey)).clamp(0.0, 1.0);
        d = d.min((wx - ex * h).powi(2) + (wy - ey * h).powi(2));
        if (a.1 > y) != (b.1 > y) && x < (b.0 - a.0) * (y - a.1) / (b.1 - a.1) + a.0 {
            inside = !inside;
        }
        j = i;
    }
    if inside { -d.sqrt() } else { d.sqrt() }
}

/// Premultiplied-free RGBA of the logo at `size` x `size` pixels.
pub fn rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;
            let tile = cover(rounded_square(x, y, 0.22), px);
            let mut color = mix(BG_TOP, BG_BOTTOM, y);
            let bird = cover(polygon(x, y, &BIRD), px);
            color = mix(
                color,
                mix(RUFOUS_TOP, RUFOUS_BOTTOM, (y - 0.2) / 0.65),
                bird,
            );
            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((tile * 255.0).round() as u8);
        }
    }
    out
}

/// A Windows `.ico` file holding the logo at the usual sizes (32-bit BMP).
/// Only the asset tests use it; the build embeds the committed file.
#[cfg(test)]
pub fn ico() -> Vec<u8> {
    const SIZES: [u32; 9] = [16, 20, 24, 32, 48, 64, 96, 128, 256];
    let images: Vec<Vec<u8>> = SIZES.iter().map(|&s| bmp(s)).collect();
    let mut out = Vec::new();
    out.extend(0u16.to_le_bytes()); // reserved
    out.extend(1u16.to_le_bytes()); // type: icon
    out.extend((SIZES.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * SIZES.len() as u32;
    for (s, img) in SIZES.iter().zip(&images) {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        out.extend([dim, dim, 0, 0]);
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bits per pixel
        out.extend((img.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend(img);
    }
    out
}

/// One icon image: BITMAPINFOHEADER, bottom-up BGRA pixels, AND mask.
#[cfg(test)]
fn bmp(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let mut out = Vec::new();
    out.extend(40u32.to_le_bytes());
    out.extend((size as i32).to_le_bytes());
    out.extend((size as i32 * 2).to_le_bytes()); // colour + mask
    out.extend(1u16.to_le_bytes());
    out.extend(32u16.to_le_bytes());
    out.extend([0u8; 24]); // no compression, sizes and palette unused
    for row in (0..size).rev() {
        for col in 0..size {
            let i = ((row * size + col) * 4) as usize;
            out.extend([rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    // Alpha carries the shape; the mask is all zeros.
    out.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    out
}

/// The logo as an SVG document (README).
#[cfg(test)]
pub fn svg() -> String {
    let hex = |c: [f32; 3]| {
        format!(
            "#{:02x}{:02x}{:02x}",
            (c[0] * 255.0).round() as u8,
            (c[1] * 255.0).round() as u8,
            (c[2] * 255.0).round() as u8
        )
    };
    let points: Vec<String> = BIRD
        .iter()
        .map(|(x, y)| format!("{:.1},{:.1}", x * 256.0, y * 256.0))
        .collect();
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{bg_top}"/>
      <stop offset="1" stop-color="{bg_bottom}"/>
    </linearGradient>
    <linearGradient id="bird" x1="0" y1="0.2" x2="0" y2="0.85">
      <stop offset="0" stop-color="{rufous_top}"/>
      <stop offset="1" stop-color="{rufous_bottom}"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="56" fill="url(#bg)"/>
  <polygon points="{points}" fill="url(#bird)"/>
</svg>
"##,
        bg_top = hex(BG_TOP),
        bg_bottom = hex(BG_BOTTOM),
        rufous_top = hex(RUFOUS_TOP),
        rufous_bottom = hex(RUFOUS_BOTTOM),
        points = points.join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(img: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * size + x) * 4) as usize;
        [img[i], img[i + 1], img[i + 2], img[i + 3]]
    }

    #[test]
    fn draws_a_tile_with_a_kestrel() {
        let s = 64;
        let img = rgba(s);
        assert_eq!(img.len(), (s * s * 4) as usize);
        // Corners are transparent, the centre is opaque.
        assert_eq!(pixel(&img, s, 0, 0)[3], 0);
        assert_eq!(pixel(&img, s, 32, 32)[3], 255);
        // The body (centre) is rufous orange.
        let body = pixel(&img, s, 32, 36);
        assert!(body[0] > 180 && body[2] < 120, "{body:?}");
        // Between the wing and the tail is background.
        let gap = pixel(&img, s, 12, 48);
        assert!(gap[0] < 80, "{gap:?}");
        assert!(polygon(0.5, 0.5, &BIRD) < 0.0);
        assert!(polygon(0.05, 0.95, &BIRD) > 0.0);
    }

    #[test]
    fn ico_has_every_size() {
        let ico = ico();
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([ico[4], ico[5]]), 9);
        // The 256 px entry is written as size 0.
        assert_eq!(ico[6 + 16 * 8], 0);
        let last_size =
            u32::from_le_bytes(ico[6 + 16 * 8 + 8..6 + 16 * 8 + 12].try_into().unwrap());
        assert_eq!(last_size, 40 + 256 * 256 * 4 + 32 * 256);
    }

    #[test]
    fn executable_embeds_the_product_icon() {
        let path = std::env::current_exe().unwrap();
        let icon = wtm_core::small_icon(&path.to_string_lossy()).expect("executable icon resource");
        assert!(
            icon.rgba.as_chunks::<4>().0.iter().any(|p| p[3] > 128
                && p[0] > 180
                && p[1] > 60
                && p[1] < 180
                && p[2] < 130),
            "kestrel orange missing"
        );
    }

    /// The committed assets must match the code; regenerate them with
    /// `cargo test -p wtm-gui write_assets -- --ignored`.
    #[test]
    fn committed_assets_are_up_to_date() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        assert!(
            std::fs::read(format!("{root}/kestrel.ico")).unwrap() == ico(),
            "Regenerate the multi-size icon with the write_assets test"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{root}/logo.svg")).unwrap(),
            svg()
        );
    }

    #[test]
    #[ignore = "regenerates the committed assets"]
    fn write_assets() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(format!("{root}/kestrel.ico"), ico()).unwrap();
        std::fs::write(format!("{root}/logo.svg"), svg()).unwrap();
    }
}
