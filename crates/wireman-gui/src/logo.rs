//! Procedurally drawn, anti-aliased app logo (rounded square with a "W"), so
//! no image decoder or asset files are needed at runtime.

/// Badge drawn in the bottom-right corner (tray "connected" state).
#[derive(Clone, Copy, PartialEq)]
pub enum Badge {
    None,
    Connected,
}

fn seg_dist(px: f32, py: f32, (ax, ay): (f32, f32), (bx, by): (f32, f32)) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let t = (((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    ((px - ax - t * dx).powi(2) + (py - ay - t * dy).powi(2)).sqrt()
}

/// RGBA pixels of an `n`×`n` logo in `base` colour.
pub fn rgba(n: u32, base: [u8; 3], badge: Badge) -> Vec<u8> {
    let s = n as f32 / 64.0; // design grid is 64×64
    let w_pts = [(15.0, 20.0), (23.5, 45.0), (32.0, 27.0), (40.5, 45.0), (49.0, 20.0)].map(|(x, y)| (x * s, y * s));
    let stroke = 3.4 * s;
    let (r, inset) = (15.0 * s, 1.0 * s);
    let (bc, br) = ((51.0 * s, 51.0 * s), 11.0 * s);
    let mut out = Vec::with_capacity((n * n * 4) as usize);
    for y in 0..n {
        for x in 0..n {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            // rounded-square signed distance
            let cx = fx.clamp(inset + r, n as f32 - inset - r);
            let cy = fy.clamp(inset + r, n as f32 - inset - r);
            let d_sq = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt() - r;
            let a_sq = (0.5 - d_sq).clamp(0.0, 1.0);
            let d_w = w_pts.windows(2).map(|p| seg_dist(fx, fy, p[0], p[1])).fold(f32::MAX, f32::min) - stroke;
            let a_w = (0.5 - d_w).clamp(0.0, 1.0);
            let mut px = [base[0] as f32, base[1] as f32, base[2] as f32, 255.0 * a_sq];
            for c in &mut px[..3] {
                *c = *c * (1.0 - a_w) + 255.0 * a_w;
            }
            if badge == Badge::Connected {
                let d = ((fx - bc.0).powi(2) + (fy - bc.1).powi(2)).sqrt();
                let ring = (0.5 - (d - br - 3.0 * s)).clamp(0.0, 1.0); // transparent cut-out ring
                let dot = (0.5 - (d - br)).clamp(0.0, 1.0);
                px[3] *= 1.0 - ring + dot * ring;
                for (i, c) in [0x3d, 0xd6, 0x8c].iter().enumerate() {
                    px[i] = px[i] * (1.0 - dot) + *c as f32 * dot;
                }
                px[3] = px[3].max(255.0 * dot);
            }
            out.extend(px.map(|v| v.round().clamp(0.0, 255.0) as u8));
        }
    }
    out
}

pub const ACCENT: [u8; 3] = [0x6c, 0x8c, 0xff];
pub const MUTED: [u8; 3] = [0x8b, 0x93, 0xa1];
