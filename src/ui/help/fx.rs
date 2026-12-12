//! The backdrops of the help: classic demo effects computed by the CPU into a
//! small picture, which the window then scales up with sharp pixels.

use std::f32::consts::TAU;
use zerostack_cardputer3d::demo::fractal::{keypoint, sponge};
use zerostack_cardputer3d::demo::{rings, scope, tesseract, twist};
use zerostack_cardputer3d::{Camera, Pixels, Rgb, Scene, Surface, Xf, hsv, line, mix, shade, v3};

/// The picture is this tall; its width follows the shape of the window.
pub const HEIGHT: i32 = 360;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Welcome,
    Switch,
    Tunnel,
    Fire,
    Sound,
    Terrain,
    Hypercube,
    Globe,
    Fractal,
    Rings,
    Beacon,
    Credits,
}

/// Runs `shader` for every pixel, in bands spread over the processor cores.
fn shade_all(c: &mut Pixels, shader: impl Fn(i32, i32, Rgb) -> Rgb + Sync) {
    let width = c.w.max(1) as usize;
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let rows = (c.h.max(1) as usize).div_ceil(threads);
    let shader = &shader;
    std::thread::scope(|scope| {
        for (band, chunk) in c.px.chunks_mut(width * rows).enumerate() {
            scope.spawn(move || {
                for (i, p) in chunk.iter_mut().enumerate() {
                    let y = (band * rows + i / width) as i32;
                    *p = shader((i % width) as i32, y, *p);
                }
            });
        }
    });
}

fn add(c: &mut Pixels, x: i32, y: i32, color: Rgb, strength: f32) {
    let Some(p) = c.get(x, y) else { return };
    let channel = |shift: u32| {
        let sum = ((p >> shift) & 0xff) as f32 + ((color >> shift) & 0xff) as f32 * strength;
        (sum.min(255.0) as u32) << shift
    };
    c.set(x, y, channel(16) | channel(8) | channel(0));
}

/// A glowing, shaded sphere.
fn ball(c: &mut Pixels, x: i32, y: i32, r: i32, color: Rgb) {
    let reach = r + r / 2 + 1;
    for dy in -reach..=reach {
        for dx in -reach..=reach {
            let d = ((dx * dx + dy * dy) as f32).sqrt() / r.max(1) as f32;
            if d <= 1.0 {
                let (hx, hy) = (dx as f32 / r as f32 + 0.35, dy as f32 / r as f32 + 0.4);
                let shine = (1.0 - (hx * hx + hy * hy).sqrt()).max(0.0);
                let body = shade(color, 1.05 - 0.65 * d * d);
                c.set(x + dx, y + dy, mix(body, 0xffffff, shine * shine));
            } else if d < 1.5 {
                add(c, x + dx, y + dy, color, (1.5 - d) * 0.5);
            }
        }
    }
}

fn sky(c: &mut Pixels, top: Rgb, bottom: Rgb) {
    for y in 0..c.h {
        c.fill_rect(0, y, c.w, 1, mix(top, bottom, y as f32 / c.h as f32));
    }
}

/// A cheap repeatable "random" number between 0 and 1.
fn noise(seed: u32) -> f32 {
    let mut x = seed.wrapping_mul(2_654_435_761) ^ 0x5bd1_e995;
    x ^= x >> 15;
    x = x.wrapping_mul(0x2c1b_3c6d);
    x ^= x >> 12;
    (x & 0xffff) as f32 / 65535.0
}

/// Stars rushing at the viewer, leaving streaks.
fn stars(c: &mut Pixels, t: f32, count: u32, speed: f32) {
    let (cx, cy) = (c.w as f32 / 2.0, c.h as f32 / 2.0);
    for i in 0..count {
        let (sx, sy) = (noise(i) * 2.0 - 1.0, noise(i + 9000) * 2.0 - 1.0);
        let z = 1.0 - (noise(i + 18000) + t * speed).fract();
        let at = |z: f32| {
            (
                (cx + sx * c.w as f32 * 0.09 / (z + 0.03)) as i32,
                (cy + sy * c.h as f32 * 0.09 / (z + 0.03)) as i32,
            )
        };
        let tint = if i % 7 == 0 {
            hsv(noise(i + 3), 0.5, 1.0)
        } else {
            0xdfe8ff
        };
        let color = mix(0x05060c, tint, 1.0 - z * 0.85);
        let head = at(z);
        line(c, at(z + 0.025), head, color);
        if z < 0.25 {
            c.fill_rect(head.0, head.1, 2, 2, color);
        }
    }
}

/// Waves leaving a transmitter, and a walker spiralling in towards it.
fn beacon(c: &mut Pixels, t: f32, kick: f32) {
    let (cx, cy) = (c.w as f32 / 2.0, c.h as f32 * 0.42);
    shade_all(c, |x, y, _| {
        let d = (x as f32 - cx).hypot(y as f32 - cy);
        let wave = (d * 0.09 - t * 4.0).sin().max(0.0).powi(6);
        let fade = (1.0 - d / 420.0).max(0.0);
        mix(0x05070f, hsv(0.45 + d * 0.0006, 0.8, 1.0), wave * fade)
    });
    ball(c, cx as i32, cy as i32, 10 + (kick * 5.0) as i32, 0xffcf40);
    let near = 1.0 - (t * 0.12).fract();
    let (a, r) = (t * 1.3, 24.0 + near * 130.0);
    let (x, y) = (cx + a.cos() * r, cy + a.sin() * r * 0.6);
    ball(c, x as i32, y as i32, 7, 0xff4060);
}

/// Glowing horizontal bars bouncing between `top` and `top + height`.
fn copper(c: &mut Pixels, t: f32, top: i32, height: i32, bars: u32) {
    for k in 0..bars {
        let phase = t * 1.9 + k as f32 * 0.55;
        let centre = top + height / 2 + (phase.sin() * (height as f32 / 2.0 - 14.0)) as i32;
        let color = hsv(k as f32 / bars as f32 + t * 0.07, 0.75, 1.0);
        for dy in -11..=11 {
            let light = 1.0 - (dy as f32 / 12.0).abs();
            let line = mix(shade(color, light), 0xffffff, (light - 0.8).max(0.0) * 3.0);
            c.fill_rect(0, centre + dy, c.w, 1, line);
        }
    }
}

/// A torus made of balls, tumbling in space.
fn ball_torus(c: &mut Pixels, t: f32, cx: f32, cy: f32, size: f32, kick: f32) {
    let mut points = Vec::with_capacity(160);
    for i in 0..16 {
        for j in 0..8 {
            let (a, b) = (i as f32 / 16.0 * TAU, j as f32 / 8.0 * TAU + t);
            let r = 1.0 + 0.38 * b.cos();
            let p = v3(r * a.cos(), 0.38 * b.sin(), r * a.sin())
                .rot_x(t * 0.9)
                .rot_y(t * 0.6)
                .rot_z(t * 0.31);
            points.push((p, i));
        }
    }
    points.sort_by(|a, b| b.0.z.total_cmp(&a.0.z));
    for (p, i) in points {
        let k = 2.6 / (3.4 + p.z);
        let x = (cx + p.x * size * k) as i32;
        let y = (cy + p.y * size * k) as i32;
        let radius = (size * 0.075 * k * (1.0 + kick * 0.35)) as i32;
        let color = hsv(
            i as f32 / 16.0 + t * 0.1,
            0.7,
            (1.1 - p.z * 0.3).clamp(0.4, 1.0),
        );
        ball(c, x, y, radius.max(2), color);
    }
}

fn plasma(c: &mut Pixels, t: f32, hue: f32, dim: f32) {
    let (w, h) = (c.w as f32, c.h as f32);
    shade_all(c, |x, y, _| {
        let (u, v) = (x as f32 / h, y as f32 / h);
        let (dx, dy) = (
            u - w / h / 2.0 - 0.5 * (t * 0.4).sin(),
            v - 0.5 - 0.4 * (t * 0.53).cos(),
        );
        let s = (u * 7.0 + t).sin()
            + (v * 9.0 - t * 1.3).sin()
            + ((u + v) * 5.0 + t * 0.7).sin()
            + ((dx * dx + dy * dy).sqrt() * 14.0 - t * 2.0).sin();
        hsv(hue + s * 0.07, 0.8, (0.55 + s * 0.12) * dim)
    });
}

/// A flight down a twisting, tiled tube.
fn tunnel(c: &mut Pixels, t: f32, kick: f32) {
    let (w, h) = (c.w as f32, c.h as f32);
    // The far end wanders about.
    let (cx, cy) = (
        w / 2.0 + (t * 0.7).sin() * w * 0.16,
        h * 0.42 + (t * 0.9).cos() * h * 0.14,
    );
    shade_all(c, |x, y, _| {
        let (dx, dy) = (x as f32 - cx, y as f32 - cy);
        let r = (dx * dx + dy * dy).sqrt().max(1.0);
        let depth = 1500.0 / r + t * 7.0;
        let around = dy.atan2(dx) / TAU * 16.0 + (depth * 0.12 + t * 0.5).sin() * 2.0 + t;
        let tile = (depth.floor() as i32 + around.floor() as i32) & 1;
        // Bevelled tiles.
        let edge = (depth.fract() - 0.5)
            .abs()
            .max((around.fract() - 0.5).abs());
        let hue = 0.55 + t * 0.04 + (depth * 0.03).floor() * 0.11;
        let color = if tile == 0 {
            hsv(hue, 0.75, 0.95)
        } else {
            hsv(hue + 0.45, 0.6, 0.45)
        };
        let color = if edge > 0.42 {
            mix(color, 0xffffff, 0.35 + kick * 0.4)
        } else {
            color
        };
        mix(0x05060c, color, (r / (h * 0.55)).min(1.0))
    });
}

/// A switch and a PC joined by cables, with packets travelling between them.
fn network(c: &mut Pixels, t: f32, kick: f32) {
    let camera = Camera {
        yaw: (t * 0.35).sin() * 0.7,
        pitch: -0.42,
        pivot: v3(0.0, 0.0, 0.0),
        dist: 9.0,
        focal: c.h as f32 * 1.6,
        cx: c.w as f32 / 2.0,
        cy: c.h as f32 * 0.37,
    };
    let project = |x: f32, y: f32, z: f32| camera.project(camera.view(v3(x, y, z)));
    for k in -8..=8 {
        let x = k as f32 * 0.7;
        line(c, project(x, -1.4, -2.4), project(x, -1.4, 3.0), 0x2a4a80);
    }
    for k in 0..9 {
        let z = -2.4 + k as f32 * 0.675;
        line(c, project(-5.6, -1.4, z), project(5.6, -1.4, z), 0x2a4a80);
    }
    let here = Xf::at(v3(0.0, 0.0, 0.0));
    let mut scene = Scene::new(camera);
    // The switch and its ports.
    scene.cuboid(v3(-1.7, -0.9, 0.0), v3(2.8, 0.55, 1.3), 0x3a6ea8, &here);
    scene.bias = 1.0;
    for port in 0..8 {
        let on = noise(port + (t * 6.0) as u32 * 17) > 0.4 - kick * 0.4;
        let x = -2.85 + port as f32 * 0.33;
        scene.cuboid(v3(x, -0.92, -0.67), v3(0.2, 0.18, 0.04), 0x101820, &here);
        let led = if on { 0x40ff70 } else { 0x14502a };
        scene.cuboid(v3(x, -0.72, -0.67), v3(0.1, 0.07, 0.04), led, &here);
    }
    scene.bias = 0.0;
    // The PC: screen, stand and base.
    scene.cuboid(v3(2.4, -0.1, 0.2), v3(1.7, 1.1, 0.12), 0xd8d0c0, &here);
    scene.cuboid(v3(2.4, -0.82, 0.2), v3(0.18, 0.4, 0.12), 0x888070, &here);
    scene.cuboid(v3(2.4, -1.08, 0.2), v3(0.9, 0.12, 0.6), 0x888070, &here);
    scene.bias = 1.0;
    scene.cuboid(v3(2.4, -0.1, 0.12), v3(1.5, 0.92, 0.03), 0x103040, &here);
    scene.bias = 0.0;
    scene.paint(c);
    // The cable sags between the two; packets ride it both ways.
    let cable = |u: f32| {
        let x = -0.3 + u * 2.4;
        let y = -0.95 - (u * std::f32::consts::PI).sin() * 0.35;
        project(x, y, -0.1 - (u * std::f32::consts::PI).sin() * 0.5)
    };
    for i in 0..32 {
        let (a, b) = (cable(i as f32 / 32.0), cable((i + 1) as f32 / 32.0));
        line(c, a, b, 0xe8b923);
        line(c, (a.0, a.1 + 1), (b.0, b.1 + 1), 0x907010);
    }
    for i in 0..5 {
        let u = (t * 0.45 + i as f32 / 5.0).fract();
        let (u, color) = if i % 2 == 0 {
            (u, 0x40d0ff)
        } else {
            (1.0 - u, 0xff6090)
        };
        let (x, y) = cable(u);
        ball(c, x, y, 6, color);
    }
    // Announcements ripple out of the switch.
    let (sx, sy) = project(-1.7, -0.4, 0.0);
    for i in 0..3 {
        let u = (t * 0.5 + i as f32 / 3.0).fract();
        let radius = u * c.h as f32 * 0.45;
        for step in 0..180 {
            let a = std::f32::consts::PI * (1.0 + step as f32 / 180.0);
            let (x, y) = (
                sx + (a.cos() * radius) as i32,
                sy + (a.sin() * radius) as i32,
            );
            add(c, x, y, 0x60ff90, 1.0 - u);
            add(c, x, y + 1, 0x60ff90, (1.0 - u) * 0.5);
        }
    }
}

/// The classic fire: heat rises from a random bottom row and cools.
#[derive(Default)]
struct Fire {
    w: usize,
    heat: Vec<u8>,
    frame: u32,
    last: f32,
}

impl Fire {
    const H: usize = HEIGHT as usize / 3 + 2;

    fn step(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        let (w, h) = (self.w, Self::H);
        for x in 0..w {
            let n = noise(self.frame.wrapping_mul(977).wrapping_add(x as u32 / 2));
            self.heat[(h - 1) * w + x] = if n > 0.45 { 255 } else { 40 };
        }
        for y in 0..h - 1 {
            for x in 0..w {
                let below = (y + 1) * w;
                let two = (y + 2).min(h - 1) * w;
                let sum = u32::from(self.heat[below + (x + w - 1) % w])
                    + u32::from(self.heat[below + x])
                    + u32::from(self.heat[below + (x + 1) % w])
                    + u32::from(self.heat[two + x]);
                self.heat[y * w + x] = ((sum * 64) / 261) as u8;
            }
        }
    }

    fn draw(&mut self, c: &mut Pixels, t: f32) {
        let w = (c.w as usize).div_ceil(3);
        if self.w != w {
            self.w = w;
            self.heat = vec![0; w * Self::H];
            self.last = 0.0;
            for _ in 0..Self::H {
                self.step();
            }
        }
        if t - self.last > 1.0 / 40.0 || t < self.last {
            self.last = t;
            self.step();
        }
        let heat = &self.heat;
        shade_all(c, |x, y, _| {
            let v = f32::from(heat[(y as usize / 3) * w + x as usize / 3]) / 255.0;
            let v = (v * 1.5).min(1.0);
            let r = (v * 3.0).min(1.0);
            let g = (v * 3.0 - 1.0).clamp(0.0, 1.0);
            let b = (v * 3.0 - 2.0).clamp(0.0, 1.0);
            ((r * 235.0) as u32) << 16 | ((g * 215.0) as u32) << 8 | (b * 200.0 + 12.0) as u32
        });
        // Embers.
        for i in 0..90 {
            let life = (noise(i) + t * (0.12 + noise(i + 100) * 0.2)).fract();
            let x = noise(i + 200) * c.w as f32 + (t * 2.0 + i as f32).sin() * 12.0;
            let y = c.h as f32 * (1.0 - life);
            add(c, x as i32, y as i32, 0xffd060, 1.0 - life);
            add(c, x as i32 + 1, y as i32, 0xff8020, 1.0 - life);
        }
    }
}

/// How loud `window` is around `frequency` (Goertzel).
fn band(window: &[i16], frequency: f32, rate: f32) -> f32 {
    let k = 2.0 * (TAU * frequency / rate).cos();
    let (mut s1, mut s2) = (0.0f32, 0.0f32);
    for &x in window {
        let s = f32::from(x) / 32768.0 + k * s1 - s2;
        s2 = s1;
        s1 = s;
    }
    (s1 * s1 + s2 * s2 - k * s1 * s2).max(0.0).sqrt() / window.len().max(1) as f32
}

/// The music made visible: spectrum bars, oscilloscope and a rippling floor.
fn sound(c: &mut Pixels, t: f32, pcm: &[i16], rate: u32) {
    sky(c, 0x05060c, 0x180828);
    let window = scope::window_at(pcm, rate, t, 1024);
    scope::waveform_floor(
        c,
        &window,
        t,
        c.h * 2 / 5,
        20,
        0.55 + (t * 0.03).sin() * 0.2,
    );
    scope::scope(c, pcm, rate, t, c.w / 8, 24, c.w * 3 / 4, 90, 0.38);
    let bars = 40;
    let step = c.w / bars;
    for i in 0..bars {
        let frequency = 60.0 * 2f32.powf(i as f32 / 6.2);
        let level = (band(&window, frequency, rate as f32) * 14.0)
            .min(1.0)
            .sqrt();
        let height = (level * c.h as f32 * 0.28) as i32 + 2;
        let base = c.h * 11 / 20;
        for y in (0..height).step_by(6) {
            let color = hsv(0.35 - y as f32 / c.h as f32 * 0.8, 0.85, 1.0);
            c.fill_rect(i * step + 2, base - y - 5, step - 4, 4, color);
            // Its reflection.
            for dy in 0..4 {
                for dx in 2..step - 2 {
                    add(c, i * step + dx, base + y + dy + 4, color, 0.22);
                }
            }
        }
    }
}

/// A landscape flown over, drawn column by column from near to far.
#[derive(Default)]
struct Terrain {
    heights: Vec<u8>,
}

impl Terrain {
    const SIZE: usize = 256;

    fn build() -> Vec<u8> {
        let value = |x: f32, y: f32, cells: u32| {
            let (fx, fy) = (x * cells as f32, y * cells as f32);
            let (ix, iy) = (fx as u32, fy as u32);
            let (u, v) = (fx.fract(), fy.fract());
            let (u, v) = (u * u * (3.0 - 2.0 * u), v * v * (3.0 - 2.0 * v));
            let at = |x: u32, y: u32| noise((y % cells) * 517 + (x % cells) + cells * 7919);
            let top = at(ix, iy) * (1.0 - u) + at(ix + 1, iy) * u;
            let bottom = at(ix, iy + 1) * (1.0 - u) + at(ix + 1, iy + 1) * u;
            top * (1.0 - v) + bottom * v
        };
        let mut out = Vec::with_capacity(Self::SIZE * Self::SIZE);
        for y in 0..Self::SIZE {
            for x in 0..Self::SIZE {
                let (x, y) = (x as f32 / Self::SIZE as f32, y as f32 / Self::SIZE as f32);
                let h = value(x, y, 4) * 0.6 + value(x, y, 12) * 0.28 + value(x, y, 40) * 0.12;
                out.push((h * 255.0) as u8);
            }
        }
        out
    }

    fn draw(&mut self, c: &mut Pixels, t: f32) {
        if self.heights.is_empty() {
            self.heights = Self::build();
        }
        let horizon = c.h as f32 * 0.38;
        sky(c, 0x120a30, 0xd05070);
        // A striped setting sun.
        let (sx, sy, r) = (c.w / 2, horizon as i32 - 10, c.h / 6);
        for dy in -r..=r {
            if dy > 0 && (dy + (t * 12.0) as i32) % 9 < 3 {
                continue;
            }
            let half = ((r * r - dy * dy) as f32).sqrt() as i32;
            let color = mix(0xfff0a0, 0xff3080, (dy + r) as f32 / (2 * r) as f32);
            c.fill_rect(sx - half, sy + dy, half * 2, 1, color);
        }
        let size = Self::SIZE as i32;
        let heights = &self.heights;
        let height_at = |x: f32, y: f32| {
            let i = (y as i32).rem_euclid(size) * size + (x as i32).rem_euclid(size);
            f32::from(heights[i as usize]).max(105.0)
        };
        let (cam_x, cam_y) = (128.0 + (t * 0.21).sin() * 60.0, t * 28.0);
        let heading = (t * 0.13).sin() * 0.45;
        let width = c.w;
        for column in (0..width).step_by(2) {
            let a = heading + (column as f32 / width as f32 - 0.5) * 1.25;
            let (dx, dy) = (a.sin(), a.cos());
            let mut lowest = c.h;
            let mut z = 4.0f32;
            while z < 260.0 && lowest > 0 {
                let (x, y) = (cam_x + dx * z, cam_y + dy * z);
                let h = height_at(x, y);
                let top = (horizon + (205.0 - h) / z * c.h as f32 * 0.35) as i32;
                if top < lowest {
                    let base = if h <= 105.0 {
                        mix(
                            0x103a80,
                            0x40a0d0,
                            noise((x as u32 * 31) ^ (t * 4.0) as u32) * 0.4,
                        )
                    } else if h < 150.0 {
                        0x208050
                    } else if h < 185.0 {
                        0x806040
                    } else {
                        0xf0f0ff
                    };
                    let slope = (h - height_at(x + 2.0, y + 2.0)) / 28.0;
                    let lit = shade(base, (0.85 + slope).clamp(0.45, 1.35));
                    let color = mix(lit, 0xb04870, (z / 260.0).powf(1.5));
                    c.fill_rect(column, top.max(0), 2, lowest - top.max(0), color);
                    lowest = top.max(0);
                }
                z += 1.0 + z * 0.012;
            }
        }
    }
}

fn hypercube(c: &mut Pixels, t: f32, kick: f32) {
    sky(c, 0x04040c, 0x101030);
    stars(c, t, 320, 0.12);
    let (cx, cy) = (c.w / 2, c.h * 2 / 5);
    let size = c.h as f32 * (0.9 + kick * 0.08);
    tesseract::tesseract(c, t * 0.8, cx, cy, size, 0.55 + t * 0.02);
    tesseract::tesseract(c, -t * 1.3, cx, cy, size * 0.45, 0.05 + t * 0.02);
}

/// A turning globe of dots, with messages flying along arcs.
fn globe(c: &mut Pixels, t: f32) {
    sky(c, 0x02030a, 0x081428);
    stars(c, t, 220, 0.03);
    let (cx, cy, r) = (c.w as f32 / 2.0, c.h as f32 * 0.42, c.h as f32 * 0.31);
    let turn = |lat: f32, lon: f32| {
        v3(lat.cos() * lon.sin(), lat.sin(), lat.cos() * lon.cos())
            .rot_y(t * 0.35)
            .rot_x(-0.35)
    };
    let project = |p: zerostack_cardputer3d::V3| ((cx + p.x * r) as i32, (cy - p.y * r) as i32);
    for ring in 1..18 {
        let lat = (ring as f32 / 18.0 - 0.5) * std::f32::consts::PI;
        let dots = (lat.cos() * 72.0) as i32;
        for i in 0..dots {
            let p = turn(lat, i as f32 / dots as f32 * TAU);
            let (x, y) = project(p);
            // The front of the globe is the side with negative depth.
            let near = p.z < 0.0;
            let color = if near { 0x60d0ff } else { 0x18365c };
            c.fill_rect(
                x,
                y,
                if near { 2 } else { 1 },
                if near { 2 } else { 1 },
                color,
            );
        }
    }
    for arc in 0..7u32 {
        let place = |k: u32| {
            turn(
                (noise(arc * 4 + k) - 0.5) * 2.2,
                noise(arc * 4 + k + 1) * TAU,
            )
        };
        let (a, b) = (place(0), place(2));
        let point = |u: f32| {
            let along = a.scale(1.0 - u).add(b.scale(u)).norm();
            along.scale(1.0 + (u * std::f32::consts::PI).sin() * 0.35)
        };
        let color = hsv(arc as f32 / 7.0, 0.6, 1.0);
        let head = (t * 0.4 + noise(arc + 50)).fract();
        for i in 0..40 {
            let u = i as f32 / 40.0;
            if point(u).z > 0.35 {
                continue;
            }
            let tail = (head - u).rem_euclid(1.0);
            let light = (1.0 - tail * 2.5).max(0.2);
            line(
                c,
                project(point(u)),
                project(point(u + 0.025)),
                shade(color, light),
            );
        }
        if point(head).z <= 0.35 {
            let (x, y) = project(point(head));
            ball(c, x, y, 4, color);
        }
    }
}

/// A Menger sponge, ray-marched: the more steps a ray needs, the more it glows.
fn fractal(c: &mut Pixels, t: f32, kick: f32) {
    const CELL: i32 = 2;
    const STEPS: u32 = 30;
    let (radius, height) = keypoint(t);
    let a = t * 0.3;
    // Far enough to see the shape of the whole cube.
    let radius = radius + 0.9;
    let eye = v3(a.cos() * radius, height, a.sin() * radius);
    let forward = eye.scale(-1.0).norm();
    let right = v3(0.0, 1.0, 0.0).cross(forward).norm();
    let up = forward.cross(right);
    let (cols, rows) = (c.w / CELL + 1, c.h / CELL + 1);
    let mut small = Pixels::new(cols, rows, 0);
    let (w, h) = (c.w as f32, c.h as f32);
    shade_all(&mut small, |gx, gy, _| {
        let u = ((gx * CELL) as f32 - w / 2.0) / (h * 1.1);
        let v = -((gy * CELL) as f32 - h / 2.0) / (h * 1.1);
        let ray = forward.add(right.scale(u)).add(up.scale(v)).norm();
        let (mut travelled, mut steps) = (0.0f32, 0);
        while steps < STEPS && travelled < 9.0 {
            let d = sponge(eye.add(ray.scale(travelled)));
            if d < 0.0025 * travelled.max(1.0) {
                let n = steps as f32 / STEPS as f32;
                let light = (0.25 + 0.75 * n.powf(0.6)) * (1.0 - travelled / 12.0).max(0.25);
                let at = eye.add(ray.scale(travelled));
                let hue = t * 0.05 + (at.x + at.y + at.z) * 0.16 + n * 0.5;
                return hsv(hue, 0.75, light + kick * 0.1);
            }
            travelled += d;
            steps += 1;
        }
        0x05060c
    });
    shade_all(c, |x, y, _| small.get(x / CELL, y / CELL).unwrap_or(0));
}

/// A turning checkerboard behind glowing blobs that melt into each other.
fn blobs(c: &mut Pixels, t: f32) {
    let (w, h) = (c.w as f32, c.h as f32);
    let (sin, cos) = (t * 0.4).sin_cos();
    let zoom = 1.4 + (t * 0.7).sin();
    let centres: [(f32, f32); 5] = std::array::from_fn(|i| {
        let k = i as f32;
        (
            w / 2.0 + (t * (0.7 + k * 0.13) + k * 2.0).sin() * w * 0.33,
            h / 2.0 + (t * (0.9 + k * 0.11) + k).cos() * h * 0.33,
        )
    });
    shade_all(c, |x, y, _| {
        let (px, py) = (x as f32 - w / 2.0, y as f32 - h / 2.0);
        let u = ((px * cos - py * sin) * zoom + t * 60.0) as i32;
        let v = ((px * sin + py * cos) * zoom) as i32;
        let checker = ((u >> 5) ^ (v >> 5)) & 1;
        let ground = if checker == 0 { 0x180830 } else { 0x301058 };
        let mut field = 0.0;
        for (cx, cy) in centres {
            let (dx, dy) = (x as f32 - cx, y as f32 - cy);
            field += 1400.0 / (dx * dx + dy * dy + 1.0);
        }
        if field > 1.0 {
            mix(
                hsv(0.55 + field * 0.08 + t * 0.05, 0.75, 0.9),
                0xffffff,
                (field - 1.7).clamp(0.0, 0.8),
            )
        } else {
            mix(ground, hsv(0.55 + t * 0.05, 0.8, 0.8), field * field * 0.7)
        }
    });
}

/// A ribbon of twisting bars, for the closing page.
fn ribbon(c: &mut Pixels, t: f32) {
    let mut strip = Pixels::new(256, 40, 0);
    for i in 0..16 {
        strip.fill_rect(i * 16, 4, 11, 32, hsv(i as f32 / 16.0, 0.7, 1.0));
    }
    twist::twist_scroller(c, &strip, 0, c.h * 9 / 20, c.w, t * 90.0, t, 0.018, 2.0);
}

#[derive(Default)]
pub struct Effects {
    fire: Fire,
    terrain: Terrain,
}

impl Effects {
    /// Paints `effect` at time `t`; `kick` is 1 on the beat and dies away.
    pub fn draw(
        &mut self,
        c: &mut Pixels,
        effect: Effect,
        t: f32,
        kick: f32,
        pcm: &[i16],
        rate: u32,
    ) {
        match effect {
            Effect::Welcome => {
                sky(c, 0x04040e, 0x14082a);
                stars(c, t, 700, 0.22);
                copper(c, t, c.h / 2, c.h / 2, 7);
                let (cx, cy) = (c.w as f32 / 2.0, c.h as f32 * 0.4);
                ball_torus(c, t, cx, cy, c.h as f32 * 0.3, kick);
            }
            Effect::Switch => {
                plasma(c, t, 0.62, 0.42);
                network(c, t, kick);
            }
            Effect::Tunnel => tunnel(c, t, kick),
            Effect::Fire => self.fire.draw(c, t),
            Effect::Sound => sound(c, t, pcm, rate),
            Effect::Terrain => self.terrain.draw(c, t),
            Effect::Hypercube => hypercube(c, t, kick),
            Effect::Globe => globe(c, t),
            Effect::Fractal => fractal(c, t, kick),
            Effect::Rings => rings::rings(c, t, 0.08 + t * 0.02, kick, 3),
            Effect::Beacon => beacon(c, t, kick),
            Effect::Credits => {
                blobs(c, t);
                copper(c, t, 0, c.h / 4, 4);
                ribbon(c, t);
            }
        }
    }
}

/// Reveals `new` over `old`; `p` goes from 0 to 1 and `style` picks how.
pub fn transition(new: &mut Pixels, old: &Pixels, p: f32, style: usize) {
    if (new.w, new.h) != (old.w, old.h) {
        return;
    }
    let (w, h) = (new.w as f32, new.h as f32);
    let columns = (new.w / 16 + 1) as f32;
    shade_all(new, |x, y, fresh| {
        let shown = match style % 4 {
            // Blocks dissolve.
            0 => noise((x / 16) as u32 * 131 + (y / 16) as u32) < p,
            // Columns drop one after the other.
            1 => (y as f32) < h * (p * 1.6 - (x / 16) as f32 / columns * 0.6),
            // A circle opens.
            2 => {
                let (dx, dy) = (x as f32 - w / 2.0, y as f32 - h / 2.0);
                (dx * dx + dy * dy).sqrt() < p * (w * w + h * h).sqrt() / 2.0
            }
            // Venetian blinds.
            _ => ((y % 24) as f32) < p * 24.0,
        };
        if shown {
            fresh
        } else {
            old.get(x, y).unwrap_or(0)
        }
    });
}

/// Scanlines and darker corners, like an old tube.
pub fn finish(c: &mut Pixels, kick: f32) {
    let (w, h) = (c.w as f32, c.h as f32);
    shade_all(c, |x, y, p| {
        let (dx, dy) = (x as f32 / w - 0.5, y as f32 / h - 0.5);
        let vignette = 1.0 - (dx * dx + dy * dy) * 0.7;
        let scan = if y % 3 == 2 { 0.72 } else { 1.0 };
        shade(p, vignette * scan * (1.0 + kick * 0.06))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "prints the cost of a frame"]
    fn timing() {
        let pcm = vec![1000i16; 22050];
        let mut effects = Effects::default();
        for effect in ALL {
            let mut c = Pixels::new(640, HEIGHT, 0);
            let start = std::time::Instant::now();
            for i in 0..30 {
                effects.draw(&mut c, effect, 1.0 + i as f32 * 0.1, 0.5, &pcm, 22050);
                finish(&mut c, 0.5);
            }
            println!("{effect:?}: {:?}", start.elapsed() / 30);
        }
    }

    const ALL: [Effect; 12] = [
        Effect::Welcome,
        Effect::Switch,
        Effect::Tunnel,
        Effect::Fire,
        Effect::Sound,
        Effect::Terrain,
        Effect::Hypercube,
        Effect::Globe,
        Effect::Fractal,
        Effect::Rings,
        Effect::Beacon,
        Effect::Credits,
    ];

    #[test]
    fn every_effect_draws_and_moves_at_any_window_shape() {
        let pcm: Vec<i16> = (0..22050).map(|i| ((i % 100) * 300) as i16).collect();
        let mut effects = Effects::default();
        for width in [360, 640, 901] {
            for effect in ALL {
                let mut a = Pixels::new(width, HEIGHT, 0);
                let mut b = Pixels::new(width, HEIGHT, 0);
                effects.draw(&mut a, effect, 2.0, 0.0, &pcm, 22050);
                effects.draw(&mut b, effect, 3.1, 1.0, &pcm, 22050);
                assert!(a.px.iter().any(|p| *p != 0), "{effect:?} is blank");
                assert_ne!(a.px, b.px, "{effect:?} does not move");
            }
        }
    }

    #[test]
    fn a_transition_goes_from_the_old_picture_to_the_new_one() {
        let old = Pixels::new(160, 90, 0x111111);
        for style in 0..4 {
            let mut start = Pixels::new(160, 90, 0xeeeeee);
            transition(&mut start, &old, 0.0, style);
            assert_eq!(start.px, old.px, "style {style} starts on the old one");
            let mut end = Pixels::new(160, 90, 0xeeeeee);
            transition(&mut end, &old, 1.01, style);
            assert!(end.px.iter().all(|p| *p == 0xeeeeee), "style {style}");
        }
    }
}
