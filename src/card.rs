//! Branded share card rendering (PNG), file saving and clipboard copy.

use crate::brand;
use crate::i18n::{tr, tr_known, trf};
use crate::model::Record;
use crate::platform::{Adapter, format_speed, subnet_mask};
use crate::retro;
use ab_glyph::{Font, FontRef, PxScale, ScaleFont, point};
use image::{Rgba, RgbaImage};
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};

pub const WIDTH: u32 = 1200;
pub const HEIGHT: u32 = 675;

const fn rgba(c: [u8; 3]) -> Rgba<u8> {
    Rgba([c[0], c[1], c[2], 255])
}

const BACKGROUND: Rgba<u8> = rgba(retro::NIGHT);
const PANEL: Rgba<u8> = rgba(retro::SLATE);
const CRIMSON: Rgba<u8> = rgba(retro::CRIMSON);
const GOLD: Rgba<u8> = rgba(retro::GOLD);
const TEXT: Rgba<u8> = rgba(retro::CREAM);
const MUTED: Rgba<u8> = rgba(retro::GREY);
/// A lighter red that stays readable as small text on the dark background.
const CRIMSON_TEXT: Rgba<u8> = rgba(retro::RED);

#[derive(Debug, Clone, Copy)]
enum Face {
    Title,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vendor {
    pub name: &'static str,
    pub initials: &'static str,
}

/// Guesses the vendor from advertised text. Badges are initials only; no vendor
/// logos are reproduced.
pub fn vendor(record: &Record) -> Vendor {
    let n = &record.neighbor;
    let haystack = [&n.platform, &n.system_description, &n.system_name]
        .into_iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    const KNOWN: [(&str, &str, &str); 12] = [
        ("meraki", "Cisco Meraki", "CM"),
        ("cisco", "Cisco", "CS"),
        ("aruba", "Aruba", "AR"),
        ("juniper", "Juniper", "JN"),
        ("junos", "Juniper", "JN"),
        ("arista", "Arista", "AN"),
        ("ubiquiti", "Ubiquiti", "UI"),
        ("unifi", "Ubiquiti", "UI"),
        ("mikrotik", "MikroTik", "MT"),
        ("huawei", "Huawei", "HW"),
        ("fortinet", "Fortinet", "FN"),
        ("extremexos", "Extreme", "EX"),
    ];
    KNOWN
        .iter()
        .find(|(needle, ..)| haystack.contains(needle))
        .map(|&(_, name, initials)| Vendor { name, initials })
        .unwrap_or(Vendor {
            name: "Network device",
            initials: "NW",
        })
}

struct Canvas {
    image: RgbaImage,
    title: FontRef<'static>,
    body: FontRef<'static>,
    /// Covers characters the pixel fonts do not have.
    fallback: FontRef<'static>,
}

impl Canvas {
    fn new() -> io::Result<Self> {
        let load = |data: &'static [u8]| {
            FontRef::try_from_slice(data).map_err(|e| io::Error::other(e.to_string()))
        };
        Ok(Canvas {
            image: RgbaImage::from_pixel(WIDTH, HEIGHT, BACKGROUND),
            title: load(retro::TITLE_FONT)?,
            body: load(retro::BODY_FONT)?,
            fallback: load(epaint_default_fonts::UBUNTU_LIGHT)?,
        })
    }

    /// Filled rectangle.
    fn rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: Rgba<u8>) {
        for py in y..(y + h).min(self.image.height()) {
            for px in x..(x + w).min(self.image.width()) {
                self.image.put_pixel(px, py, color);
            }
        }
    }

    /// A panel with a thick border and notched corners.
    fn frame(&mut self, x: u32, y: u32, w: u32, h: u32, border: Rgba<u8>) {
        const B: u32 = 6;
        self.rect(x + B, y, w - 2 * B, h, border);
        self.rect(x, y + B, w, h - 2 * B, border);
        self.rect(x + B, y + B, w - 2 * B, h - 2 * B, PANEL);
    }

    fn sprite(&mut self, x: u32, y: u32, rows: &[&str], size: u32, color: Rgba<u8>) {
        for (px, py) in retro::pixels(rows) {
            self.rect(
                x + px as u32 * size,
                y + py as u32 * size,
                size,
                size,
                color,
            );
        }
    }

    fn font_for(&self, face: Face, c: char) -> FontRef<'static> {
        let font = match face {
            Face::Title => &self.title,
            Face::Body => &self.body,
        };
        if font.glyph_id(c).0 == 0 {
            self.fallback.clone()
        } else {
            font.clone()
        }
    }

    fn advance(&self, face: Face, c: char, size: f32) -> f32 {
        let font = self.font_for(face, c);
        let scaled = font.as_scaled(PxScale::from(size));
        scaled.h_advance(scaled.glyph_id(c))
    }

    fn width_of(&self, face: Face, text: &str, size: f32) -> f32 {
        text.chars().map(|c| self.advance(face, c, size)).sum()
    }

    /// Shortens `text` with an ellipsis until it fits.
    fn fit(&self, face: Face, text: &str, size: f32, max_width: f32) -> String {
        let single = text.replace('\n', " ");
        if self.width_of(face, &single, size) <= max_width {
            return single;
        }
        let mut chars: Vec<char> = single.chars().collect();
        while chars.pop().is_some() {
            let candidate = format!("{}…", chars.iter().collect::<String>());
            if self.width_of(face, &candidate, size) <= max_width {
                return candidate;
            }
        }
        String::new()
    }

    /// Draws one line with its top at `y`.
    #[allow(clippy::too_many_arguments)]
    fn text(
        &mut self,
        face: Face,
        text: &str,
        x: f32,
        y: f32,
        size: f32,
        max_width: f32,
        color: Rgba<u8>,
    ) {
        let line = self.fit(face, text, size, max_width);
        let mut caret = x;
        for c in line.chars() {
            let font = self.font_for(face, c);
            let scaled = font.as_scaled(PxScale::from(size));
            let id = scaled.glyph_id(c);
            let glyph = id.with_scale_and_position(size, point(caret, y + scaled.ascent()));
            caret += scaled.h_advance(id);
            if let Some(outline) = font.outline_glyph(glyph) {
                let bounds = outline.px_bounds();
                outline.draw(|gx, gy, coverage| {
                    self.blend(
                        bounds.min.x as i32 + gx as i32,
                        bounds.min.y as i32 + gy as i32,
                        color,
                        coverage,
                    );
                });
            }
        }
    }

    fn blend(&mut self, x: i32, y: i32, color: Rgba<u8>, coverage: f32) {
        if x < 0 || y < 0 || x >= self.image.width() as i32 || y >= self.image.height() as i32 {
            return;
        }
        let pixel = self.image.get_pixel_mut(x as u32, y as u32);
        let a = coverage.clamp(0.0, 1.0);
        for i in 0..3 {
            pixel[i] = (f32::from(pixel[i]) * (1.0 - a) + f32::from(color[i]) * a).round() as u8;
        }
    }
}

/// Local connection details printed on the card.
pub struct Local {
    /// MAC and link rate.
    pub link: String,
    /// IPv4, mask and gateway.
    pub ip: String,
}

impl From<&Adapter> for Local {
    fn from(a: &Adapter) -> Self {
        let ipv4 = a
            .ipv4
            .first()
            .map(|v| format!("{} / {}", v.ip, subnet_mask(v.prefix)))
            .unwrap_or_else(|| tr("no IPv4").to_owned());
        let gateway = a
            .gateways
            .first()
            .map(|g| format!("  •  {} {g}", tr("gateway")))
            .unwrap_or_default();
        Local {
            link: format!("{}  •  {}", a.mac, format_speed(a.link_speed_bps)),
            ip: format!("{ipv4}{gateway}"),
        }
    }
}

pub fn render(record: &Record, local: Option<&Local>) -> io::Result<RgbaImage> {
    use Face::{Body, Title};
    let mut c = Canvas::new()?;
    let n = &record.neighbor;
    let vendor = vendor(record);

    c.rect(0, 0, WIDTH, 12, CRIMSON);
    c.rect(0, 12, WIDTH, 6, GOLD);
    c.sprite(64, 50, &retro::PLUG, 7, CRIMSON);
    let product = brand::APP_NAME.to_uppercase();
    c.text(Title, &product, 140.0, 56.0, 24.0, 700.0, GOLD);
    let caption = trf("{} neighbor discovery", &[&n.protocol.label()]);
    c.text(Body, &caption, 140.0, 86.0, 30.0, 700.0, MUTED);

    // Vendor badge, top right.
    c.frame(1040, 40, 96, 96, GOLD);
    let initials_width = c.width_of(Title, vendor.initials, 32.0);
    c.text(
        Title,
        vendor.initials,
        1088.0 - initials_width / 2.0,
        72.0,
        32.0,
        90.0,
        GOLD,
    );
    let vendor_name = tr_known(vendor.name);
    let name_width = c.width_of(Body, &vendor_name, 26.0);
    c.text(
        Body,
        &vendor_name,
        1136.0 - name_width,
        144.0,
        26.0,
        300.0,
        MUTED,
    );

    c.text(Title, tr("SWITCH"), 64.0, 146.0, 16.0, 400.0, CRIMSON_TEXT);
    c.text(Title, n.display_name(), 64.0, 180.0, 36.0, 900.0, TEXT);

    let vlan = n
        .native_vlan
        .map(|v| v.to_string())
        .unwrap_or_else(|| tr("Not advertised").to_owned());
    let platform = n
        .platform_summary()
        .unwrap_or(tr("Not advertised"))
        .to_owned();
    let management = if n.management_ips.is_empty() {
        tr("Not advertised").to_owned()
    } else {
        n.management_ip_text()
    };
    let fields = [
        (tr("PORT"), n.port_id.clone()),
        (tr("NATIVE VLAN"), vlan),
        (tr("PLATFORM"), platform),
        (tr("MANAGEMENT IP"), management),
        (
            tr("VTP DOMAIN"),
            n.vtp_domain
                .clone()
                .unwrap_or_else(|| tr("Not advertised").to_owned()),
        ),
        (tr("PROTOCOL"), n.protocol.label().to_owned()),
    ];
    for (i, (label, value)) in fields.iter().enumerate() {
        let (col, row) = ((i % 2) as u32, (i / 2) as u32);
        let (x, y) = (64 + col * 548, 248 + row * 104);
        c.frame(x, y, 524, 92, CRIMSON);
        c.text(
            Title,
            label,
            x as f32 + 24.0,
            y as f32 + 18.0,
            14.0,
            480.0,
            GOLD,
        );
        let value = if value.is_empty() {
            tr("Not advertised")
        } else {
            value
        };
        c.text(
            Body,
            value,
            x as f32 + 24.0,
            y as f32 + 40.0,
            42.0,
            480.0,
            TEXT,
        );
    }

    c.rect(64, 560, 1072, 4, CRIMSON);
    let link = local.map_or(record.adapter_mac.as_str(), |l| &l.link);
    let this_pc = trf("This PC: {}  •  {}", &[&record.adapter_name, &link]);
    c.text(Body, &this_pc, 64.0, 570.0, 28.0, 1072.0, TEXT);
    if let Some(l) = local {
        c.text(Body, &l.ip, 64.0, 600.0, 28.0, 1072.0, TEXT);
    }
    let mut footer = trf("Captured {}", &[&record.local_time_with_offset()]);
    if record.simulated {
        footer.push_str("  •  ");
        footer.push_str(tr("SIMULATED SAMPLE DATA"));
    }
    c.text(Body, &footer, 64.0, 638.0, 24.0, 1072.0, MUTED);
    Ok(c.image)
}

fn file_part(text: &str) -> String {
    text.chars()
        .take(40)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Writes the card to `dir` without overwriting an existing file. The name is
/// built from sanitised parts because it includes network-supplied text.
pub fn save(image: &RgbaImage, record: &Record, dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let stem = format!(
        "NetworkToolbox_{}_{}_{}",
        file_part(record.neighbor.display_name()),
        file_part(&record.neighbor.port_id),
        record.timestamp.format("%Y%m%d-%H%M%S")
    );
    let mut png = Cursor::new(Vec::new());
    image
        .write_to(&mut png, image::ImageFormat::Png)
        .map_err(io::Error::other)?;
    for attempt in 1..1000 {
        let name = if attempt == 1 {
            format!("{stem}.png")
        } else {
            format!("{stem}_{attempt}.png")
        };
        let path = dir.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(png.get_ref())?;
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("too many cards with the same name"))
}

pub fn copy_to_clipboard(image: &RgbaImage) -> Result<(), String> {
    arboard::Clipboard::new()
        .and_then(|mut clipboard| {
            clipboard.set_image(arboard::ImageData {
                width: image.width() as usize,
                height: image.height() as usize,
                bytes: image.as_raw().into(),
            })
        })
        .map_err(|e| e.to_string())
}
