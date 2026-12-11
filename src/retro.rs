//! The 8-bit look shared by the interface and the share cards: palette, pixel
//! fonts and original sprites. Inspired by early home consoles; no
//! manufacturer artwork or logos are used.

/// RGB triples, so both egui and the PNG renderer can use them.
pub const NIGHT: [u8; 3] = [16, 16, 24];
pub const SLATE: [u8; 3] = [32, 30, 44];
pub const CREAM: [u8; 3] = [244, 236, 216];
pub const GREY: [u8; 3] = [168, 164, 180];
pub const CRIMSON: [u8; 3] = [156, 32, 48];
pub const GOLD: [u8; 3] = [232, 185, 35];
pub const GREEN: [u8; 3] = [88, 216, 84];
pub const AMBER: [u8; 3] = [248, 152, 56];
pub const RED: [u8; 3] = [248, 100, 100];

/// SIL Open Font License; see `assets/fonts/`.
pub const TITLE_FONT: &[u8] = include_bytes!("../assets/fonts/PressStart2P-Regular.ttf");
pub const BODY_FONT: &[u8] = include_bytes!("../assets/fonts/VT323-Regular.ttf");

/// A network plug.
pub const PLUG: [&str; 8] = [
    "..####..", "..####..", "########", "#.#.#.##", "#.#.#.##", "########", "########", ".######.",
];

/// Three joined nodes.
pub const SHARE: [&str; 9] = [
    "......###",
    "......###",
    "....##...",
    "###.#....",
    "###......",
    "###.#....",
    "....##...",
    "......###",
    "......###",
];

/// RGBA pixels of the window icon: the plug on a dark tile with a gold edge.
pub fn icon(size: usize) -> Vec<u8> {
    let cell = size / 10;
    let margin = (size - cell * 8) / 2;
    let border = (size / 16).max(1);
    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let edge = x.min(y).min(size - 1 - x).min(size - 1 - y) < border;
            let lit = x >= margin
                && y >= margin
                && PLUG
                    .get((y - margin) / cell)
                    .and_then(|row| row.as_bytes().get((x - margin) / cell))
                    == Some(&b'#');
            let [r, g, b] = if lit {
                CRIMSON
            } else if edge {
                GOLD
            } else {
                NIGHT
            };
            out.extend([r, g, b, 255]);
        }
    }
    out
}

/// Coordinates of the lit pixels of a sprite.
pub fn pixels<'a>(rows: &'a [&'a str]) -> impl Iterator<Item = (usize, usize)> + 'a {
    rows.iter().enumerate().flat_map(|(y, row)| {
        row.bytes()
            .enumerate()
            .filter(|&(_, b)| b == b'#')
            .map(move |(x, _)| (x, y))
    })
}
