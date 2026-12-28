//! Shared artwork for the window, UI, and tray icons.

use std::sync::OnceLock;

use image::{ImageFormat, RgbaImage, imageops};

const LOGO: &[u8] = include_bytes!("../../../assets/ferrumnet-logo.png");

pub(super) fn icon(size: u32) -> Vec<u8> {
    static ARTWORK: OnceLock<RgbaImage> = OnceLock::new();
    let artwork = ARTWORK.get_or_init(load);
    // Keep a small border around the mark at all icon sizes.
    let available = size - size / 8;
    let longest = artwork.width().max(artwork.height());
    let width = (available * artwork.width() / longest).max(1);
    let height = (available * artwork.height() / longest).max(1);
    let mark = imageops::resize(artwork, width, height, imageops::FilterType::Lanczos3);
    let mut icon = RgbaImage::new(size, size);
    imageops::replace(
        &mut icon,
        &mark,
        ((size - width) / 2).into(),
        ((size - height) / 2).into(),
    );
    icon.into_raw()
}

fn load() -> RgbaImage {
    let source = image::load_from_memory_with_format(LOGO, ImageFormat::Png)
        .expect("embedded FerrumNet logo must be a valid PNG")
        .into_rgba8();
    // The README image includes extra padding. Crop it for small system icons.
    let mut left = source.width();
    let mut top = source.height();
    let mut right = 0;
    let mut bottom = 0;
    for (x, y, _) in source
        .enumerate_pixels()
        .filter(|(_, _, pixel)| pixel[3] > 16)
    {
        left = left.min(x);
        top = top.min(y);
        right = right.max(x);
        bottom = bottom.max(y);
    }
    assert!(
        left <= right && top <= bottom,
        "embedded logo must be visible"
    );
    imageops::crop_imm(&source, left, top, right - left + 1, bottom - top + 1).to_image()
}
