use anyhow::{bail, Context, Result};
use std::ffi::c_void;
use std::path::Path;
use tempfile::TempPath;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{
    BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
};

use crate::pe;
use crate::winutil;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const PRIMARY_ICON_ID: u16 = 1;
const LANGUAGE_EN_US: u16 = 0x0409;
const LANGUAGE_NEUTRAL: u16 = 0x0000;
const MAX_ICON_FRAMES: usize = 256;

#[derive(Debug)]
struct IconFrame<'a> {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    bytes: &'a [u8],
}

/// Copy an unsigned stub and replace its primary icon resources.
pub fn apply_to_stub(stub: &Path, ico: &[u8]) -> Result<TempPath> {
    let frames = parse_ico(ico)?;
    let group = group_icon(&frames);

    let temp = tempfile::Builder::new()
        .prefix(".anyinstaller-stub-")
        .suffix(".exe")
        .tempfile()
        .context("failed to create a temporary stub")?;
    std::fs::copy(stub, temp.path()).with_context(|| {
        format!(
            "failed to copy stub for icon replacement: {}",
            stub.display()
        )
    })?;
    let path = temp.into_temp_path();
    replace_resources(&path, &frames, &group)?;
    pe::validate_executable(&path, u64::MAX, "icon-patched stub")?;
    Ok(path)
}

fn parse_ico(bytes: &[u8]) -> Result<Vec<IconFrame<'_>>> {
    if bytes.len() < 6 {
        bail!("icon is shorter than the ICO header");
    }
    let reserved = u16::from_le_bytes(bytes[0..2].try_into().unwrap());
    let kind = u16::from_le_bytes(bytes[2..4].try_into().unwrap());
    let count = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    if reserved != 0 || kind != 1 || count == 0 || count > MAX_ICON_FRAMES {
        bail!("icon is not a supported ICO image");
    }
    let directory_end = 6usize
        .checked_add(count.checked_mul(16).context("icon directory overflow")?)
        .context("icon directory overflow")?;
    if directory_end > bytes.len() {
        bail!("icon directory is truncated");
    }

    let mut frames = Vec::with_capacity(count);
    for index in 0..count {
        let offset = 6 + index * 16;
        let entry = &bytes[offset..offset + 16];
        let size = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let image_offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        let end = image_offset
            .checked_add(size)
            .context("icon image offset overflow")?;
        if size == 0 || image_offset < directory_end || end > bytes.len() {
            bail!(
                "icon frame {} is truncated or overlaps the directory",
                index + 1
            );
        }
        frames.push(IconFrame {
            width: entry[0],
            height: entry[1],
            color_count: entry[2],
            reserved: entry[3],
            planes: u16::from_le_bytes(entry[4..6].try_into().unwrap()),
            bit_count: u16::from_le_bytes(entry[6..8].try_into().unwrap()),
            bytes: &bytes[image_offset..end],
        });
    }
    Ok(frames)
}

fn group_icon(frames: &[IconFrame<'_>]) -> Vec<u8> {
    let mut group = Vec::with_capacity(6 + frames.len() * 14);
    group.extend_from_slice(&0u16.to_le_bytes());
    group.extend_from_slice(&1u16.to_le_bytes());
    group.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    for (index, frame) in frames.iter().enumerate() {
        group.push(frame.width);
        group.push(frame.height);
        group.push(frame.color_count);
        group.push(frame.reserved);
        group.extend_from_slice(&frame.planes.to_le_bytes());
        group.extend_from_slice(&frame.bit_count.to_le_bytes());
        group.extend_from_slice(&(frame.bytes.len() as u32).to_le_bytes());
        group.extend_from_slice(&((index + 1) as u16).to_le_bytes());
    }
    group
}

fn replace_resources(path: &Path, frames: &[IconFrame<'_>], group: &[u8]) -> Result<()> {
    let wide = winutil::wide(path.as_os_str());
    let handle = unsafe { BeginUpdateResourceW(PCWSTR(wide.as_ptr()), false) }
        .context("failed to begin updating stub resources")?;
    let mut update = UpdateGuard {
        handle,
        finished: false,
    };

    for language in [LANGUAGE_EN_US, LANGUAGE_NEUTRAL] {
        for (index, frame) in frames.iter().enumerate() {
            let size = u32::try_from(frame.bytes.len()).context("icon frame is too large")?;
            unsafe {
                UpdateResourceW(
                    update.handle,
                    resource_name(RT_ICON),
                    resource_name((index + 1) as u16),
                    language,
                    Some(frame.bytes.as_ptr().cast::<c_void>()),
                    size,
                )
            }
            .with_context(|| format!("failed to update icon frame {}", index + 1))?;
        }
        unsafe {
            UpdateResourceW(
                update.handle,
                resource_name(RT_GROUP_ICON),
                resource_name(PRIMARY_ICON_ID),
                language,
                Some(group.as_ptr().cast::<c_void>()),
                group.len() as u32,
            )
        }
        .context("failed to update the primary icon group")?;
    }

    unsafe { EndUpdateResourceW(update.handle, false) }
        .context("failed to commit stub icon resources")?;
    update.finished = true;
    Ok(())
}

fn resource_name(id: u16) -> PCWSTR {
    PCWSTR(id as *const u16)
}

struct UpdateGuard {
    handle: HANDLE,
    finished: bool,
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        if !self.finished {
            unsafe {
                let _ = EndUpdateResourceW(self.handle, true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ico_bytes() -> Vec<u8> {
        let image = image::RgbaImage::from_pixel(16, 16, image::Rgba([1, 2, 3, 255]));
        let frame = image::codecs::ico::IcoFrame::as_png(
            image.as_raw(),
            16,
            16,
            image::ExtendedColorType::Rgba8,
        )
        .unwrap();
        let mut output = Vec::new();
        image::codecs::ico::IcoEncoder::new(&mut output)
            .encode_images(&[frame])
            .unwrap();
        output
    }

    #[test]
    fn builds_a_group_icon_directory() {
        let bytes = ico_bytes();
        let frames = parse_ico(&bytes).unwrap();
        let group = group_icon(&frames);
        assert_eq!(group.len(), 20);
        assert_eq!(&group[0..6], &[0, 0, 1, 0, 1, 0]);
        assert_eq!(group[6], 16);
        assert_eq!(group[7], 16);
        assert_eq!(&group[18..20], &1u16.to_le_bytes());
    }

    #[test]
    fn rejects_truncated_ico_images() {
        let mut bytes = ico_bytes();
        bytes.truncate(bytes.len() - 1);
        assert!(parse_ico(&bytes).is_err());
    }
}
