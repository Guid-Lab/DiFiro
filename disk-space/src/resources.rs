//! Icon and manifest of every DiFiro program. Without the manifest Windows 10
//! and 11 answer version queries as if they were Windows 8.
use std::arch::global_asm;

const _: &[u8] = include_bytes!("../../assets/DiFiro.ico");
const _: &[u8] = include_bytes!("../../assets/DiFiro.manifest");

// Resource directory: type, ID, language, data. Offsets count from the start
// of the section and the high bit marks a subdirectory. Each argument is one
// image of the icon file: ID, offset, size.
macro_rules! resources {
    ($count:literal: $($id:literal $skip:literal $size:literal,)*) => {
        global_asm!(
            ".section .rsrc$01, \"dr\"",
            ".globl DIFIRO_RESOURCES",
            "DIFIRO_RESOURCES:",
            ".long 0, 0, 0; .short 0, 3",
            ".long 3, 0x80000000 + (4f - DIFIRO_RESOURCES)",
            ".long 14, 0x80000000 + (5f - DIFIRO_RESOURCES)",
            ".long 24, 0x80000000 + (6f - DIFIRO_RESOURCES)",
            concat!("4: .long 0, 0, 0; .short 0, ", $count),
            $(concat!(".long ", $id, ", 0x80000000 + (difiro_lang", $id, " - DIFIRO_RESOURCES)"),)*
            "5: .long 0, 0, 0; .short 0, 1",
            ".long 1, 0x80000000 + (7f - DIFIRO_RESOURCES)",
            "6: .long 0, 0, 0; .short 0, 1",
            ".long 1, 0x80000000 + (8f - DIFIRO_RESOURCES)",
            $(concat!(
                "difiro_lang", $id, ": .long 0, 0, 0; .short 0, 1; ",
                ".long 1033, difiro_data", $id, " - DIFIRO_RESOURCES"
            ),)*
            "7: .long 0, 0, 0; .short 0, 1; .long 1033, 9f - DIFIRO_RESOURCES",
            "8: .long 0, 0, 0; .short 0, 1; .long 1033, 10f - DIFIRO_RESOURCES",
            $(concat!(
                "difiro_data", $id, ": .rva difiro_image", $id, "; .long ", $size, ", 0, 0"
            ),)*
            "9: .rva difiro_group",
            concat!(".long 6 + 14 * ", $count, ", 0, 0"),
            "10: .rva difiro_manifest",
            ".long difiro_manifest_end - difiro_manifest, 0, 0",
            ".section .rsrc$02, \"dr\"",
            $(concat!(
                ".p2align 3; difiro_image", $id, ": .incbin \"", env!("CARGO_MANIFEST_DIR"),
                "/../assets/DiFiro.ico\", ", $skip, ", ", $size
            ),)*
            ".p2align 3",
            concat!("difiro_group: .short 0, 1, ", $count),
            $(concat!(
                ".incbin \"", env!("CARGO_MANIFEST_DIR"),
                "/../assets/DiFiro.ico\", 6 + 16 * (", $id, " - 1), 12; .short ", $id
            ),)*
            ".p2align 3",
            concat!(
                "difiro_manifest: .incbin \"", env!("CARGO_MANIFEST_DIR"),
                "/../assets/DiFiro.manifest\""
            ),
            "difiro_manifest_end:",
            ".text",
        );
    };
}

resources! {
    15:
    1 246 240,
    2 486 271,
    3 757 285,
    4 1042 292,
    5 1334 382,
    6 1716 1840,
    7 3556 1975,
    8 5531 2461,
    9 7992 2953,
    10 10945 3364,
    11 14309 3751,
    12 18060 4060,
    13 22120 5056,
    14 27176 6693,
    15 33869 12796,
}

unsafe extern "C" {
    #[cfg_attr(target_arch = "x86", link_name = "\u{1}DIFIRO_RESOURCES")]
    static DIFIRO_RESOURCES: u8;
}

/// Keeps the section in every program that calls it.
pub fn link() {
    std::hint::black_box(&raw const DIFIRO_RESOURCES);
}
