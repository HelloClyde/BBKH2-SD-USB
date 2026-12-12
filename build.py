"""Build the H2 V3.20 three-drive USB application."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zipfile

from elftools.elf.elffile import ELFFile
from sdk.h2_bda import find_tools, named_icons, pack_native, png_icon, write_output


ROOT = Path(__file__).resolve().parent
KERNEL_BASE = 0x80004000
DEFAULT_ZIP = os.environ.get("H2_V320_FIRMWARE") or None
DEFAULT_TOOLS = os.environ.get("H2_TOOLCHAIN") or None
V320_PROFILE = ROOT / "profiles/v320.json"
USB_TITLE = "三盘USB"
USB_BDA = f"{USB_TITLE}.bda"
USB_ICON = ROOT / "assets/three-usb-gpt.png"

# The first-reset notification call bypasses the normal endpoint setup.
FIRST_RESET_NOTICE = {4720: (0x80013C10, 0x80005048), 4750: (0x80019B80, 0x800228A4)}
EP1_PACKET_TABLE = {4720: 0x80170364, 4750: 0x801749B4}
EP1_TABLE_FROM_CONFIGURATION = 0x40
IN_CSR_INIT_LITERALS = {4720: (0x80012318, 0x800123B0), 4750: (0x80018818, 0x800188B0)}
STOCK_IN_CSR_INIT = 0xB448
IN_CSR_ACTION_BITS = 0x48  # ClearDataToggle and FlushFIFO are handled by the bus reset.
FIRST_RESET_GUARDS = {
    4720: ((0x80013774, 0x80), (0x80013C0C, 4), (0x80013C14, 0x44),
           (0x80012264, 0x94), (0x800133AC, 0x18)),
    4750: ((0x800196D4, 0x78), (0x80019B7C, 4), (0x80019B84, 0x44),
           (0x80018764, 0x94), (0x80019434, 0x34)),
}
USB_HEAP = {4720: (0x8001ACB4, 0x80019E4C), 4750: (0x80023664, 0x8002334C)}

# The addresses are specific to the two kernel images in this recovery package.
BOARDS = {
    4720: {
        "record": 0x500,
        "digest": "bc2623a87cfdb63c7eee3677eb3df568f5988827dbe5f222cf20167949f278c0",
        "sections": [("write", 0x80012008, 0xCC), ("read", 0x800120D4, 0xD0),
                     ("geometry", 0x800121A4, 0x54)],  # Ends before the UDC reset callback.
        "words": [
            (0x80011848, 0x24030001, 0x24030002),  # Mode Sense: SD moved to LUN 2.
            (0x80011C48, 0x2447FFFF, 0x2447FFFE),  # Device descriptor: keep the original serial index.
            (0x80012224, 0x24040001, 0x24040002),  # Two internal volumes.
            (0x80012228, 0x24020002, 0x24020003),  # Three when SD is inserted.
            (0x80023E78, 0x24040001, 0),           # Pass through internal drive index.
            (0x80023EB0, 0x2C640100, 0x2C680100),  # Keep drive in a0 while clipping.
            (0x80023EC0, 0x1480FFF9, 0x1500FFF9),
            (0x80023EDC, 0x24040001, 0),
        ],
        "queue_calls": (0x800128B8, 0x80011A6C, 0x80011AD4),
        "guards": [(0x8001141C, 0x42C), (0x8001184C, 0x220), (0x800128B8, 0x118),
                   (0x80011BE8, 0x60), (0x80011C4C, 0xC), (0x80011CAC, 0x78),
                   (0x800121F8, 8),
                   (0x800232E8, 0x1D4), (0x800234BC, 0x400),
                   (0x80023E5C, 0x1C), (0x80023E7C, 0x34),
                   (0x80023ED0, 0xC), (0x80023EE0, 0x8C),
                   (0x8003EB10, 0x1D0), (0x800043A4, 0x60)],
        "capacity_ab": 0x8017F588,
        "nand_capacity_ab": 0x80181848,
        "queued_writes": 0x80180DC8,
        "cache_sync": (0x800043D4, 0x800043A4),
        "desktop": {
            "record": 0x600,
            "digest": "783e3748190e50e7832c31913d6d3a22d388866e31cad38190ba9086dc0861de",
            "base": 0x80360000,
            "prompt": 0x80384074,
            "message_box": 0x8051A618,
            "cable_status": 0x80375EF8,
            "window": 0x808EF308,
            "guards": [(0x80384050, 0x24), (0x80384080, 0x3C), (0x80384168, 0x14),
                       (0x80375EF8, 0x20), (0x80374944, 0x18)],
        },
    },
    4750: {
        "record": 0x900,
        "digest": "aff5e1336cee914e8d5b2e6bcc6456d3054013aeacce2f29c3541b38d2286db6",
        "sections": [("write", 0x80018550, 0xA4), ("read", 0x800185F4, 0x9C),
                     ("geometry", 0x80018690, 0x78), ("tail", 0x80018544, 0xC)],
        "words": [
            (0x80017DEC, 0x2C420002, 0x2C420003),  # Keep stock write-protect lookup.
            (0x800181E4, 0x2447FFFF, 0x2447FFFE),  # Device descriptor: keep the original serial index.
            (0x80018728, 0x24040002, 0x24040003),
            (0x8001872C, 0x24020001, 0x24020002),
        ],
        "queue_calls": (0x80018B9C, 0x80018008, 0x80018070),
        "guards": [(0x800179BC, 0x430), (0x80017DF0, 0x218), (0x80018B9C, 0x118),
                   (0x80018184, 0x60), (0x800181E8, 0xC), (0x80018248, 0x78),
                   (0x80018708, 8),
                   (0x8003A610, 0x88), (0x8003AA00, 0x238),
                   (0x80041B7C, 0x20), (0x800082A4, 0x60),
                   (0x80006478, 0x2C)],
        "capacity_ab": 0x8018A28C,
        "nand_capacity_ab": 0,
        "queued_writes": 0x80187284,
        "cache_sync": (0x800082D4, 0x800082A4),
        "desktop": {
            "record": 0xA00,
            "digest": "a245f932586ea5a32b84d530a38c7d05096194554781673e9d2ec3ad1b5e517e",
            "base": 0x80350000,
            "prompt": 0x80373064,
            "message_box": 0x805095D8,
            "cable_status": 0x80365EF8,
            "window": 0x808DE2E8,
            "guards": [(0x80373040, 0x24), (0x80373070, 0x3C), (0x80373158, 0x14),
                       (0x80365EF8, 0x20), (0x80364944, 0x18)],
        },
    },
}

MESSAGES = {
    "title": USB_TITLE,
    "disconnect": "请在电脑上弹出各盘并拔下USB线，再运行。",
    "mixed": "USB代码与V3.20不一致。请重启后再试。",
    "no_volumes": "内部A盘或B盘未就绪。",
    "restart": "USB切换校验失败。请重启。",
    "desktop_required": "请从桌面的应用列表启动。",
    "connect_failed": "USB连接请求未发送，请再打开一次。",
}


def read_segments(path, records):
    images = {}
    with zipfile.ZipFile(path) as archive:
        updates = [entry for entry in archive.infolist() if entry.filename.endswith(".upd")]
        if len(updates) != 1:
            raise ValueError("Expected one .upd member in the recovery ZIP")
        with archive.open(updates[0]) as stream:
            if stream.read(4) != b"bbk.":
                raise ValueError("Unexpected .upd header")
            for record, digest in sorted(records.items()):
                stream.seek(record)
                length, offset = struct.unpack("<II", stream.read(8))
                stream.seek(0x400 + offset)
                image = stream.read(length)
                if hashlib.sha256(image).hexdigest() != digest:
                    raise ValueError(f"Unexpected H2 V3.20 segment at record {record:#x}")
                images[record] = image
    return images


def read_kernels(path):
    images = read_segments(path, {board["record"]: board["digest"] for board in BOARDS.values()})
    return {soc: images[board["record"]] for soc, board in BOARDS.items()}


def read_at(image, address, length, *, base=KERNEL_BASE):
    offset = address - base
    if offset < 0 or offset + length > len(image):
        raise ValueError(f"Region {address:#x} is outside the firmware segment at {base:#x}")
    return image[offset:offset + length]


def run(toolchain, tool, *args):
    binary = toolchain / f"mipsel-none-elf-{tool}"
    if not binary.is_file():
        binary = binary.with_suffix(".exe")
    subprocess.run([str(binary), *map(str, args)], check=True)


def mips_call(address):
    return 0x0C000000 | ((address >> 2) & 0x03FFFFFF)


def build_connect_patch(desktop, image=None):
    address = desktop["prompt"]
    expected = struct.pack("<3I", mips_call(desktop["message_box"]), 0x24070002, 0x24030006)
    if image is not None and read_at(image, address, len(expected), base=desktop["base"]) != expected:
        raise ValueError(f"Unexpected desktop USB confirmation at {address:#x}")
    # Keep the stock USB entry and cleanup. Check the cable in place of the dialog.
    replacement = struct.pack("<3I", mips_call(desktop["cable_status"]), 0, 0x24030080)
    return address, replacement


def build_backend(toolchain, scratch, soc, board, image=None):
    script = scratch / f"backend_{soc}.ld"
    obj = scratch / f"backend_{soc}.o"
    elf = scratch / f"backend_{soc}.elf"
    sections = []
    for name, address, max_size in sorted(board["sections"], key=lambda section: section[1]):
        section = f".usb_{name}"
        sections.append(f"{section} {address:#x} : {{ *({section}) }}")
        sections.append(f'ASSERT(SIZEOF({section}) <= {max_size:#x}, "{section} overflow")')
    sections.append("/DISCARD/ : { *(.reginfo .MIPS.abiflags .pdr .comment .gnu.attributes) }")
    script.write_text("ENTRY(usb_write)\nSECTIONS {\n" + "\n".join(sections) + "\n}\n",
                      encoding="ascii")
    run(toolchain, "gcc", "-c", "-EL", "-mips32", "-mabi=32", f"-DSOC={soc}",
        ROOT / "src/usb_backend.S", "-o", obj)
    run(toolchain, "ld", "-EL", "-T", script, obj, "-o", elf)
    patches = []
    with elf.open("rb") as stream:
        binary = ELFFile(stream)
        guard, = binary.get_section_by_name(".symtab").get_symbol_by_name("usb_queue_guard")
        for name, address, _ in board["sections"]:
            replacement = binary.get_section_by_name(f".usb_{name}").data()
            if image is not None and name == "tail" and any(read_at(image, address, len(replacement))):
                raise ValueError("Expected zero padding before the USB write handler")
            patches.append((address, replacement))
    stock_queue, *call_sites = board["queue_calls"]
    old_call = mips_call(stock_queue)
    new_call = mips_call(guard["st_value"])
    for address, before, after in [*board["words"], *[(a, old_call, new_call) for a in call_sites]]:
        if image is not None and read_at(image, address, 4) != struct.pack("<I", before):
            raise ValueError(f"Unexpected instruction for JZ{soc} at {address:#x}")
        patches.append((address, struct.pack("<I", after)))
    patches.sort()
    for left, right in zip(patches, patches[1:]):
        if left[0] + len(left[1]) > right[0]:
            raise ValueError(f"Overlapping JZ{soc} patches")
    return patches


def check_usb_register_layout(images):
    for soc, table in EP1_PACKET_TABLE.items():
        image = images[BOARDS[soc]["record"]]
        address, notice = FIRST_RESET_NOTICE[soc]
        config = read_at(image, table - EP1_TABLE_FROM_CONFIGURATION, 32)
        if read_at(image, address, 4) != struct.pack("<I", mips_call(notice)):
            raise ValueError(f"JZ{soc} has an unexpected first-reset handler")
        if (config[:4] != b"\x09\x02\x20\x00" or config[18:24] != b"\x07\x05\x81\x02\x00\x02"
                or config[25:31] != b"\x07\x05\x01\x02\x00\x02"):
            raise ValueError(f"JZ{soc} has an unexpected EP1 configuration descriptor")
        expected = struct.pack("<I", 0x34020000 | STOCK_IN_CSR_INIT)
        if any(read_at(image, address, 4) != expected for address in IN_CSR_INIT_LITERALS[soc]):
            raise ValueError(f"JZ{soc} has an unexpected EP1 INCSR setting")


def write_high_speed_profile(path):
    definitions = []
    for soc, table in EP1_PACKET_TABLE.items():
        _, notice = FIRST_RESET_NOTICE[soc]
        definitions.append(f"#define H2_EP1_MPS_{soc} {table:#010x}")
        definitions.append(f"#define H2_RESET_NOTICE_{soc} {notice:#010x}")
    definitions.append(f"#define H2_EP1_MPS_FROM_CONFIG {EP1_TABLE_FROM_CONFIGURATION:#04x}")
    definitions.append(f"#define H2_EP1_IN_CSR_MODE {STOCK_IN_CSR_INIT & ~IN_CSR_ACTION_BITS:#06x}")
    path.write_text("\n".join(definitions) + "\n", encoding="ascii")


def assemble_first_reset(toolchain, scratch, soc):
    obj = scratch / f"first-reset-{soc}.o"
    run(toolchain, "gcc", "-c", "-EL", "-mips32", "-mabi=32", f"-DSOC={soc}",
        "-I", scratch, ROOT / "src/usb_first_reset.S", "-o", obj)
    with obj.open("rb") as stream:
        image = ELFFile(stream)
        section = image.get_section_by_name(".h2_usb_reset")
        data = section.data()
        if (not data or len(data) % 4 or image.get_section_by_name(".rel.h2_usb_reset")
                or image.get_section_by_name(".rela.h2_usb_reset")):
            raise ValueError(f"JZ{soc} reset routine must contain position-independent MIPS instructions")
        return data


def words(data):
    return struct.unpack(f"<{len(data) // 4}I", data)


def fingerprint(data):
    digest = 2166136261
    for word in words(data):
        digest = ((digest ^ word) * 16777619) & 0xFFFFFFFF
    return digest


def board_regions(soc, patches, desktop_patch):
    board = BOARDS[soc]
    kernel_guards = (*board["guards"], *FIRST_RESET_GUARDS[soc])
    desktop_guards = board["desktop"]["guards"]
    for guards, changes in ((kernel_guards, patches), (desktop_guards, (desktop_patch,))):
        for address, length in guards:
            for target, replacement in changes:
                if address < target + len(replacement) and target < address + length:
                    raise ValueError(f"Guard overlaps a JZ{soc} patch at {address:#x}")
    return kernel_guards, desktop_guards


def profile_regions(soc, patches, desktop_patch):
    board = BOARDS[soc]
    gui = board["desktop"]
    kernel_guards, desktop_guards = board_regions(soc, patches, desktop_patch)
    kernel_patches = tuple((address, len(code)) for address, code in patches)
    prompt, code = desktop_patch
    return ((board["record"], KERNEL_BASE, kernel_guards + kernel_patches),
            (gui["record"], gui["base"], (*desktop_guards, (prompt, len(code)))))


def make_profile(images, patches, desktop_patches):
    profile = {"version": 1, "boards": {}}
    for soc in BOARDS:
        regions = {}
        for record, base, items in profile_regions(soc, patches[soc], desktop_patches[soc]):
            for address, length in items:
                regions[f"{address:#010x}"] = [length, fingerprint(read_at(images[record], address, length, base=base))]
        profile["boards"][str(soc)] = regions
    return profile


def stock_digest(profile, soc, address, length):
    expected_length, digest = profile["boards"][str(soc)][f"{address:#010x}"]
    if expected_length != length or not 0 <= digest <= 0xFFFFFFFF:
        raise ValueError(f"JZ{soc} firmware profile does not match section at {address:#x}")
    return digest


def write_header(path, profile, patches, desktop_patches, reset_code):
    declarations = []
    profiles = []
    rollback_words = max(sum(len(code) // 4 for _, code in (*patches[soc], desktop_patches[soc]))
                         for soc in BOARDS)
    declarations.append(f"#define ROLLBACK_WORDS {rollback_words}")
    for soc, board in BOARDS.items():
        desktop = board["desktop"]
        kernel_guards, desktop_guards = board_regions(soc, patches[soc], desktop_patches[soc])
        guards = [f"    {{{address:#x}, {length // 4}, {stock_digest(profile, soc, address, length):#x}}}"
                  for address, length in (*kernel_guards, *desktop_guards)]
        declarations.append(f"static const struct fingerprint guards_{soc}[] = {{\n"
                            + ",\n".join(guards) + "\n};")
        entries = []
        for i, (address, replacement) in enumerate((*patches[soc], desktop_patches[soc])):
            values = ", ".join(f"0x{word:08x}" for word in words(replacement))
            declarations.append(f"static const uint32_t after_{soc}_{i}[] = {{{values}}};")
            digest = stock_digest(profile, soc, address, len(replacement))
            entries.append(f"    {{{address:#x}, {len(replacement) // 4}, {digest:#x}, after_{soc}_{i}}}")
        declarations.append(f"static const struct patch patches_{soc}[] = {{\n"
                            + ",\n".join(entries[:-1]) + "\n};")
        declarations.append(f"static const struct patch desktop_patch_{soc} = {entries[-1].strip()};")
        writeback, invalidate = board["cache_sync"]
        code = words(reset_code[soc])
        reset_address, notice = FIRST_RESET_NOTICE[soc]
        allocate, release = USB_HEAP[soc]
        values = ", ".join(f"{value:#010x}" for value in code)
        declarations.append(f"static const uint32_t reset_code_{soc}[] = {{{values}}};")
        reset_fields = (f"{{{reset_address:#x}, {mips_call(notice):#x}, reset_code_{soc}, "
                        f"{len(code)}, {allocate:#x}, {release:#x}}}")
        profiles.append(f"    {{guards_{soc}, {len(guards)}, patches_{soc}, {len(patches[soc])}, "
                        f"{board['capacity_ab']:#x}, {board['nand_capacity_ab']:#x}, "
                        f"{board['queued_writes']:#x}, {writeback:#x}, {invalidate:#x}, "
                        f"&desktop_patch_{soc}, {desktop['cable_status']:#x}, {desktop['window']:#x}, {reset_fields}}}")
    declarations.append("static const struct firmware firmwares[] = {\n"
                        + ",\n".join(profiles) + "\n};")
    for key, message in MESSAGES.items():
        data = ", ".join(str(byte) for byte in message.encode("gbk") + b"\0")
        declarations.append(f"static const uint8_t {key}[] = {{{data}}};")
    path.write_text("\n\n".join(declarations) + "\n", encoding="ascii")


def installer_icon(selected):
    width, height = 72, 90
    image = bytearray(struct.pack("<6H", width, height, 24, 1, width, height))
    for y in range(height):
        for x in range(width):
            pixel = 0
            alpha = 0
            for tray in (25, 40, 55):
                if 14 <= x < 58 and tray <= y < tray + 10:
                    pixel = 0x2DBF if selected else 0x2452
                    alpha = 255
                    if 46 <= x < 53 and tray + 3 <= y < tray + 7:
                        pixel = 0xAFE0
            image.extend(struct.pack("<HB", pixel, alpha))
    return bytes(image)


def generated_usb_icons(font_path=None):
    if font_path is not None:
        return named_icons(USB_ICON, USB_TITLE, font_path=font_path)
    return tuple(png_icon(ROOT / "assets" / f"usb-{state}.png") for state in ("normal", "selected"))


# The V3.20 desktop indexes software in A:\应用\程序 with this application ID.
def package(payload, *, title=USB_TITLE, category=0x46, description=b"H2 V3.20 USB ", icons=None):
    if icons is None:
        icons = installer_icon(False), installer_icon(True)
    return pack_native(payload, title=title, description=description,
                       icons=icons, category=category)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, default=DEFAULT_ZIP, help="Optional stock recovery ZIP to audit the profile")
    parser.add_argument("--write-profile", action="store_true", help="Regenerate only the stock fingerprint profile")
    parser.add_argument("--toolchain", type=Path, default=DEFAULT_TOOLS)
    parser.add_argument("--icon-font", type=Path, help="Font file for the desktop icon label")
    args = parser.parse_args()
    if len(USB_TITLE.encode("gbk")) > 8:
        raise ValueError("The USB application name must fit the desktop's 8-byte GBK field")
    records = {board["record"]: board["digest"] for board in BOARDS.values()}
    records.update({board["desktop"]["record"]: board["desktop"]["digest"] for board in BOARDS.values()})
    if args.write_profile and not args.firmware:
        parser.error("--write-profile requires --firmware")
    images = read_segments(args.firmware, records) if args.firmware else {}
    toolchain = find_tools(args.toolchain)["gcc"].parent
    output = ROOT / "dist"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="h2-bda-build-") as directory:
        scratch = Path(directory)
        patches = {soc: build_backend(toolchain, scratch, soc, board, images.get(board["record"]))
                   for soc, board in BOARDS.items()}
        desktop_patches = {soc: build_connect_patch(board["desktop"], images.get(board["desktop"]["record"]))
                           for soc, board in BOARDS.items()}
        if images:
            check_usb_register_layout(images)
            observed = make_profile(images, patches, desktop_patches)
            if args.write_profile:
                write_output(V320_PROFILE, (json.dumps(observed, indent=2) + "\n").encode("ascii"))
                print(V320_PROFILE)
                return
        profile = json.loads(V320_PROFILE.read_text(encoding="ascii"))
        if profile["version"] != 1 or (images and observed != profile):
            raise ValueError("Stock firmware fingerprint profile mismatch")
        write_high_speed_profile(scratch / "usb_high_speed_profile.h")
        reset_code = {soc: assemble_first_reset(toolchain, scratch, soc) for soc in BOARDS}
        write_header(scratch / "firmware.h", profile, patches, desktop_patches, reset_code)
        run(toolchain, "gcc", "-c", "-EL", "-mips32", "-mabi=32", "-msoft-float", "-G0",
            "-mno-abicalls", "-fno-pic", "-ffreestanding", "-fno-builtin", "-ffunction-sections",
            "-fno-stack-protector", "-Os", "-Wall", "-Wextra", "-Werror",
            "-I", scratch, "-I", ROOT / "sdk/include", ROOT / "src/installer.c", "-o", scratch / "installer.o")
        run(toolchain, "ld", "-EL", "-T", ROOT / "src/bda.ld", scratch / "installer.o",
            "-o", scratch / "installer.elf")
        run(toolchain, "objcopy", "-O", "binary", scratch / "installer.elf",
            scratch / "installer.bin")
        blob = package((scratch / "installer.bin").read_bytes(), icons=generated_usb_icons(args.icon_font))
    target = output / USB_BDA
    write_output(target, blob)
    proof = {
        "sha256": hashlib.sha256(blob).hexdigest(),
        "firmware": {str(soc): board["digest"] for soc, board in BOARDS.items()},
        "desktop": {str(soc): board["desktop"]["digest"] for soc, board in BOARDS.items()},
        "patches": {str(soc): [{"address": address, "stock": stock_digest(profile, soc, address, len(new)),
                               "after": new.hex()}
                              for address, new in (*table, desktop_patches[soc])]
                    for soc, table in patches.items()},
        "first_reset": {str(soc): {"address": FIRST_RESET_NOTICE[soc][0],
                                   "original": mips_call(FIRST_RESET_NOTICE[soc][1]),
                                   "code": code.hex()} for soc, code in reset_code.items()},
    }
    (output / "build.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print(f"{target} ({len(blob)} bytes) SHA-256 {proof['sha256']}")


if __name__ == "__main__":
    main()
