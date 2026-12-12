"""Build the H2 V3.20 SD application installer and its SD card ZIP."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
import zipfile

from elftools.elf.elffile import ELFFile
from sdk.h2_bda import find_tools, write_output

from build import DEFAULT_TOOLS, ROOT, USB_BDA, package, run


OUTPUT = ROOT / "dist"
RECOVERY = "H2_系统恢复.bda"
USB = USB_BDA
SD_ZIP = "BBKH2-SD-USB.zip"
SD_PROGRAMS = "程序"


def build(toolchain):
    with tempfile.TemporaryDirectory(prefix="h2-sd-install-") as directory:
        scratch = Path(directory)
        obj = scratch / "sd_install.o"
        elf = scratch / "sd_install.elf"
        binary = scratch / "sd_install.bin"
        run(toolchain, "gcc", "-c", "-EL", "-mips32", "-mabi=32", "-msoft-float", "-G0",
            "-mno-abicalls", "-fno-pic", "-ffreestanding", "-fno-builtin", "-ffunction-sections",
            "-fno-stack-protector", "-fno-zero-initialized-in-bss", "-finput-charset=UTF-8",
            "-fexec-charset=GBK", "-Os", "-Wall", "-Wextra", "-Werror",
            ROOT / "src/sd_install.c", "-o", obj)
        run(toolchain, "ld", "-EL", "-T", ROOT / "src/bda.ld", obj, "-o", elf)
        with elf.open("rb") as stream:
            image = ELFFile(stream)
            if image["e_entry"] != image.get_section_by_name(".entry")["sh_addr"] or (
                image["e_entry"] != 0x81C30040
            ):
                raise ValueError("Wrong native BDA entry address")
        run(toolchain, "objcopy", "-O", "binary", elf, binary)
        return package(binary.read_bytes(), title="SD应用安装", category=0x1003C,
                       description=b"H2 V3.20 SD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", type=Path, default=DEFAULT_TOOLS)
    parser.add_argument("--release-tag", help="Check both BDA hashes against the recorded simulator verification")
    args = parser.parse_args()
    usb = OUTPUT / USB_BDA
    if not usb.is_file():
        parser.error(f"Run build.py first to create {usb}")

    installer = build(find_tools(args.toolchain)["gcc"].parent)
    target = OUTPUT / RECOVERY
    archive = OUTPUT / SD_ZIP
    members = {f"{SD_PROGRAMS}/{RECOVERY}": installer, f"{SD_PROGRAMS}/{USB}": usb.read_bytes()}
    if args.release_tag:
        record = json.loads((ROOT / "docs/verified-release.json").read_text(encoding="utf-8"))
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in members.items()}
        if record["tag"] != args.release_tag or record["bda_sha256"] != hashes:
            raise ValueError("Release tag or BDA hashes do not match the verified build")
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for name, contents in members.items():
            entry = zipfile.ZipInfo(name, date_time=(2026, 12, 11, 0, 0, 0))
            output.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(memory) as output:
        if (output.testzip() is not None or set(output.namelist()) != members.keys()
                or any(output.read(name) != contents for name, contents in members.items())):
            raise ValueError("SD archive did not preserve the recovery and USB BDA in the root program folder")
    packaged = memory.getvalue()
    digest = hashlib.sha256(packaged).hexdigest()
    write_output(target, installer)
    write_output(archive, packaged)
    write_output(OUTPUT / "SHA256SUMS.txt", f"{digest}  {archive.name}\n".encode("utf-8"))
    print(f"{target} ({len(installer)} bytes) SHA-256 {hashlib.sha256(installer).hexdigest()}")
    print(f"{archive} ({len(packaged)} bytes) SHA-256 {digest}")


if __name__ == "__main__":
    main()
