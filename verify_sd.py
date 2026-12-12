"""Exercise the SD installer through the V3.20 recovery loader in Unicorn."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import zipfile

from pyfatfs.PyFat import PyFat
from pyfatfs.PyFatFS import PyFatFS
from unicorn import Uc, UC_ARCH_MIPS, UC_HOOK_CODE, UC_MODE_LITTLE_ENDIAN, UC_MODE_MIPS32
from unicorn.mips_const import (
    UC_MIPS_REG_CP0_STATUS, UC_MIPS_REG_PC, UC_MIPS_REG_RA, UC_MIPS_REG_SP, UC_MIPS_REG_V0,
)

from build import BOARDS, DEFAULT_ZIP, KERNEL_BASE, MESSAGES, USB_BDA, package, read_segments
from build_sd import OUTPUT, RECOVERY, SD_PROGRAMS, SD_ZIP, USB
from verify import ARGUMENTS, END, ENTRY, GUI_LOADER, MSC, STACK, read_payload


SD = "C:\\程序\\"
DEST = "A:\\应用\\程序\\"
STARTUP_WINDOW = 0x100
WINDOW = 0x200
DIALOG_RETURN = END + 0x1000
FINISH, INSTALL, APPLICATIONS, LOCATION, STATUS, PARENT, PREVIOUS, NEXT = (2, *range(100, 107))
MSG_COMMAND, MSG_INIT, MSG_CLOSE = 0x120, 0x123, 0x66

# Table and boot state addresses from the two verified V3.20 firmware images.
FIRMWARE = {
    4720: {
        "tables": (0x800D14D0, 0x8068BA30, 0x800D1574),
        "globals": (0x808BEA94, 0x808BEA98, 0x808BEC80),
        "boot": 0x803614E4,
        "desktop": (0x80379430, 0x8068C8FC, 0x808BF170, 0x808EEB00),
        "stdlib": 0x800D19F4,
        "ui_helpers": (0x8051ED04, 0x8058D2AC, 0x8058CC60, 0x803833F8, 0x80383368),
    },
    4750: {
        "tables": (0x800D7240, 0x8067A9A0, 0x800D72E4),
        "globals": (0x808ADA14, 0x808ADA18, 0x808ADC00),
        "boot": 0x803514E4,
        "desktop": (0x8036842C, 0x8067B86C, 0x808AE150, 0x808DDAE0),
        "stdlib": 0x800D7764,
        "ui_helpers": (0x8050DCC4, 0x8057C26C, 0x8057BC20, 0x803723E8, 0x80372358),
    },
}


class Storage:
    def __init__(self):
        self.files = {}
        self.directories = ["A:\\", "A:\\应用\\", DEST, "B:\\", "C:\\", SD]
        self.handles = {}
        self.searches = {}
        self.next_handle = 1
        self.operations = []
        self.fault = None

    def path(self, name):
        name = name.rstrip("\\").casefold()
        return next((path for path in [*self.directories, *self.files]
                     if path.rstrip("\\").casefold() == name), None)

    def open(self, path, mode):
        match = self.path(path)
        if mode == "rb":
            if match not in self.files:
                return 0
            path = match
        else:
            assert mode == "wb" and path.startswith(DEST) and path.endswith(".TMP")
            assert match is None, f"Unexpected overwrite of {path}"
            if self.path(path.rpartition("\\")[0]) is None:
                return 0
            self.files[path] = b""
        self.operations.append(("open", path, mode))
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = path, mode, 0
        return handle

    def close(self, handle):
        del self.handles[handle]
        return 0

    def read(self, handle, length):
        path, mode, offset = self.handles[handle]
        assert mode == "rb"
        data = self.files[path][offset:offset + length]
        self.handles[handle] = path, mode, offset + len(data)
        if self.fault == "corruption" and path.startswith(DEST) and offset == 0 and data:
            data = bytes([data[0] ^ 1]) + data[1:]
        return data

    def write(self, handle, data):
        path, mode, offset = self.handles[handle]
        assert mode == "wb" and offset == len(self.files[path])
        if self.fault == "short write" and offset:
            data = data[:-1]
        self.files[path] += data
        self.handles[handle] = path, mode, offset + len(data)
        return len(data)

    def seek(self, handle, offset, origin):
        path, mode, current = self.handles[handle]
        position = (0, current, len(self.files[path]))[origin] + offset
        assert 0 <= position <= len(self.files[path])
        self.handles[handle] = path, mode, position
        return 0

    def tell(self, handle):
        return self.handles[handle][2]

    def remove(self, path):
        assert path.startswith(DEST) and path.endswith(".TMP")
        self.operations.append(("remove", path))
        return 0 if self.files.pop(path, None) is not None else -1

    def rename(self, old, new):
        assert old.startswith(DEST) and old.endswith(".TMP") and new.startswith(DEST)
        self.operations.append(("rename", old, new))
        if self.fault == "rename" or old not in self.files or self.path(new) is not None:
            return -1
        self.files[new] = self.files.pop(old)
        return 0

    def sync(self, drive):
        assert drive in (0, 1)
        self.operations.append(("sync", drive))
        if self.fault == "pre-rename sync":
            return -1
        if self.fault == "post-rename sync" and self.operations[-2][0] == "rename":
            return -1
        return 0

    def children(self, pattern, mask):
        assert pattern.startswith("C:\\") and pattern.endswith("\\*.*")
        assert mask in (0x37, 0x27)
        directory = pattern[:-3].casefold()
        paths = self.directories if mask == 0x37 else self.files
        for path in paths:
            if path.casefold().startswith(directory):
                child = path[len(directory):].rstrip("\\")
                if child and "\\" not in child:
                    yield child, (0x10 if mask == 0x37 else 0x20)


class RecoveryMachine:
    def __init__(self, soc, kernel, gui, payload):
        self.soc = soc
        self.config = FIRMWARE[soc]
        self.payload = payload
        self.storage = Storage()
        self.actions = None
        self.dialog_frame = None
        self.dialog_result = None
        self.rows = []
        self.selected = -1
        self.labels = {}
        self.enabled = {}
        self.messages = []
        self.controls = set()
        self.approve = True
        self.rebooted = False
        self.header_checked = False
        self.launched = False

        self.uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN)
        self.uc.mem_map(0, 64 * 1024 * 1024)
        self.uc.reg_write(UC_MIPS_REG_CP0_STATUS, 0x10000001)
        self.write(KERNEL_BASE, kernel)
        self.write(GUI_LOADER[soc][2], gui)
        self.sd(True)

        fs, ui, gops = self.config["tables"]
        os2_fs, os2_gops, recovery_flag = self.config["globals"]
        for address, value in ((0x81C30004, ui), (0x81C30008, fs),
                               (os2_fs, fs), (os2_gops, gops), (os2_fs + 8, self.config["stdlib"]),
                               (recovery_flag, 1)):
            self.word(address, value)

        self.hooks = {}
        self.bind(fs, {
            0x00: lambda a, b, *_: self.storage.open(self.string(a), self.string(b)),
            0x04: lambda a, *_: self.storage.close(a),
            0x08: self.read_file,
            0x0C: self.write_file,
            0x10: lambda a, b, c, _: self.storage.seek(a, b, c),
            0x14: lambda a, *_: self.storage.tell(a),
            0x24: lambda a, *_: self.storage.remove(self.string(a)),
            0x28: lambda a, b, *_: self.storage.rename(self.string(a), self.string(b)),
            0x3C: self.find_first,
            0x40: self.find_next,
            0x44: self.find_close,
            0x60: lambda a, *_: self.storage.sync(a),
            0x6C: lambda a, *_: 0 if self.storage.path(self.string(a)) is not None else -1,
        })
        self.bind(ui, {
            0x40: self.send_message,
            0x94: self.enable,
            0x264: self.dialog,
            0x268: self.end_dialog,
            0x270: self.no_operation,
            0x27C: self.item,
            0x2AC: self.message_box,
        })
        self.bind(gops, {offset: self.no_operation
                         for offset in (0, 0xE8, 0xEC, 0x1C0, 0x1F0, 0x22C, 0x2BC,
                                        0x3BC, 0x3C0, 0x374, 0x370, 0x40C)})
        self.bind(gops, {0x1BC: self.reboot, 0x2B4: self.must_skip_usb, 0x2B8: self.must_skip_usb})
        self.hooks.update({address: self.no_operation for address in self.config["ui_helpers"]})
        self.hooks[DIALOG_RETURN] = self.after_callback
        self.code_hook = self.uc.hook_add(UC_HOOK_CODE, self.hook)

    def bind(self, table, functions):
        for offset, method in functions.items():
            address = self.word(table + offset)
            assert 0x80004000 <= address < 0x80900000
            self.hooks[address] = method

    def read(self, address, size):
        return bytes(self.uc.mem_read(address & 0x1FFFFFFF, size))

    def write(self, address, data):
        self.uc.mem_write(address & 0x1FFFFFFF, data)

    def word(self, address, value=None):
        if value is None:
            return struct.unpack("<I", self.read(address, 4))[0]
        self.write(address, struct.pack("<I", value))

    def string(self, address):
        assert address
        text = self.read(address, 600).split(b"\0", 1)[0]
        return text.decode("gbk")

    def sd(self, present):
        self.write(MSC[self.soc]["sd_present"], bytes([present]))

    def read_file(self, buffer, size, count, handle):
        data = self.storage.read(handle, size * count)
        if data:
            self.write(buffer, data)
        return len(data) // size

    def write_file(self, buffer, size, count, handle):
        written = self.storage.write(handle, self.read(buffer, size * count))
        return written // size

    def find_first(self, pattern, mask, output, _):
        assert self.word(output) == 0
        self.storage.searches[output] = iter(self.storage.children(self.string(pattern), mask))
        status = self.find_next(output)
        if status < 0:
            del self.storage.searches[output]
        return status

    def find_next(self, output, *_):
        match = next(self.storage.searches[output], None)
        if match is None:
            return -1
        name, attributes = match
        self.word(output, 1)
        self.word(output + 8, attributes)
        self.write(output + 0x10, b"\x02\x00" + name.encode("gbk") + b"\0")
        return 0

    def find_close(self, output, *_):
        del self.storage.searches[output]
        return 0

    def hook(self, uc, address, _, _data):
        if address == GUI_LOADER[self.soc][3]:
            self.header_checked = True
        if address == ENTRY:
            assert self.read(ENTRY, len(self.payload)) == self.payload
            self.launched = True
        if address in self.hooks:
            result = self.hooks[address](*(uc.reg_read(reg) for reg in ARGUMENTS))
            if result is not None:
                uc.reg_write(UC_MIPS_REG_V0, result & 0xFFFFFFFF)
                uc.reg_write(UC_MIPS_REG_PC, uc.reg_read(UC_MIPS_REG_RA))

    def message_box(self, window, message, title, flags):
        contents = self.string(message)
        self.messages.append((window, contents, self.string(title), flags))
        if window == STARTUP_WINDOW:
            assert flags == 2 and "从存储卡恢复系统" in contents
            return 6
        assert window == WINDOW, f"Stock loader rejected the SD BDA: {contents}"
        return (6 if self.approve else 7) if flags == 2 else 1

    def dialog(self, template, owner, callback, _):
        style, _, x, y, w, h, title, _, _, count, controls, _ = struct.unpack(
            "<12I", self.read(template, 0x30)
        )
        assert not owner and style and 0 <= x < x + w <= 480 and 0 <= y < y + h <= 272
        assert self.string(title) == "SD 应用安装"
        for i in range(count):
            kind, style, x, y, width, height, id_, caption, _, _ = struct.unpack(
                "<10I", self.read(controls + i * 0x28, 0x28)
            )
            assert style & 0x08000000 and 0 <= x < x + width < w and 0 <= y < y + height < h
            assert self.string(kind) in {"listbox", "static", "button"}
            self.labels[id_] = self.string(caption)
            self.controls.add(id_)
        assert self.controls == {APPLICATIONS, LOCATION, STATUS, PARENT, PREVIOUS, NEXT, INSTALL, FINISH}
        self.dialog_frame = (self.uc.reg_read(UC_MIPS_REG_RA), self.uc.reg_read(UC_MIPS_REG_SP))
        self.callback = callback
        self.dispatch(MSG_INIT)

    def dispatch(self, message, wparam=0):
        self.uc.reg_write(UC_MIPS_REG_RA, DIALOG_RETURN)
        self.uc.reg_write(UC_MIPS_REG_SP, self.dialog_frame[1] - 0x20)
        for reg, arg in zip(ARGUMENTS, (WINDOW, message, wparam, 0)):
            self.uc.reg_write(reg, arg)
        self.uc.reg_write(UC_MIPS_REG_PC, self.callback)

    def after_callback(self, *_):
        assert self.uc.reg_read(UC_MIPS_REG_SP) == self.dialog_frame[1] - 0x20
        if self.dialog_result is None:
            event, parameter = next(self.actions)
            self.dispatch(event, parameter)
            return
        address, stack = self.dialog_frame
        self.uc.reg_write(UC_MIPS_REG_RA, address)
        self.uc.reg_write(UC_MIPS_REG_SP, stack)
        return self.dialog_result

    def item(self, window, id_, *_):
        assert window == WINDOW and id_ in self.controls
        return id_

    def enable(self, id_, enabled, *_):
        assert id_ in self.controls and enabled in (0, 1)
        self.enabled[id_] = bool(enabled)
        return 0

    def send_message(self, id_, message, wparam, lparam):
        if message == 0x134:
            self.labels[id_] = self.string(lparam)
        else:
            assert id_ == APPLICATIONS
            if message == 0xF184:
                self.rows.clear()
                self.selected = -1
            elif message == 0xF180:
                self.rows.append(self.string(lparam))
                return len(self.rows) - 1
            elif message == 0xF186:
                assert 0 <= wparam < len(self.rows)
                self.selected = wparam
            else:
                assert message == 0xF188
                return self.selected
        return 0

    def end_dialog(self, window, result, *_):
        assert window == WINDOW and result == FINISH
        self.dialog_result = result
        return 1

    def reboot(self, *_):
        assert self.storage.operations[-2:] == [("sync", 0), ("sync", 1)]
        self.rebooted = True
        return 0

    def no_operation(self, *_):
        return 0

    def must_skip_usb(self, *_):
        raise AssertionError("The stock SD recovery path unexpectedly waits for USB")

    def start(self, actions):
        self.actions = actions
        self.call(self.config["boot"], STARTUP_WINDOW, 0x60)
        assert self.header_checked and self.launched and self.rebooted
        assert self.dialog_result == FINISH
        assert not self.storage.handles and not self.storage.searches

    def call(self, address, *arguments):
        self.uc.reg_write(UC_MIPS_REG_RA, END)
        self.uc.reg_write(UC_MIPS_REG_SP, STACK)
        for i, reg in enumerate(ARGUMENTS):
            self.uc.reg_write(reg, arguments[i] if i < len(arguments) else 0)
        self.uc.emu_start(address, END, timeout=25_000_000, count=50_000_000)
        pc = self.uc.reg_read(UC_MIPS_REG_PC)
        assert pc == END and self.uc.reg_read(UC_MIPS_REG_SP) == STACK, f"Stopped at {pc:#x}"
        return self.uc.reg_read(UC_MIPS_REG_V0)


class FatMachine(RecoveryMachine):
    """Run the real FOPS tables against sector-backed FAT16 filesystems."""

    def __init__(self, soc, kernel, gui, payload, disks):
        super().__init__(soc, kernel, gui, payload)
        fs = self.config["tables"][0]
        for offset in range(0, 0x90, 4):
            self.hooks.pop(self.word(fs + offset), None)
        self.sync_address = self.word(fs + 0x60)
        self.syncs = []
        self.disks = [bytearray(disk) for disk in disks]
        self.heap = 0x81600000
        if soc == 4720:
            self.hooks.update({
                0x8001ACB4: self.malloc, 0x80019E4C: self.no_operation,
                0x80018534: self.lock, 0x80018648: self.no_operation,
                0x800232E8: self.nand_read, 0x800234BC: self.nand_write,
                0x80023D90: self.no_operation, 0x8003EC70: self.no_operation,
                0x80023870: self.no_operation, 0x8002428C: self.no_operation,
                0x8000C054: self.rtc,
            })
            sd_mount = 0x80032F2C
        else:
            self.hooks.update({
                0x80023664: self.malloc, 0x8002334C: self.no_operation,
                0x80020AF4: self.lock, 0x80020C08: self.no_operation,
                0x8003C280: self.mmc_read, 0x8003C6E0: self.mmc_write,
                0x8003FB44: self.sd_read, 0x8003FF00: self.sd_write,
                0x8003AFE4: self.no_operation, 0x80005A0C: self.dma_copy,
                0x8001AF0C: self.rtc,
            })
            sd_mount = 0x800332A4

        # Stock FAT operations contain large copy loops. Hook just the boundaries.
        self.uc.hook_del(self.code_hook)
        for address in {*self.hooks, self.sync_address, ENTRY, GUI_LOADER[soc][3]}:
            self.uc.hook_add(UC_HOOK_CODE, self.hook, begin=address, end=address)
        assert self.call(self.word(fs + 0x58), 0) == 0
        assert self.call(self.word(fs + 0x58), 1) == 0
        assert self.call(sd_mount) == 0

    def hook(self, uc, address, size, data):
        if address == self.sync_address:
            self.syncs.append(uc.reg_read(ARGUMENTS[0]))
        super().hook(uc, address, size, data)

    def reboot(self, *_):
        assert self.syncs[-2:] == [0, 1]
        self.rebooted = True
        return 0

    def malloc(self, size, *_):
        pointer = self.heap
        self.heap += (size + 15) & ~15
        assert self.heap <= 0x81B00000
        return pointer

    def lock(self, _handle, _timeout, status, _):
        self.write(status, b"\0")
        return 0

    def rtc(self, address, *_):
        self.write(address, struct.pack("<7I", 0, 0, 0, 11, 11, 126, 0))
        return 0

    def dma_copy(self, dest, source, size, _):
        self.write(dest, self.read(source, size))
        return dest

    def media(self, drive, sector, count, buffer, write=False):
        start = sector * 512
        end = start + count * 512
        disk = self.disks[drive]
        assert 0 <= start <= end <= len(disk)
        if write:
            disk[start:end] = self.read(buffer, end - start)
        else:
            self.write(buffer, bytes(disk[start:end]))
        return 0

    def nand_read(self, drive, sector, count, buffer):
        return self.media(drive, sector, count, buffer)

    def nand_write(self, drive, sector, count, buffer):
        return self.media(drive, sector, count, buffer, write=True)

    def mmc(self, sector, count, buffer, write=False):
        drive, base = (0, 0xF400) if sector < 0xDEC00 else (1, 0xDEC00)
        return self.media(drive, sector - base, count, buffer, write=write)

    def mmc_read(self, sector, count, buffer, _):
        return self.mmc(sector, count, buffer)

    def mmc_write(self, sector, count, buffer, _):
        return self.mmc(sector, count, buffer, write=True)

    def sd_read(self, sector, count, buffer, _):
        return self.media(2, sector, count, buffer)

    def sd_write(self, sector, count, buffer, _):
        return self.media(2, sector, count, buffer, write=True)

    def desktop_applications(self):
        scan, path, count, table = self.config["desktop"]
        assert self.string(path) == DEST
        self.call(scan, path)
        return {
            self.string(self.word(table) + index * 0x158 + 0x30):
                self.string(self.word(table) + index * 0x158)
            for index in range(self.word(count))
        }


TEMP_FILE = DEST + "H2I00000.TMP"
OLD_USB_BDA = "USB三盘V2.bda"
FOLDER = "C:\\资料\\"
GBK_FOLDER_NAME = bytes.fromhex("815c").decode("gbk")
NESTED = FOLDER + GBK_FOLDER_NAME + "\\"


def seed_storage(storage, installer, usb):
    storage.directories.extend([FOLDER, NESTED])
    storage.files.update({
        SD + RECOVERY: installer,
        SD + USB: usb,
        SD + "说明.txt": b"not an application",
        "C:\\" + USB.upper(): usb,
        FOLDER + "坏头.bda": b"\0" * len(usb),
        FOLDER + "短写.bda": usb,
        FOLDER + "回读.bda": usb,
        FOLDER + "改名.bda": usb,
        FOLDER + "首次刷新.bda": usb,
        FOLDER + "末次刷新.bda": usb,
        NESTED + "多级.BDA": usb,
        TEMP_FILE: b"existing temporary file",
    })
    for i in range(1, 15):
        storage.files[SD + f"示例{i:02}.bda"] = usb


def scenarios(machine, usb):
    storage = machine.storage
    installed = DEST + USB

    def command(id_):
        return MSG_COMMAND, id_

    def choose(label):
        machine.selected = machine.rows.index(label)
        return command(INSTALL)

    assert machine.labels[LOCATION] == SD
    assert USB in machine.rows and len(machine.rows) == 12 and machine.enabled[NEXT]
    assert RECOVERY not in machine.rows and "说明.txt" not in machine.rows
    assert machine.enabled[PARENT] and machine.labels[PARENT] == "上一级"
    first_page = machine.rows[:]
    yield command(NEXT)
    assert machine.rows == ["示例12.bda", "示例13.bda", "示例14.bda"]
    assert machine.enabled[PREVIOUS] and not machine.enabled[NEXT]
    yield command(PREVIOUS)
    assert machine.rows == first_page

    machine.approve = False
    yield choose(USB)
    assert installed not in storage.files and len(storage.operations) == 1
    machine.approve = True
    yield choose(USB)
    assert storage.files[installed] == usb and storage.files[SD + USB] == usb
    assert storage.files[TEMP_FILE] == b"existing temporary file"
    assert "已复制" in machine.messages[-1][1]
    assert ("rename", DEST + "H2I00001.TMP", installed) in storage.operations

    yield command(PARENT)
    assert machine.labels[LOCATION] == "C:\\" and not machine.enabled[PARENT]
    before = storage.operations[:]
    yield choose(USB.upper())
    assert "同名" in machine.messages[-1][1] and storage.operations == before
    yield choose("[+] 资料")
    assert machine.labels[LOCATION] == FOLDER and machine.rows[0] == "[+] " + GBK_FOLDER_NAME
    yield choose("[+] " + GBK_FOLDER_NAME)
    assert machine.labels[LOCATION] == NESTED and machine.rows == ["多级.BDA"]
    yield choose("多级.BDA")
    assert storage.files[DEST + "多级.BDA"] == usb
    yield command(PARENT)
    assert machine.labels[LOCATION] == FOLDER

    before = len(storage.operations)
    yield choose("坏头.bda")
    assert "文件头或长度无效" in machine.messages[-1][1]
    assert storage.operations[before:] == [("open", FOLDER + "坏头.bda", "rb")]
    for name, fault, feedback in (
        ("短写.bda", "short write", "复制失败"),
        ("回读.bda", "corruption", "回读核对失败"),
        ("改名.bda", "rename", "改名"),
        ("首次刷新.bda", "pre-rename sync", "临时文件刷新失败"),
    ):
        storage.fault = fault
        yield choose(name)
        assert storage.path(DEST + name) is None
        assert [f for f in storage.files if f.endswith(".TMP")] == [TEMP_FILE]
        assert feedback in machine.messages[-1][1]

    storage.fault = "post-rename sync"
    yield choose("末次刷新.bda")
    assert storage.files[DEST + "末次刷新.bda"] == usb
    assert "刷新失败" in machine.messages[-1][1]
    storage.fault = None

    machine.sd(False)
    yield command(PARENT)
    assert not machine.rows and "请插入" in machine.labels[STATUS]
    yield MSG_CLOSE, 0


def fat_image(path, directories, files):
    path.touch()
    volume = PyFat()
    volume.mkfs(str(path), PyFat.FAT_TYPE_FAT16, size=16 * 1024 * 1024)
    volume.close()
    with PyFatFS(str(path)) as filesystem:
        for name in directories:
            filesystem.makedir(name)
        for name, data in files.items():
            filesystem.writebytes(name, data)
    return path.read_bytes()


def nand_volume(image):
    # NAND V3.20 counts the 32 sectors before the internal FAT boot record.
    prefix = 32 * 512
    volume = bytearray(b"\0" * prefix + image)
    struct.pack_into("<H", volume, prefix + 0x13, len(volume) // 512)
    return volume


def fat_scenario(machine):
    assert machine.labels[LOCATION] == SD and machine.rows == ["[+] 资料", USB]
    machine.selected = machine.rows.index("[+] 资料")
    yield MSG_COMMAND, INSTALL
    assert machine.rows == ["备用.BDA"]
    yield MSG_COMMAND, INSTALL
    assert "已复制" in machine.messages[-1][1]
    yield MSG_COMMAND, PARENT
    machine.selected = machine.rows.index(USB)
    yield MSG_COMMAND, INSTALL
    assert "已复制" in machine.messages[-1][1]
    yield MSG_COMMAND, INSTALL
    assert "同名" in machine.messages[-1][1]
    yield MSG_COMMAND, FINISH


def verify_fat(soc, kernel, gui, payload, installer, usb):
    directory = "应用/程序"
    occupied = directory + "/H2I00000.TMP"
    previous_usb = f"{directory}/{OLD_USB_BDA}"
    previous_blob = package(read_payload(usb), title="USB三盘 V2")
    existing = b"existing temporary file"
    with tempfile.TemporaryDirectory(prefix="h2-fat-verification-") as scratch:
        path = Path(scratch)
        a = fat_image(path / "a.img", ["应用", directory], {
            occupied: existing,
            previous_usb: previous_blob,
        })
        b = fat_image(path / "b.img", [], {})
        c = fat_image(path / "c.img", ["程序", "程序/资料"], {
            f"程序/{RECOVERY}": installer,
            f"程序/{USB}": usb,
            "程序/资料/备用.BDA": usb,
        })
        if soc == 4720:
            a, b = nand_volume(a), nand_volume(b)
        machine = FatMachine(soc, kernel, gui, payload, (a, b, c))
        machine.start(fat_scenario(machine))
        assert machine.syncs == [0, 0, 0, 0, 0, 1]
        assert machine.disks[1] == b and machine.disks[2] == c
        indexed = machine.desktop_applications()
        assert indexed.get(USB) == MESSAGES["title"] and OLD_USB_BDA in indexed, indexed
        assert "备用.BDA" in indexed, indexed

        installed = path / "installed-a.img"
        installed.write_bytes(machine.disks[0])
        offset = 32 * 512 if soc == 4720 else 0
        with PyFatFS(str(installed), offset=offset, read_only=True) as result:
            assert set(result.listdir(directory)) == {USB, OLD_USB_BDA, "备用.BDA", "H2I00000.TMP"}
            assert result.readbytes(occupied) == existing
            assert result.readbytes(previous_usb) == previous_blob
            assert result.readbytes(f"{directory}/{USB}") == usb
            assert result.readbytes(f"{directory}/备用.BDA") == usb


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, default=DEFAULT_ZIP)
    args = parser.parse_args()
    if not args.firmware:
        parser.error("--firmware requires the stock V3.20 recovery ZIP")
    installer = (OUTPUT / RECOVERY).read_bytes()
    usb = (OUTPUT / USB_BDA).read_bytes()
    archive = OUTPUT / SD_ZIP
    with zipfile.ZipFile(archive) as sd_zip:
        entries = {f"{SD_PROGRAMS}/{RECOVERY}": installer, f"{SD_PROGRAMS}/{USB}": usb}
        assert sorted(sd_zip.namelist()) == sorted(entries)
        assert all(sd_zip.read(name) == data for name, data in entries.items())

    records = {board["record"]: board["digest"] for board in BOARDS.values()}
    records.update({record: digest for record, digest, _, _ in GUI_LOADER.values()})
    images = read_segments(args.firmware, records)
    payload = read_payload(installer)
    checked = []
    for soc, board in BOARDS.items():
        kernel = images[board["record"]]
        gui = images[GUI_LOADER[soc][0]]
        try:
            machine = RecoveryMachine(soc, kernel, gui, payload)
            seed_storage(machine.storage, installer, usb)
            machine.start(scenarios(machine, usb))
            verify_fat(soc, kernel, gui, payload, installer, usb)
        except Exception as error:
            raise RuntimeError(f"JZ{soc} SD installer verification failed") from error
        checked.append(soc)
        print(f"JZ{soc}: stock SD boot, FAT16 install, desktop indexing and copy failure tests passed")

    (OUTPUT / "sd-install-verification.json").write_text(json.dumps({
        "sha256": {name: hashlib.sha256(blob).hexdigest() for name, blob in
                   ((RECOVERY, installer), (USB_BDA, usb), (SD_ZIP, archive.read_bytes()))},
        "usb_in_sd_archive": f"{SD_PROGRAMS}/{USB}",
        "firmware": checked,
        "checks": [
            "Stock recovery confirmation, C:\\程序 startup path, header validation and MIPS entry",
            "Application filtering, paging, navigation, GBK directory names and missing card",
            "Installation confirmation, exact file copy, case-insensitive conflict and temp collision",
            "Bad BDA, short write, readback mismatch, rename failure and media sync failures",
            "Installer return, stock volume sync and reboot request",
            "Real V3.20 FAT routines mount simulated A/B/SD sectors, install two files, "
            "then an independent FAT reader verifies the resulting A image",
            "Stock application scanner finds the 7-byte 三盘USB title alongside the previous app",
        ],
        "model": "Original MIPS recovery handler, loader, SD BDA and FAT driver. GUI and "
                 "physical hardware are simulated. Fault tests inject failures at FOPS.",
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
