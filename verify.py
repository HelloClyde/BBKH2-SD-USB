"""Run the final BDA and the stock H2 USB entry and MSC handlers in Unicorn."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_MIPS, UC_HOOK_CODE, UC_MODE_LITTLE_ENDIAN, UC_MODE_MIPS32
from unicorn.mips_const import (
    UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3,
    UC_MIPS_REG_CP0_STATUS, UC_MIPS_REG_PC, UC_MIPS_REG_RA, UC_MIPS_REG_SP, UC_MIPS_REG_V0,
)

from build import (BOARDS, DEFAULT_ZIP, EP1_PACKET_TABLE, KERNEL_BASE, ROOT, USB_BDA, USB_HEAP, USB_TITLE,
                   fingerprint, generated_usb_icons, mips_call, read_at, read_segments)
from sdk.h2_bda import HEADER_SIZE, ICON_SIZE


ENTRY = 0x81C30040
END = 0x81020000
SETUP = 0x81021000
DIALOG = 0x81022000
GUI = 0x81023000
WINDOW = 0x81024000
MESSAGE_QUEUE = 0x81025000
MESSAGE_SLOTS = 0x81025100
USB_CONNECT = 0x84B
BUFFER = 0x81200000
STACK = 0x81BF0000
ARGUMENTS = (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3)
SECTOR = 512
POWER = 0xB3040001
USB_COMMON_INTERRUPT = 0xB304000A
USB_INDEX = 0xB304000E
EP1_IN_MAX_PACKET = 0xB3040010
EP1_IN_CSR = 0xB3040012
EP1_OUT_MAX_PACKET = 0xB3040014
EP1_OUT_CSR = 0xB3040016
RESET_HEAP = 0x81029004
RESET_BLOCK = 0x81029020
FIRST_RESET_ISR = {
    4720: (0x80013754, 0x8017F3F9, 0x80170350, 0x8003F3FC, 0x80017E8C, 0x80013C48),
    4750: (0x800196B0, 0x80185C28, 0x801749A0, 0x800424C4, 0x8002044C, 0x80019BB8),
}
FIRST_RESET_MESSAGE = {4720: 0x800B4124, 4750: 0x800BAB30}

MSC = {
    4720: {
        "state": 0x80180D20, "bot": 0x800113E0, "control": 0x80013CDC,
        "udc_start": 0x80012240, "log": 0x80005048,
        "buffer": 0x80180D24, "out_ep": 0x80180D2C, "in_ep": 0x80180D30,
        "send": 0x80012CEC, "receive": 0x80012410, "queue_write": 0x800128B8,
        "bytes_ready": (0x80012C8C, 0x80012C98), "tx_busy": 0x800130D4,
        "probe_sd": 0x8003EB10,
        "sd_present": 0x801A81C4, "sd_size": 0x8017F52C, "sd_offset": 0x8017F528,
        "sd_protect": 0x8003ECD8,
        "media_read": 0x800232E8, "media_write": 0x800234BC,
    },
    4750: {
        "state": 0x801871E0, "bot": 0x80017980, "control": 0x80019F5C,
        "udc_start": 0x80018740, "log": 0x800228A4,
        "buffer": 0x801871F0, "out_ep": 0x801871E8, "in_ep": 0x801871EC,
        "send": 0x80018FC4, "receive": 0x80018910, "queue_write": 0x80018B9C,
        "bytes_ready": (0x80018F64, 0x80018F70), "tx_busy": 0x80019144,
        "sd_present": 0x8018A370, "sd_size": 0x80342200,
        "media_read": 0x8003C280, "media_write": 0x8003C6E0,
        "sd_read": 0x8003FB44, "sd_write": 0x8003FF00,
    },
}

GUI_LOADER = {
    soc: (desktop["record"], desktop["digest"], desktop["base"], validate)
    for soc, validate in ((4720, 0x80378980), (4750, 0x80367960))
    for desktop in (BOARDS[soc]["desktop"],)
}

USB_UI = {
    4720: {
        "post": 0x80531F18, "desktop_proc": 0x80383E88, "default_proc": 0x8051ED04,
        "pause": 0x80383764, "resume": 0x803837B8, "usb_window": 0x803F6E94,
        "cable_gpio": (0xB0010100, 0x40000),
    },
    4750: {
        "post": 0x80520ED8, "desktop_proc": 0x80372E78, "default_proc": 0x8050DCC4,
        "pause": 0x80372754, "resume": 0x803727A8, "usb_window": 0x803E5E84,
        "cable_gpio": (0xB0010200, 0x2000000),
    },
}


def read_payload(blob):
    header = bytearray(blob[:0x88])
    for i, value in enumerate(b"DWRD" * 11):
        header[i] ^= value
    signature, marker, version, _, length, offset, resources, first, second, _, _ = (
        struct.unpack_from("<11I", header)
    )
    checksum, = struct.unpack_from("<I", header, 0x84)
    assert (signature, marker, version) == (0x004B4242, 0x5D245562, 0x01000102)
    assert checksum ^ 0x322D464B == sum(header[:0x84])
    assert length + 4 == len(blob) and offset == resources + first + second
    assert (resources, first, second) == (0x88, 0x4BFC, 0x4BFC)
    assert len(blob) > offset
    return blob[offset:]


class Machine:
    def __init__(self, soc, stock, gui_image, payload, changes, *, first_reset=None):
        self.soc = soc
        self.stock = stock
        self.gui_image = gui_image
        self.config = MSC[soc]
        self.board = BOARDS[soc]
        self.desktop = self.board["desktop"]
        self.storage_patches = [patch for patch in changes if patch["address"] != self.desktop["prompt"]]
        self.desktop_patch, = [patch for patch in changes if patch["address"] == self.desktop["prompt"]]
        self.usb_ui = USB_UI[soc]
        self.ui_calls = []
        self.caps = (0x58000 if soc == 4720 else 0xCF800, 0x180000, 0x80000)
        self.sd_offset = 2048
        self.protected = 224 if soc == 4720 else 64
        self.state = self.config["state"]
        self.disk = {}
        self.calls = []
        self.messages = []
        self.incoming = bytearray()
        self.outgoing = []
        self.jobs = []
        self.protect_sd = False
        self.read_error = False
        self.cache_trace = None
        self.writeback_fault = None
        self.first_reset_patch = first_reset
        self.payload_size = len(payload)
        self.reset_code = bytes.fromhex(first_reset["code"]) if first_reset else b""
        self.reset_allocated = False
        self.reset_heap_fails = False
        self.reset_activity = None

        self.uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN)
        self.uc.mem_map(0, 64 * 1024 * 1024)
        self.uc.mem_map(0x10000000, 0x11000)
        self.uc.mem_map(0x13040000, 0x1000)
        self.uc.reg_write(UC_MIPS_REG_CP0_STATUS, 0x10000001)
        self.write(KERNEL_BASE, stock)
        self.write(self.desktop["base"], gui_image)
        self.write(ENTRY, payload)
        self.word(0x81C30004, GUI)
        self.word(GUI + 0x2AC, DIALOG)
        self.word(GUI + 0x3C, self.usb_ui["post"])
        self.word(self.desktop["window"], WINDOW)
        self.word(WINDOW, 0x00110001)
        self.word(WINDOW + 0xF0, MESSAGE_QUEUE)
        self.word(MESSAGE_QUEUE + 0x10, MESSAGE_SLOTS)
        self.word(MESSAGE_QUEUE + 0x14, 8)
        self.set_cable(False)
        self.word(self.config["buffer"], BUFFER)
        self.word(self.config["out_ep"], 1)
        self.word(self.config["in_ep"], 1)
        for drive in (0, 1):
            self.word(self.board["capacity_ab"] + 4 * drive, self.caps[drive])
        if soc == 4720:
            for drive in (0, 1):
                self.word(self.board["nand_capacity_ab"] + 4 * drive, self.caps[drive] + 32)
            self.word(self.config["sd_offset"], self.sd_offset)
        self.word(self.config["sd_size"], self.caps[2])
        self.set_sd(True)
        self.uc.hook_add(UC_HOOK_CODE, self.hook)

    def write(self, address, data):
        self.uc.mem_write(address & 0x1FFFFFFF, data)

    def read(self, address, size):
        return bytes(self.uc.mem_read(address & 0x1FFFFFFF, size))

    def word(self, address, value=None):
        if value is None:
            return struct.unpack("<I", self.read(address, 4))[0]
        self.write(address, struct.pack("<I", value))

    def set_sd(self, present):
        self.write(self.config["sd_present"], bytes([present]))

    def set_cable(self, connected):
        # Both original GPIO routines use an active-low USB detect pin.
        gpio, mask = self.usb_ui["cable_gpio"]
        self.word(gpio, 0 if connected else mask)

    def dispatch_usb_message(self):
        head = self.word(MESSAGE_QUEUE + 0x18)
        assert head != self.word(MESSAGE_QUEUE + 0x1C)
        message = struct.unpack("<4I", self.read(MESSAGE_SLOTS + head * 28, 16))
        assert message == (WINDOW, USB_CONNECT, 0, 0)
        self.word(MESSAGE_QUEUE + 0x18, (head + 1) % self.word(MESSAGE_QUEUE + 0x14))
        self.ui_calls.clear()
        self.call(self.usb_ui["desktop_proc"], *message)
        return self.ui_calls

    def ret(self, value=0):
        self.uc.reg_write(UC_MIPS_REG_V0, value & 0xFFFFFFFF)
        self.uc.reg_write(UC_MIPS_REG_PC, self.uc.reg_read(UC_MIPS_REG_RA))

    def sector(self, drive, lba):
        return self.disk.get((drive, lba), struct.pack("<II", drive, lba) * 64)

    def media(self, writing, drive, lba, count, buffer):
        assert drive in (0, 1, 2) and 0 < count <= 128
        assert 0 <= lba < self.caps[drive] and count <= self.caps[drive] - lba
        if writing and drive < 2:
            assert lba >= self.protected
        self.calls.append((writing, drive, lba, count))
        if not writing and self.read_error:
            self.ret(-1)
            return
        for n in range(count):
            if writing:
                self.disk[drive, lba + n] = self.read(buffer + SECTOR * n, SECTOR)
            else:
                self.write(buffer + SECTOR * n, self.sector(drive, lba + n))
        self.ret()

    def hook(self, uc, address, size, _):
        if address == END:
            uc.emu_stop()
            return
        if self.cache_trace is not None and address in self.board["cache_sync"]:
            assert uc.reg_read(UC_MIPS_REG_CP0_STATUS) & 1 == 0
            self.cache_trace.append(address)
            if address == self.board["cache_sync"][1] and self.writeback_fault:
                target, original = self.writeback_fault
                self.write(target, original)
                self.writeback_fault = None
        c = self.config
        a0, a1, a2, a3 = [uc.reg_read(reg) & 0xFFFFFFFF for reg in ARGUMENTS]
        allocate, release = USB_HEAP[self.soc]
        if self.first_reset_patch and address == allocate and a0 == len(self.reset_code) + 31:
            assert not self.reset_allocated and uc.reg_read(UC_MIPS_REG_CP0_STATUS) & 1
            self.reset_allocated = not self.reset_heap_fails
            self.ret(RESET_HEAP if self.reset_allocated else 0)
        elif self.first_reset_patch and address == release and a0 == RESET_HEAP:
            assert self.reset_allocated and uc.reg_read(UC_MIPS_REG_CP0_STATUS) & 1
            self.reset_allocated = False
            self.ret()
        elif self.reset_activity is not None and address == c["log"] and a0 == FIRST_RESET_MESSAGE[self.soc]:
            self.reset_activity.append("notice")
            self.ret()
        elif self.reset_activity is not None and address == FIRST_RESET_ISR[self.soc][3]:
            self.reset_activity.append("quiesce")
            self.ret()
        elif (self.reset_activity is not None and address == FIRST_RESET_ISR[self.soc][4]
              and uc.reg_read(UC_MIPS_REG_RA) == FIRST_RESET_ISR[self.soc][5]):
            self.reset_activity.append("notify")
            self.ret()
        elif address == DIALOG:
            self.messages.append(self.read(a1, 128).split(b"\0")[0].decode("gbk"))
            self.ret()
        elif address == self.desktop["message_box"]:
            self.ui_calls.append("confirmation")
            self.ret(7)
        elif address == self.usb_ui["default_proc"]:
            self.ret()
        elif address in (self.usb_ui["pause"], self.usb_ui["resume"], self.usb_ui["usb_window"]):
            self.ui_calls.append(address)
            self.ret()
        elif address == c["send"]:
            self.outgoing.append(self.read(a1, a2))
            self.ret(a2)
        elif address == c["receive"]:
            assert len(self.incoming) >= a2
            self.write(a1, bytes(self.incoming[:a2]))
            del self.incoming[:a2]
            self.ret(a2)
        elif address == c["queue_write"]:
            self.jobs.append((a0, self.read(a1, SECTOR * a3), a2, a3))
            self.ret()
        elif address in c["bytes_ready"]:
            self.ret(min(len(self.incoming), 0x10000))
        elif address in (c["log"], c["tx_busy"], c.get("probe_sd")):
            self.ret()
        elif address == c.get("sd_protect"):
            self.ret(int(self.protect_sd))
        elif self.soc == 4720 and address in (c["media_read"], c["media_write"]):
            assert self.word(0x80181844) == 1
            base = self.sd_offset if a0 == 2 else 32
            self.media(address == c["media_write"], a0, a1 - base, a2, a3)
        elif self.soc == 4750 and address in (c["media_read"], c["media_write"]):
            drive, base = (0, 0xF400) if a0 < 0xDEC00 else (1, 0xDEC00)
            self.media(address == c["media_write"], drive, a0 - base, a1, a2)
        elif self.soc == 4750 and address in (c["sd_read"], c["sd_write"]):
            self.media(address == c["sd_write"], 2, a0, a1, a2)

    def call(self, address, *args):
        self.uc.reg_write(UC_MIPS_REG_RA, END)
        self.uc.reg_write(UC_MIPS_REG_SP, STACK)
        for i, reg in enumerate(ARGUMENTS):
            self.uc.reg_write(reg, args[i] if i < len(args) else 0)
        self.uc.emu_start(address, END + 4, timeout=5_000_000, count=1_000_000)
        assert self.uc.reg_read(UC_MIPS_REG_PC) == END, f"Function at {address:#x} did not return"
        assert self.uc.reg_read(UC_MIPS_REG_SP) == STACK
        return self.uc.reg_read(UC_MIPS_REG_V0) & 0xFFFFFFFF

    def launch(self, expected, *, sync_passes=0):
        self.cache_trace = []
        saved_status = self.uc.reg_read(UC_MIPS_REG_CP0_STATUS)
        try:
            assert self.call(ENTRY) == expected & 0xFFFFFFFF
            assert self.cache_trace == list(self.board["cache_sync"]) * sync_passes
            assert self.uc.reg_read(UC_MIPS_REG_CP0_STATUS) == saved_status
        finally:
            self.cache_trace = None
        self.flush_translation_cache()

    def flush_translation_cache(self):
        self.uc.ctl_remove_cache(KERNEL_BASE, KERNEL_BASE + len(self.stock))
        start = self.desktop["base"]
        self.uc.ctl_remove_cache(start, start + len(self.gui_image))

    def check_ram(self, enabled, *, desktop_enabled=None, reset_enabled=None):
        # The rest of the extracted image includes the live MSC and FS globals.
        image = bytearray(self.stock[:0x40000])
        if enabled:
            for patch in self.storage_patches:
                offset = patch["address"] - KERNEL_BASE
                old = bytes.fromhex(patch["before"])
                new = bytes.fromhex(patch["after"])
                assert image[offset:offset + len(old)] == old
                image[offset:offset + len(new)] = new
        if reset_enabled is None:
            reset_enabled = enabled
        if self.first_reset_patch and reset_enabled:
            struct.pack_into("<I", image, self.first_reset_patch["address"] - KERNEL_BASE, mips_call(RESET_BLOCK))
            assert self.reset_allocated and self.read(RESET_BLOCK, len(self.reset_code)) == self.reset_code
        elif self.first_reset_patch:
            assert not self.reset_allocated
        assert self.read(KERNEL_BASE, len(image)) == image
        patch = self.desktop_patch
        if desktop_enabled is None:
            desktop_enabled = enabled
        expected = bytes.fromhex(patch["after" if desktop_enabled else "before"])
        assert self.read(patch["address"], len(expected)) == expected

    def control(self, request):
        self.outgoing.clear()
        self.write(SETUP, bytes.fromhex(request))
        self.call(self.config["control"], SETUP)
        return self.outgoing[:]

    def max_lun(self):
        payload, = self.control("a1fe000000000100")
        assert len(payload) == 1
        return payload[0]

    def descriptor(self):
        partial, = self.control("8006000100004000")
        full, = self.control("8006000100001200")
        assert len(full) == 18 and partial == full[:8]
        return full

    def connect(self):
        self.call(self.config["udc_start"])
        assert self.read(POWER, 1)[0] & 0x40
        assert self.word(self.config["in_ep"]) == self.word(self.config["out_ep"]) == 1

    def first_reset(self, *, negotiated_high_speed):
        isr, flag, stopped, *_ = FIRST_RESET_ISR[self.soc]
        power = b"\x70" if negotiated_high_speed else b"\x60"
        self.write(POWER, power)
        self.write(flag, b"\x01")
        self.word(stopped, 0)
        self.write(USB_COMMON_INTERRUPT, b"\x04")
        self.write(USB_INDEX, b"\0")
        for register in (EP1_IN_MAX_PACKET, EP1_OUT_MAX_PACKET, EP1_IN_CSR, EP1_OUT_CSR):
            self.write(register, b"\0\0")
        self.reset_activity = []
        try:
            self.call(isr)
            assert self.reset_activity == ["notice", "quiesce", "notify"]
        finally:
            self.reset_activity = None
        assert self.read(flag, 1) == b"\0" and self.read(POWER, 1) == power
        assert self.read(USB_INDEX, 1) == b"\0"

    def packet_sizes(self):
        descriptor, = self.control("8006000200002000")
        assert len(descriptor) == 32
        return (self.word(EP1_PACKET_TABLE[self.soc]),
                *[struct.unpack_from("<H", descriptor, offset)[0] for offset in (22, 29)],
                *[int.from_bytes(self.read(register, 2), "little")
                  for register in (EP1_IN_MAX_PACKET, EP1_OUT_MAX_PACKET)])

    def scsi(self, opcode, lun, lba=0, count=0, data=b""):
        self.outgoing.clear()
        self.calls.clear()
        self.jobs.clear()
        self.word(self.state, 0)
        cbw = bytearray(31)
        transfer = {0: 0, 0x03: 18, 0x12: 36, 0x1A: 8, 0x23: 12,
                    0x25: 8, 0x28: SECTOR * count, 0x2A: len(data)}[opcode]
        struct.pack_into("<III", cbw, 0, 0x43425355, 0x320, transfer)
        cbw[12:16] = bytes([0x80 if transfer and not data else 0, lun,
                            6 if opcode in (0, 0x03, 0x12, 0x1A) else 10, opcode])
        if opcode == 0x1A:
            cbw[17:20] = bytes([0x3F, 0, 8])
        elif opcode in (0x03, 0x12):
            cbw[19] = transfer
        elif opcode == 0x23:
            struct.pack_into(">H", cbw, 22, transfer)
        else:
            struct.pack_into(">I", cbw, 17, lba)
            struct.pack_into(">H", cbw, 22, count)
        self.incoming = bytearray(cbw + data)
        for _ in range(12):
            self.call(self.config["bot"])
            for drive, chunk, start, length in self.jobs:
                self.write(BUFFER, chunk)
                self.call(self.board["sections"][0][1], drive, BUFFER, start, length)
            self.jobs.clear()
            if self.outgoing and self.outgoing[-1].startswith(b"USBS"):
                break
        assert not self.incoming and self.outgoing
        csw = self.outgoing.pop()
        assert len(csw) == 13 and csw[:8] == struct.pack("<II", 0x53425355, 0x320)
        return b"".join(self.outgoing), csw[12]


def verify(machine):
    checks = []
    stock_with_sd = machine.descriptor()
    assert stock_with_sd[16] == 1
    stock_inquiry = machine.scsi(0x12, 0)
    stock_sense = machine.scsi(0x03, 0)
    assert len(stock_inquiry[0]) in (35, 36) and stock_inquiry[1] == 0
    assert len(stock_sense[0]) == 18 and stock_sense[1] == 0
    assert machine.max_lun() == 1
    machine.set_sd(False)
    stock_without_sd = machine.descriptor()
    assert stock_without_sd[16] == 0
    assert machine.max_lun() == 0
    machine.set_sd(True)
    checks.append("stock enumeration")

    reset = machine.first_reset_patch
    machine.connect()
    machine.first_reset(negotiated_high_speed=True)
    assert machine.packet_sizes() == (64, 64, 64, 0, 0)
    assert machine.read(EP1_IN_CSR, 2) == b"\0\0"
    machine.write(POWER, b"\0")
    checks.append("reproduce stock first-reset endpoint initialization failure")

    ui = machine.usb_ui
    native_usb = [ui["pause"], ui["usb_window"], ui["resume"]]
    machine.set_cable(True)
    assert machine.call(ui["post"], WINDOW, USB_CONNECT) == 0
    assert machine.dispatch_usb_message() == [ui["pause"], "confirmation", ui["resume"]]
    machine.set_cable(False)

    signature, _ = machine.board["guards"][0]
    instruction = machine.word(signature)
    machine.word(signature, instruction ^ 1)
    machine.launch(-1)
    assert machine.word(signature) == instruction ^ 1
    machine.word(signature, instruction)
    machine.check_ram(False)
    checks.append("firmware fingerprint refusal")

    entry = machine.storage_patches[0]
    machine.write(entry["address"], bytes.fromhex(entry["after"]))
    machine.launch(-3)
    assert machine.read(entry["address"], 4) == bytes.fromhex(entry["after"])
    machine.write(entry["address"], bytes.fromhex(entry["before"]))
    machine.check_ram(False)
    checks.append("partial patch refusal")

    machine.write(POWER, b"\x40")
    machine.launch(-2)
    machine.check_ram(False)
    machine.write(POWER, b"\x00")
    machine.word(machine.board["queued_writes"], 1)
    machine.launch(-2)
    machine.check_ram(False)
    machine.word(machine.board["queued_writes"], 0)
    checks.append("reject active USB and pending writes")

    machine.word(machine.board["capacity_ab"], 0)
    machine.launch(-4)
    machine.check_ram(False)
    machine.word(machine.board["capacity_ab"], machine.caps[0])
    checks.append("require initialized internal volumes")

    machine.reset_heap_fails = True
    machine.launch(-5)
    machine.reset_heap_fails = False
    machine.check_ram(False)
    checks.append("failed reset allocation leaves the stock USB code and mapping intact")

    machine.writeback_fault = (reset["address"], struct.pack("<I", reset["original"]))
    machine.launch(-5, sync_passes=2)
    machine.check_ram(False)
    checks.append("failed reset hook readback restores the original USB call and releases the heap")

    machine.writeback_fault = (entry["address"], bytes.fromhex(entry["before"]))
    machine.launch(-5, sync_passes=2)
    assert machine.writeback_fault is None
    machine.check_ram(False)
    checks.append("failed uncached readback rolls back through both stock cache routines")

    machine.messages.clear()
    machine.launch(1, sync_passes=1)
    machine.check_ram(True)
    checks.append("install RAM patches through stock data and instruction cache synchronization")
    assert machine.word(MESSAGE_QUEUE + 0x18) == machine.word(MESSAGE_QUEUE + 0x1C)
    assert not machine.messages
    machine.set_cable(True)
    assert machine.call(ui["post"], WINDOW, USB_CONNECT) == 0
    assert machine.dispatch_usb_message() == native_usb
    checks.append("launch before cable insertion opens the stock USB screen without confirmation")
    machine.launch(1)
    assert machine.dispatch_usb_message() == native_usb
    assert not machine.messages
    checks.append("relaunch with cable connected posts one event without rewriting the RAM patches")
    assert machine.call(ui["post"], WINDOW, USB_CONNECT) == 0
    machine.set_cable(False)
    assert machine.dispatch_usb_message() == [ui["pause"], ui["resume"]]
    checks.append("a queued connect event after cable removal leaves USB idle")

    payload = machine.read(ENTRY, machine.payload_size)
    machine.write(ENTRY, bytes(len(payload)))
    for high_speed, size in ((True, 512), (False, 64)):
        machine.connect()
        machine.first_reset(negotiated_high_speed=high_speed)
        assert machine.packet_sizes() == (size,) * 5
        assert struct.unpack("<H", machine.read(EP1_IN_CSR, 2))[0] == 0xB400
    machine.write(ENTRY, payload)
    machine.uc.ctl_remove_cache(ENTRY, ENTRY + len(payload))
    checks.append("restore negotiated packet sizes and IN DMA on the first high- or full-speed reset after overlay reuse")

    machine.connect()
    assert machine.descriptor() == stock_with_sd
    assert machine.max_lun() == 2
    machine.set_sd(False)
    assert machine.descriptor() == stock_without_sd
    assert machine.max_lun() == 1
    machine.set_sd(True)
    checks.append("stock USB controller startup and device descriptor, independent of GET_MAX_LUN")

    for drive, capacity in enumerate(machine.caps):
        assert machine.scsi(0x12, drive) == stock_inquiry
        assert machine.scsi(0, drive) == (b"", 0)
        assert machine.scsi(0x03, drive) == stock_sense
        formatted, format_status = machine.scsi(0x23, drive)
        assert format_status == 0 and len(formatted) == 12
        assert struct.unpack_from("<I", formatted, 4)[0] == capacity - 1
        assert machine.scsi(0x25, drive) == (struct.pack(">II", capacity - 1, SECTOR), 0)
        assert machine.scsi(0x1A, drive)[0][2] & 0x80 == 0
        assert machine.scsi(0x28, drive, 0, 1) == (machine.sector(drive, 0), 0)
        checks.append(f"LUN {drive} host probe from INQUIRY through the first sector read")
        start = capacity - 129
        payload = bytes([20 + drive]) * (129 * SECTOR)
        assert machine.scsi(0x2A, drive, start, 129, payload) == (b"", 0)
        assert machine.calls == [(True, drive, start, 128), (True, drive, start + 128, 1)]
        assert machine.scsi(0x28, drive, start, 129) == (payload, 0)
        assert machine.calls == [(False, drive, start, 128), (False, drive, start + 128, 1)]
        checks.append(f"LUN {drive} capacity, mode, 129-sector write and read through BOT")

        assert machine.scsi(0x2A, drive, capacity - 1, 2, b"w" * 1024) == (b"", 1)
        assert not machine.calls
        assert machine.scsi(0x28, drive, 0xFFFFFFFF, 1) == (bytes(SECTOR), 1)
        assert not machine.calls
        assert machine.scsi(0x2A, drive, capacity - 128, 129, payload) == (b"", 1)
        assert not machine.calls
        assert machine.scsi(0x2A, drive, 0xFFFFFF80, 129, payload) == (b"", 1)
        assert not machine.calls
        assert machine.scsi(0x28, drive, 0xFFFFFF80, 129) == (bytes(129 * SECTOR), 1)
        assert not machine.calls
        checks.append(f"LUN {drive} range and overflow rejection")

    for drive in (0, 1):
        # The stock internal writer skips the reserved sectors at the front.
        limit = machine.protected
        assert machine.scsi(0x2A, drive, limit - 1, 2, b"R" * 512 + b"F" * 512) == (b"", 0)
        assert machine.calls == [(True, drive, limit, 1)]
        assert machine.scsi(0x28, drive, limit, 1) == (b"F" * 512, 0)
        checks.append(f"LUN {drive} protected-prefix boundary preserves the drive and buffer")

    machine.set_sd(False)
    assert machine.scsi(0x28, 2, 0, 1) == (bytes(SECTOR), 1)
    assert not machine.calls
    machine.set_sd(True)
    assert machine.scsi(0x2A, 3, 0, 1, b"x" * SECTOR) == (b"", 1)
    assert not machine.calls
    checks.append("absent SD and invalid LUN rejection")

    machine.read_error = True
    assert machine.scsi(0x28, 0, 0, 1) == (bytes(SECTOR), 1)
    machine.read_error = False
    checks.append("read errors clear the transfer buffer and fail the CSW")

    if machine.soc == 4720:
        machine.protect_sd = True
        assert machine.scsi(0x1A, 2)[0][2] & 0x80
        assert machine.scsi(0x1A, 0)[0][2] & 0x80 == 0
        checks.append("SD write-protect bit follows the original card check")

    write_entry = machine.board["sections"][0][1]
    read_entry = machine.board["sections"][1][1]
    machine.calls.clear()
    assert machine.call(read_entry, 0, BUFFER, 0, 0) == 0
    assert machine.call(write_entry, 1, BUFFER, 0, 0) == 0
    assert not machine.calls
    checks.append("zero-sector transfers leave the media untouched")

    machine.write(machine.state + 0x28, b"\x01")
    machine.write(BUFFER, b"Q" * SECTOR)
    assert machine.call(write_entry, 1, BUFFER, 1000, 1) == 0
    assert machine.calls == [(True, 1, 1000, 1)]
    assert machine.sector(1, 1000) == b"Q" * SECTOR
    checks.append("a queued write survives a later command's CSW status")

    machine.write(POWER, b"\x00")
    for patch in [*machine.storage_patches, machine.desktop_patch]:
        machine.write(patch["address"], bytes.fromhex(patch["before"]))
    machine.word(reset["address"], reset["original"])
    machine.reset_allocated = False
    machine.flush_translation_cache()
    machine.check_ram(False)
    assert machine.max_lun() == 1
    assert machine.scsi(0x25, 0) == (struct.pack(">II", machine.caps[1] - 1, SECTOR), 0)
    checks.append("reloading stock RAM restores the original code and B/SD mapping")

    machine.set_cable(True)
    machine.launch(1, sync_passes=1)
    assert machine.dispatch_usb_message() == native_usb
    assert not machine.messages
    checks.append("first launch with a cable already connected opens the stock USB screen")

    machine.word(reset["address"], reset["original"])
    machine.reset_allocated = False
    machine.flush_translation_cache()
    machine.check_ram(True, reset_enabled=False)
    machine.launch(1, sync_passes=1)
    assert machine.dispatch_usb_message() == native_usb
    machine.check_ram(True)
    checks.append("upgrade an existing three-disk mapping with the first-reset fix")

    patch = machine.desktop_patch
    machine.write(patch["address"], bytes.fromhex(patch["before"]))
    machine.flush_translation_cache()
    machine.check_ram(True, desktop_enabled=False)
    machine.launch(1, sync_passes=1)
    assert machine.dispatch_usb_message() == native_usb
    machine.check_ram(True)
    checks.append("existing V2 storage mapping can be armed for direct connection")
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, default=DEFAULT_ZIP)
    parser.add_argument("--icon-font", type=Path)
    args = parser.parse_args()
    if not args.firmware:
        parser.error("--firmware requires the stock V3.20 recovery ZIP")
    records = {board["record"]: board["digest"] for board in BOARDS.values()}
    records.update({record: digest for record, digest, _, _ in GUI_LOADER.values()})
    images = read_segments(args.firmware, records)
    output = ROOT / "dist"
    blob = (output / USB_BDA).read_bytes()
    manifest = json.loads((output / "build.json").read_text(encoding="utf-8"))
    digest = hashlib.sha256(blob).hexdigest()
    assert manifest["sha256"] == digest
    payload = read_payload(blob)
    title = blob[0x2C:0x3C].split(b"\0", 1)[0]
    assert title == USB_TITLE.encode("gbk") and len(title) <= 8
    assert blob[HEADER_SIZE:HEADER_SIZE + 2 * ICON_SIZE] == b"".join(generated_usb_icons(args.icon_font))
    results = {}
    for soc, board in BOARDS.items():
        try:
            record, _, _, validate = GUI_LOADER[soc]
            kernel, desktop = images[board["record"]], images[record]
            changes = []
            for entry in manifest["patches"][str(soc)]:
                address, size = entry["address"], len(bytes.fromhex(entry["after"]))
                if address == board["desktop"]["prompt"]:
                    original = read_at(desktop, address, size, base=board["desktop"]["base"])
                else:
                    original = read_at(kernel, address, size)
                assert fingerprint(original) == entry["stock"]
                changes.append({**entry, "before": original.hex()})
            machine = Machine(soc, kernel, desktop, payload, changes,
                              first_reset=manifest["first_reset"][str(soc)])
            machine.write(SETUP, blob[:0x88])
            assert machine.call(validate, SETUP) == 1
            results[str(soc)] = ["stock GUI loader accepts the BDA header", *verify(machine)]
        except Exception as error:
            raise RuntimeError(f"JZ{soc} verification failed") from error
    (output / "verification.json").write_text(json.dumps({
        "sha256": digest,
        "checks": results,
        "model": "Stock MIPS desktop message posting and routing, USB cable check, UDC startup, control requests, "
                 "BOT, BDA, cache routines and volume I/O wrappers. USB window rendering, controller registers, "
                 "FIFO, write queue scheduling and media simulated.",
    }, indent=2) + "\n", encoding="utf-8")
    print("Passed " + ", ".join(f"{len(items)} JZ{soc} checks" for soc, items in results.items()))


if __name__ == "__main__":
    main()
