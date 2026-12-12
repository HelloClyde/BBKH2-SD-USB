#include "h2_sdk.h"

struct patch {
    uint32_t address;
    size_t words;
    uint32_t stock_digest;
    const uint32_t *replacement;
};

struct fingerprint {
    uint32_t address;
    size_t words;
    uint32_t digest;
};

struct usb_reset_patch {
    uint32_t address, original;
    const uint32_t *code;
    size_t words;
    uint32_t allocate, release;
};

struct firmware {
    const struct fingerprint *fingerprints;
    size_t fingerprint_count;
    const struct patch *patches;
    size_t patch_count;
    uint32_t capacity_ab;
    uint32_t nand_capacity_ab;
    uint32_t queued_writes;
    uint32_t writeback_data_cache;
    uint32_t invalidate_instruction_cache;
    const struct patch *desktop_usb_prompt;
    uint32_t cable_status;
    uint32_t desktop_window;
    struct usb_reset_patch reset;
};

#include "firmware.h"

enum { DESKTOP_USB_CONNECT = 0x84B };

static uint32_t load_word(uint32_t address)
{
    return *(const volatile uint32_t *)address;
}

static uint32_t digest_ram(uint32_t address, size_t words)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < words; ++i)
        hash = (hash ^ load_word(address + 4 * i)) * 16777619u;
    return hash;
}

static const struct firmware *detect_firmware(void)
{
    for (size_t i = 0; i < sizeof(firmwares) / sizeof(firmwares[0]); ++i) {
        const struct firmware *firmware = &firmwares[i];
        size_t j = 0;
        for (; j < firmware->fingerprint_count; ++j) {
            const struct fingerprint *part = &firmware->fingerprints[j];
            if (digest_ram(part->address, part->words) != part->digest)
                break;
        }
        if (j == firmware->fingerprint_count)
            return firmware;
    }
    return NULL;
}

static const volatile uint32_t *patch_source(const struct patch *patch)
{
    return (const volatile uint32_t *)(patch->address | 0x20000000u);
}

static int stock_patch(const struct patch *patch)
{
    return digest_ram(patch->address | 0x20000000u, patch->words) == patch->stock_digest;
}

static int patch_installed(const struct patch *patch)
{
    const volatile uint32_t *uncached = patch_source(patch);
    for (size_t i = 0; i < patch->words; ++i) {
        if (uncached[i] != patch->replacement[i])
            return 0;
    }
    return 1;
}

static int usb_busy(const struct firmware *firmware)
{
    /* The stock UDC asserts POWER.SOFTCONN while attached. */
    if (*(const volatile uint8_t *)0xb3040001u & 0x40u)
        return 1;
    for (size_t i = 0; i < 32; ++i) {
        if (load_word(firmware->queued_writes + 24 * i))
            return 1;
    }
    return 0;
}

static int volumes_ready(const struct firmware *firmware)
{
    uint32_t a = load_word(firmware->capacity_ab);
    uint32_t b = load_word(firmware->capacity_ab + 4);
    if (!a || !b)
        return 0;
    if (firmware->nand_capacity_ab) {
        uint32_t nand_a = load_word(firmware->nand_capacity_ab);
        uint32_t nand_b = load_word(firmware->nand_capacity_ab + 4);
        return nand_a > 32 && a <= nand_a - 32 && nand_b > 32 && b <= nand_b - 32;
    }
    /* The 4750L A volume spans [0xf400, 0xdec00) on the internal card. */
    return a == 0xcf800u;
}

static uint32_t lock_interrupts(void)
{
    uint32_t status;
    __asm__ volatile ("mfc0 %0, $12" : "=r" (status));
    __asm__ volatile ("mtc0 %0, $12\n\tnop\n\tnop\n\tnop"
                      :: "r" (status & ~1u) : "memory");
    return status;
}

static void unlock_interrupts(uint32_t status)
{
    __asm__ volatile ("mtc0 %0, $12\n\tnop\n\tnop\n\tnop"
                      :: "r" (status) : "memory");
}

static void write_patch(const struct patch *patch, const uint32_t *words)
{
    volatile uint32_t *target = (volatile uint32_t *)patch->address;
    for (size_t i = 0; i < patch->words; ++i)
        target[i] = words[i];
}

static uint32_t *apply_patch(const struct patch *patch, uint32_t *backup)
{
    const volatile uint32_t *source = patch_source(patch);
    for (size_t i = 0; i < patch->words; ++i)
        backup[i] = source[i];
    write_patch(patch, patch->replacement);
    return backup + patch->words;
}

static uint32_t *change_storage_mapping(const struct firmware *firmware, uint32_t *backup, int enable)
{
    for (size_t i = 0; i < firmware->patch_count; ++i) {
        const struct patch *patch = &firmware->patches[i];
        if (enable) {
            backup = apply_patch(patch, backup);
        } else {
            write_patch(patch, backup);
            backup += patch->words;
        }
    }
    return backup;
}

static void synchronize_code(const struct firmware *firmware)
{
    /* Use the same full-cache sequence the stock USB code uses on this board. */
    typedef void (*CacheSync)(void);
    ((CacheSync)firmware->writeback_data_cache)();
    ((CacheSync)firmware->invalidate_instruction_cache)();
    __asm__ volatile ("sync" ::: "memory");
}

static int valid_ram_address(uintptr_t address)
{
    return address >= 0x80004000u && address < 0x82000000u && !(address & 3u);
}

static int message(const uint8_t *text, int result)
{
    const H2Gui *gui = h2_gui();
    if (valid_ram_address((uintptr_t)gui) && valid_ram_address((uintptr_t)gui->message_box))
        gui->message_box(H2_DESKTOP, (const char *)text, (const char *)title, H2_MB_OK);
    return result;
}

static uint32_t reset_instruction(const uint32_t *address)
{
    return 0x0c000000u | (((uintptr_t)address >> 2) & 0x03ffffffu);
}

static int reset_memory(uint32_t address, size_t size)
{
    return valid_ram_address(address) && size <= 0x82000000u - address;
}

static uint32_t read_reset_instruction(const struct usb_reset_patch *reset)
{
    return load_word(reset->address | 0x20000000u);
}

static int reset_installed(const struct usb_reset_patch *reset)
{
    uint32_t instruction = read_reset_instruction(reset);
    uint32_t address = 0x80000000u | ((instruction & 0x03ffffffu) << 2);
    if (instruction >> 26 != 3u || !reset_memory(address, reset->words * sizeof(uint32_t)))
        return 0;
    const volatile uint32_t *uncached = (const volatile uint32_t *)(address | 0x20000000u);
    for (size_t i = 0; i < reset->words; ++i)
        if (uncached[i] != reset->code[i])
            return 0;
    return 1;
}

static void *copy_reset(const struct usb_reset_patch *reset, uint32_t **resident)
{
    size_t bytes = reset->words * sizeof(uint32_t) + 31;
    void *allocation = ((void *(*)(size_t))reset->allocate)(bytes);
    if (!allocation)
        return NULL;
    if (!reset_memory((uintptr_t)allocation, bytes)) {
        ((void (*)(void *))reset->release)(allocation);
        return NULL;
    }
    *resident = (uint32_t *)(((uintptr_t)allocation + 31u) & ~31u);
    for (size_t i = 0; i < reset->words; ++i)
        (*resident)[i] = reset->code[i];
    return allocation;
}

static int install_locked(const struct firmware *firmware, const uint32_t *resident)
{
    if (usb_busy(firmware))
        return -2;

    int original = 1;
    int installed = 1;
    for (size_t i = 0; i < firmware->patch_count; ++i) {
        const struct patch *patch = &firmware->patches[i];
        original &= stock_patch(patch);
        installed &= patch_installed(patch);
    }
    const struct patch *prompt = firmware->desktop_usb_prompt;
    int stock_prompt = stock_patch(prompt);
    if ((!original && !installed) ||
        (!stock_prompt && (original || !patch_installed(prompt))))
        return -3;
    if (!volumes_ready(firmware))
        return -4;

    const struct usb_reset_patch *reset = &firmware->reset;
    int stock_reset = read_reset_instruction(reset) == reset->original;
    if (!stock_reset && (original || !reset_installed(reset)))
        return -3;
    if (stock_reset && !resident)
        return -5;
    if (stock_reset)
        *(volatile uint32_t *)reset->address = reset_instruction(resident);

    /* Keep the live original words until uncached verification completes. */
    uint32_t backup[ROLLBACK_WORDS];
    uint32_t *prompt_backup = backup;
    if (original)
        prompt_backup = change_storage_mapping(firmware, backup, 1);
    if (stock_prompt)
        apply_patch(prompt, prompt_backup);
    if (original || stock_prompt || stock_reset)
        synchronize_code(firmware);

    int verified = patch_installed(prompt);
    for (size_t i = 0; i < firmware->patch_count; ++i) {
        const struct patch *patch = &firmware->patches[i];
        verified &= patch_installed(patch);
    }
    verified &= reset_installed(reset);
    if (!verified) {
        if (stock_reset)
            *(volatile uint32_t *)reset->address = reset->original;
        if (original)
            change_storage_mapping(firmware, backup, 0);
        if (stock_prompt)
            write_patch(prompt, prompt_backup);
        synchronize_code(firmware);
        return -5;
    }
    return 1;
}

static int install(const struct firmware *firmware)
{
    uint32_t *resident = NULL;
    const struct usb_reset_patch *reset = &firmware->reset;
    void *allocation = NULL;
    if (!usb_busy(firmware) && read_reset_instruction(reset) == reset->original)
        allocation = copy_reset(reset, &resident);
    uint32_t status = lock_interrupts();
    int result = install_locked(firmware, resident);
    int retained = resident && read_reset_instruction(reset) == reset_instruction(resident);
    unlock_interrupts(status);
    if (allocation && !retained)
        ((void (*)(void *))reset->release)(allocation);
    return result;
}

int bda_main(void)
{
    const struct firmware *firmware = detect_firmware();
    if (!firmware)
        return -1;

    const H2Gui *gui = h2_gui();
    H2Window desktop = load_word(firmware->desktop_window);
    if (!valid_ram_address(desktop) || !valid_ram_address((uintptr_t)gui) ||
        !valid_ram_address((uintptr_t)gui->post_message))
        return message(desktop_required, -6);

    int result = install(firmware);
    switch (result) {
    case -2: return message(disconnect, result);
    case -3: return message(mixed, result);
    case -4: return message(no_volumes, result);
    case -5: return message(restart, result);
    }

    typedef int (*CableStatus)(void);
    if (((CableStatus)firmware->cable_status)() &&
        gui->post_message(desktop, DESKTOP_USB_CONNECT, 0, 0) < 0)
        return message(connect_failed, -7);
    return 1;
}
