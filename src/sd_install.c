#include <stddef.h>
#include <stdint.h>

enum { PATH_SIZE = 513, PAGE_SIZE = 12, CHUNK_SIZE = 4096 };
enum { FILE_OPEN = 0, FILE_CLOSE = 1, FILE_READ = 2, FILE_WRITE = 3,
       FILE_SEEK = 4, FILE_TELL = 5, FILE_REMOVE = 9, FILE_RENAME = 10,
       FIND_FIRST = 15, FIND_NEXT = 16, FIND_CLOSE = 17, DRIVE_SYNC = 24,
       FILE_ACCESS = 27, SD_PRESENT = 31 };
enum { GUI_SEND = 0x40 / 4, GUI_DIALOG = 0x264 / 4, GUI_END = 0x268 / 4,
       GUI_ENABLE = 0x94 / 4, GUI_DEFAULT = 0x270 / 4, GUI_ITEM = 0x27c / 4,
       GUI_MESSAGE = 0x2ac / 4 };
enum { MSG_CLOSE = 0x66, MSG_COMMAND = 0x120, MSG_INIT = 0x123,
       MSG_SET_TEXT = 0x134,
       LB_ADD = 0xf180, LB_RESET = 0xf184, LB_SELECT = 0xf186, LB_SELECTED = 0xf188 };
enum { FINISH = 2, INSTALL = 100, APPLICATIONS, LOCATION, STATUS, PARENT, PREVIOUS, NEXT };
enum { ATTR_DIRECTORY = 0x10, ATTR_VOLUME = 0x08 };

typedef uint32_t Window;
typedef int (*WindowProc)(Window, uint32_t, uint32_t, uint32_t);
typedef int (*SendMessage)(Window, uint32_t, uint32_t, uintptr_t);
typedef Window (*GetControl)(Window, int);
typedef int (*EnableControl)(Window, int);
typedef int (*MessageBox)(Window, const char *, const char *, unsigned);
typedef int (*EndDialog)(Window, int);
typedef void *(*OpenFile)(const char *, const char *);
typedef int (*CloseFile)(void *);
typedef size_t (*ReadFile)(void *, size_t, size_t, void *);
typedef size_t (*WriteFile)(const void *, size_t, size_t, void *);
typedef int (*SeekFile)(void *, int, int);
typedef int (*TellFile)(void *);
typedef int (*AccessPath)(const char *, int);
typedef int (*RemovePath)(const char *);
typedef int (*RenamePath)(const char *, const char *);
typedef int (*SyncDrive)(int);

struct FindResult {
    uint32_t cursor;
    uint32_t size;
    uint32_t attributes;
    uint16_t time;
    uint16_t date;
    int16_t drive;
    char name[0x20a];
    uint32_t reserved[11];
};
typedef int (*FindFirst)(const char *, unsigned, struct FindResult *);
typedef int (*FindMore)(struct FindResult *);
_Static_assert(offsetof(struct FindResult, name) == 0x12, "H2 find record");
_Static_assert(offsetof(struct FindResult, reserved) == 0x21c, "H2 find record tail");
_Static_assert(sizeof(struct FindResult) == 0x248, "H2 find record size");

struct Control {
    const char *class_name;
    uint32_t style;
    int x, y, width, height;
    int id;
    const char *caption;
    uint32_t data;
    uint32_t extended_style;
};

struct Dialog {
    uint32_t style, extended_style;
    int x, y, width, height;
    const char *caption;
    uint32_t icon, menu;
    unsigned control_count;
    const struct Control *controls;
    uint32_t data;
};
typedef int (*RunDialog)(struct Dialog *, Window, WindowProc, uint32_t);
_Static_assert(sizeof(struct Control) == 0x28 && sizeof(struct Dialog) == 0x30, "H2 dialog ABI");

struct Entry {
    char name[PATH_SIZE];
    int directory;
};

struct Browser {
    const uintptr_t *fs, *gui;
    char directory[PATH_SIZE];
    struct Entry entries[PAGE_SIZE];
    unsigned count, offset;
    int more;
    Window list;
    uint8_t read_buffer[CHUNK_SIZE];
    uint8_t verify_buffer[CHUNK_SIZE];
};

/* The stock BDA loader copies a flat image. Initialized storage is in that image. */
static struct Browser browser = { .directory = "C:\\程序\\" };
static const char root[] = "C:\\";
static const char install_directory[] = "A:\\应用\\程序\\";
static const char title[] = "SD 应用安装";

static int bind_services(uint32_t address)
{
    const volatile uint32_t *services = (const volatile uint32_t *)address;
    uint32_t gui = services[1];
    uint32_t fs = services[2];
    if ((gui == 0x8068ba30u && fs == 0x800d14d0u) ||
        (gui == 0x8067a9a0u && fs == 0x800d7240u)) {
        browser.fs = (const uintptr_t *)fs;
        browser.gui = (const uintptr_t *)gui;
        return 1;
    }
    return 0;
}

static size_t length_up_to(const char *text, size_t limit)
{
    size_t length = 0;
    while (length < limit && text[length])
        ++length;
    return length;
}

/* GCC can emit these calls for aggregate initialization in a freestanding build. */
void *memset(void *destination, int value, size_t size)
{
    uint8_t *out = destination;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)value;
    return destination;
}

void *memcpy(void *destination, const void *source, size_t size)
{
    uint8_t *out = destination;
    const uint8_t *in = source;
    for (size_t i = 0; i < size; ++i)
        out[i] = in[i];
    return destination;
}

static int append(char *dest, size_t capacity, const char *text)
{
    size_t base = length_up_to(dest, capacity);
    size_t size = length_up_to(text, capacity - base);
    if (size >= capacity - base)
        return 0;
    memcpy(dest + base, text, size + 1);
    return 1;
}

static int join(char *dest, size_t capacity, const char *directory, const char *name)
{
    dest[0] = 0;
    return append(dest, capacity, directory) && append(dest, capacity, name);
}

static int gbk_lead(unsigned char byte)
{
    return byte >= 0x81 && byte <= 0xfe;
}

static int is_component(const char *name, size_t size)
{
    if (!size || (name[0] == '.' && (size == 1 || (size == 2 && name[1] == '.'))))
        return 0;
    for (size_t i = 0; i < size; ++i) {
        unsigned char byte = (unsigned char)name[i];
        if (gbk_lead(byte)) {
            if (++i == size)
                return 0;
            unsigned char trail = (unsigned char)name[i];
            if (trail < 0x40 || trail == 0x7f || trail == 0xff)
                return 0;
        } else if (byte < 32 || byte == '\\' || byte == '/' || byte == ':' ||
                   byte == '*' || byte == '?' || byte == '"' || byte == '<' ||
                   byte == '>' || byte == '|') {
            return 0;
        }
    }
    return 1;
}

static unsigned char lower_ascii(unsigned char byte)
{
    return (byte >= 'A' && byte <= 'Z') ? byte + ('a' - 'A') : byte;
}

static int equal_name(const char *left, const char *right)
{
    while (*left && lower_ascii(*left) == lower_ascii(*right)) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static int same_bytes(const uint8_t *a, const uint8_t *b, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static void set_text(Window window, int id, const char *text)
{
    Window item = ((GetControl)browser.gui[GUI_ITEM])(window, id);
    ((SendMessage)browser.gui[GUI_SEND])(item, MSG_SET_TEXT, 0, (uintptr_t)text);
}

static void enable_control(Window window, int id, int enabled)
{
    Window item = ((GetControl)browser.gui[GUI_ITEM])(window, id);
    ((EnableControl)browser.gui[GUI_ENABLE])(item, enabled != 0);
}

static void collect_page(const char *pattern)
{
    unsigned skip = browser.offset;
    for (int folders = 1; folders >= 0 && !browser.more; --folders) {
        struct FindResult file = { .drive = -1 };
        unsigned mask = folders ? 0x37 : 0x27;
        int status = ((FindFirst)browser.fs[FIND_FIRST])(pattern, mask, &file);
        while (status >= 0) {
            size_t size = length_up_to(file.name, PATH_SIZE);
            int is_dir = (file.attributes & ATTR_DIRECTORY) != 0;
            if (size < PATH_SIZE && is_dir == folders && !(file.attributes & ATTR_VOLUME) &&
                is_component(file.name, size) &&
                (is_dir || (size > 4 && equal_name(file.name + size - 4, ".bda") &&
                            !equal_name(file.name, "H2_系统恢复.bda")))) {
                if (skip) {
                    --skip;
                } else if (browser.count == PAGE_SIZE) {
                    browser.more = 1;
                    break;
                } else {
                    struct Entry *entry = &browser.entries[browser.count++];
                    memcpy(entry->name, file.name, size + 1);
                    entry->directory = is_dir;
                }
            }
            status = ((FindMore)browser.fs[FIND_NEXT])(&file);
        }
        if (file.cursor)
            ((FindMore)browser.fs[FIND_CLOSE])(&file);
    }
}

static void refresh(Window window)
{
    SendMessage send = (SendMessage)browser.gui[GUI_SEND];
    send(browser.list, LB_RESET, 0, 0);
    browser.count = 0;
    browser.more = 0;
    char pattern[PATH_SIZE];
    int present = ((int (*)(void))browser.fs[SD_PRESENT])();
    if (present && join(pattern, sizeof(pattern), browser.directory, "*.*"))
        collect_page(pattern);

    char label[PATH_SIZE + 5];
    unsigned visible = 0;
    for (; visible < browser.count; ++visible) {
        const struct Entry *row = &browser.entries[visible];
        join(label, sizeof(label), row->directory ? "[+] " : "", row->name);
        if (send(browser.list, LB_ADD, 0, (uintptr_t)label) < 0)
            break;
    }
    browser.count = visible;
    set_text(window, LOCATION, browser.directory);
    set_text(window, STATUS, !present ? "请插入 SD 卡" :
             visible ? "选择应用或文件夹" : "此文件夹没有可安装的应用");
    enable_control(window, PARENT, browser.directory[3] != 0);
    enable_control(window, PREVIOUS, browser.offset != 0);
    enable_control(window, NEXT, browser.more);
    enable_control(window, INSTALL, visible != 0);
    if (visible)
        send(browser.list, LB_SELECT, 0, 0);
}

static uint32_t word_at(const uint8_t *value)
{
    return (uint32_t)value[0] | (uint32_t)value[1] << 8 |
           (uint32_t)value[2] << 16 | (uint32_t)value[3] << 24;
}

static int valid_bda(const uint8_t *header, uint32_t size)
{
    const uint32_t key = 0x44525744;
    uint32_t version = word_at(header + 8) ^ key;
    uint32_t offset = word_at(header + 20) ^ key;
    if ((word_at(header) ^ key) != 0x004b4242 ||
        (word_at(header + 4) ^ key) != 0x5d245562 || (version & 0x7fff) < 0x102 ||
        (word_at(header + 16) ^ key) != size - 4 || offset < 0x88 || offset >= size)
        return 0;

    uint32_t sum = 0;
    static const uint8_t key_bytes[] = "DWRD";
    for (size_t i = 0; i < 0x84; ++i)
        sum += i < 44 ? header[i] ^ key_bytes[i & 3] : header[i];
    return (word_at(header + 0x84) ^ 0x322d464b) == sum;
}

static int unused_temp(char path[PATH_SIZE])
{
    char name[] = "H2I00000.TMP";
    for (unsigned i = 0; i < 1000; ++i) {
        name[5] = '0' + i / 100;
        name[6] = '0' + (i / 10) % 10;
        name[7] = '0' + i % 10;
        join(path, PATH_SIZE, install_directory, name);
        if (((AccessPath)browser.fs[FILE_ACCESS])(path, 0) < 0)
            return 1;
    }
    return 0;
}

static int transfer(void *source, void *target, uint32_t remaining, int verify)
{
    ReadFile read = (ReadFile)browser.fs[FILE_READ];
    WriteFile write = (WriteFile)browser.fs[FILE_WRITE];
    while (remaining) {
        size_t count = remaining < CHUNK_SIZE ? remaining : CHUNK_SIZE;
        if (read(browser.read_buffer, 1, count, source) != count)
            return 0;
        if (verify) {
            if (read(browser.verify_buffer, 1, count, target) != count ||
                !same_bytes(browser.read_buffer, browser.verify_buffer, count))
                return 0;
        } else if (write(browser.read_buffer, 1, count, target) != count) {
            return 0;
        }
        remaining -= count;
    }
    return 1;
}

static const char *install(Window window, const char *source, const char *destination)
{
    OpenFile open = (OpenFile)browser.fs[FILE_OPEN];
    CloseFile close = (CloseFile)browser.fs[FILE_CLOSE];
    SeekFile seek = (SeekFile)browser.fs[FILE_SEEK];
    TellFile tell = (TellFile)browser.fs[FILE_TELL];
    AccessPath access = (AccessPath)browser.fs[FILE_ACCESS];
    SyncDrive sync = (SyncDrive)browser.fs[DRIVE_SYNC];

    if (access(destination, 0) >= 0)
        return "A 盘已有同名应用。";

    void *input = open(source, "rb");
    if (!input)
        return "无法读取 SD 卡上的应用。";

    int size = seek(input, 0, 2) < 0 ? -1 : tell(input);
    if (size <= 0x88 || seek(input, 0, 0) < 0 ||
        ((ReadFile)browser.fs[FILE_READ])(browser.read_buffer, 1, 0x88, input) != 0x88 ||
        !valid_bda(browser.read_buffer, (uint32_t)size)) {
        close(input);
        return "BDA 文件头或长度无效。";
    }

    char temporary[PATH_SIZE];
    if (!unused_temp(temporary)) {
        close(input);
        return "A 盘没有可用的临时文件名。";
    }
    set_text(window, STATUS, "正在复制和核对应用，请勿拔卡。");
    void *output = open(temporary, "wb");
    int copied = output && seek(input, 0, 0) >= 0 &&
                 transfer(input, output, (uint32_t)size, 0);
    if (output && close(output) < 0)
        copied = 0;

    int synced = copied && sync(0) == 0;
    int checked = 0;
    if (synced) {
        output = open(temporary, "rb");
        checked = output && seek(output, 0, 2) >= 0 && tell(output) == size &&
                  seek(output, 0, 0) >= 0 && seek(input, 0, 0) >= 0 &&
                  transfer(input, output, (uint32_t)size, 1);
        if (output && close(output) < 0)
            checked = 0;
    }
    close(input);

    if (checked && access(destination, 0) < 0 &&
        ((RenamePath)browser.fs[FILE_RENAME])(temporary, destination) == 0) {
        if (sync(0) != 0) {
            set_text(window, STATUS, "A 盘刷新未确认");
            return "文件已改名，但 A 盘刷新失败。";
        }
        set_text(window, STATUS, "安装完成。可继续安装，或点击完成重启。");
        return "已复制到 A 盘的应用\\程序目录。";
    }
    ((RemovePath)browser.fs[FILE_REMOVE])(temporary);
    sync(0);
    set_text(window, STATUS, "安装未完成");
    if (!copied)
        return "复制失败。请检查 SD 卡和 A 盘空间。";
    if (!synced)
        return "A 盘临时文件刷新失败。";
    if (!checked)
        return "临时文件回读核对失败。";
    return "无法将临时文件改名为应用文件。请检查 A 盘。";
}

static void open_selected(Window window)
{
    int selected = ((SendMessage)browser.gui[GUI_SEND])(browser.list, LB_SELECTED, 0, 0);
    if (selected < 0 || (unsigned)selected >= browser.count)
        return;
    const struct Entry *entry = &browser.entries[selected];
    MessageBox message = (MessageBox)browser.gui[GUI_MESSAGE];

    char path[PATH_SIZE];
    if (!join(path, sizeof(path), browser.directory, entry->name) ||
        (entry->directory && !append(path, sizeof(path), "\\"))) {
        message(window, "路径过长。", title, 0);
        return;
    }
    if (entry->directory) {
        memcpy(browser.directory, path, length_up_to(path, sizeof(path)) + 1);
        browser.offset = 0;
        refresh(window);
        return;
    }

    char destination[PATH_SIZE];
    if (!join(destination, sizeof(destination), install_directory, entry->name)) {
        message(window, "A 盘安装路径过长。", title, 0);
        return;
    }
    char prompt[PATH_SIZE + 40];
    join(prompt, sizeof(prompt), "安装到 A 盘？\n", entry->name);
    if (message(window, prompt, title, 2) == 6)
        message(window, install(window, path, destination), title, 0);
}

static void parent_directory(Window window)
{
    size_t previous = 2;
    size_t end = length_up_to(browser.directory, PATH_SIZE) - 1;
    for (size_t i = 3; i < end; ++i) {
        unsigned char byte = (unsigned char)browser.directory[i];
        if (gbk_lead(byte))
            ++i;
        else if (byte == '\\')
            previous = i;
    }
    browser.directory[previous + 1] = 0;
    browser.offset = 0;
    refresh(window);
}

static int window_proc(Window window, uint32_t message, uint32_t wparam, uint32_t lparam)
{
    if (message == MSG_INIT) {
        browser.list = ((GetControl)browser.gui[GUI_ITEM])(window, APPLICATIONS);
        if (browser.list)
            refresh(window);
        return 1;
    }
    if (message == MSG_CLOSE) {
        ((EndDialog)browser.gui[GUI_END])(window, FINISH);
        return 0;
    }
    if (message == MSG_COMMAND) {
        switch (wparam & 0xffff) {
        case FINISH:
            ((EndDialog)browser.gui[GUI_END])(window, FINISH);
            return 0;
        case INSTALL:
            open_selected(window);
            return 0;
        case PARENT:
            if (browser.directory[3])
                parent_directory(window);
            return 0;
        case PREVIOUS:
            if (browser.offset) {
                browser.offset -= PAGE_SIZE;
                refresh(window);
            }
            return 0;
        case NEXT:
            if (browser.more) {
                browser.offset += PAGE_SIZE;
                refresh(window);
            }
            return 0;
        }
    }
    return ((WindowProc)browser.gui[GUI_DEFAULT])(window, message, wparam, lparam);
}

#define VISIBLE 0x08000000u
#define FOCUSABLE (VISIBLE | 0x00010000u)
#define BUTTON(id, x, width, text) { "button", FOCUSABLE, x, 194, width, 28, id, text, 0, 0 }
static const struct Control controls[] = {
    { "static", VISIBLE, 12, 8, 428, 22, LOCATION, "", 0, 0 },
    { "listbox", FOCUSABLE | 0x00480001u, 12, 33, 428, 130, APPLICATIONS, "", 0, 0 },
    { "static", VISIBLE, 12, 170, 428, 20, STATUS, "", 0, 0 },
    BUTTON(PARENT, 12, 66, "上一级"),
    BUTTON(PREVIOUS, 82, 66, "上一页"),
    BUTTON(NEXT, 152, 66, "下一页"),
    BUTTON(INSTALL, 222, 122, "打开/安装"),
    BUTTON(FINISH, 348, 92, "完成"),
};

int bda_main(void)
{
    if (!bind_services(0x81c30000u) && !bind_services(0x83c30000u))
        return -1;

    /* A plain SD card starts here when the stock recovery dialog launches us. */
    if (((AccessPath)browser.fs[FILE_ACCESS])("C:\\程序", 0) < 0)
        memcpy(browser.directory, root, sizeof(root));
    struct Dialog dialog = {
        .style = 0x20c00000u,
        .x = 8, .y = 8, .width = 464, .height = 256,
        .caption = title,
        .control_count = sizeof(controls) / sizeof(controls[0]),
        .controls = controls,
    };
    return ((RunDialog)browser.gui[GUI_DIALOG])(&dialog, 0, window_proc, 0);
}
