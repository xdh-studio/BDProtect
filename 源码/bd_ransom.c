#include "bd_common.h"
#include <shlobj.h>
#include <tlhelp32.h>

/* 勒索阻止（1.0.6）：在 桌面 / 文档 / C 盘根目录 释放隐藏探针文件
 *   test.txt（内容 "ok"）与 test.exe（运行后退出码为 0）。
 * 探针设置隐藏属性，用户不可见。周期校验：
 *   - test.txt 消失或内容不是 "ok"
 *   - test.exe 消失、被篡改或运行后退出码不是 0
 * 判定为勒索破坏后：从文件备份目录回滚用户文件，拦截记录中
 * 显示回滚成功的位置和文件，然后拉起蓝屏。
 */

#define PROBE_EXE_NAME  L"test.exe"
#define PROBE_TXT_NAME  L"test.txt"

static wchar_t g_probe_dirs[3][MAX_PATH];
static int g_probe_dir_count = 0;

BOOL bd_is_probe_path(const wchar_t* path)
{
    if (!path || !*path) return FALSE;
    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;
    if (_wcsicmp(base, PROBE_TXT_NAME) != 0 && _wcsicmp(base, PROBE_EXE_NAME) != 0)
        return FALSE;
    for (int i = 0; i < g_probe_dir_count; i++) {
        size_t l = wcslen(g_probe_dirs[i]);
        if (l > 0 && _wcsnicmp(path, g_probe_dirs[i], l) == 0 &&
            (path[l] == L'\\' || path[l] == 0))
            return TRUE;
    }
    return FALSE;
}

/* ---------- 运行时构造最小 PE：入口为 xor eax,eax; ret（退出码 0） ---------- */

static void put16(BYTE* p, WORD v)  { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE* p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static BOOL build_probe_exe(const wchar_t* path)
{
    BYTE img[0x400];
    ZeroMemory(img, sizeof(img));

    /* DOS 头 */
    put16(img + 0x00, 0x5A4D);          /* MZ */
    put32(img + 0x3C, 0x80);            /* e_lfanew */

    /* PE 签名 + COFF 头 */
    DWORD pe = 0x80;
    put32(img + pe, 0x00004550);        /* PE\0\0 */
    put16(img + pe + 4, 0x014C);        /* Machine: I386 */
    put16(img + pe + 6, 1);             /* NumberOfSections */
    put16(img + pe + 20, 0xE0);         /* SizeOfOptionalHeader */
    put16(img + pe + 22, 0x0102);       /* EXECUTABLE_IMAGE | 32BIT_MACHINE */

    /* Optional Header (PE32) */
    DWORD opt = pe + 24;
    put16(img + opt + 0, 0x10B);        /* Magic PE32 */
    img[opt + 2] = 14;                  /* MajorLinkerVersion */
    put32(img + opt + 4, 0x200);        /* SizeOfCode */
    put32(img + opt + 16, 0x1000);      /* AddressOfEntryPoint */
    put32(img + opt + 20, 0x1000);      /* BaseOfCode */
    put32(img + opt + 28, 0x400000);    /* ImageBase */
    put32(img + opt + 32, 0x1000);      /* SectionAlignment */
    put32(img + opt + 36, 0x200);       /* FileAlignment */
    put16(img + opt + 40, 4);           /* MajorOSVersion */
    put16(img + opt + 48, 4);           /* MajorImageVersion */
    put16(img + opt + 52, 4);           /* MajorSubsystemVersion */
    put32(img + opt + 56, 0x2000);      /* SizeOfImage */
    put32(img + opt + 60, 0x200);       /* SizeOfHeaders */
    put16(img + opt + 68, 2);           /* Subsystem: WINDOWS_GUI（不闪控制台） */
    put32(img + opt + 72, 0x100000);    /* SizeOfStackReserve */
    put32(img + opt + 76, 0x1000);      /* SizeOfStackCommit */
    put32(img + opt + 80, 0x100000);    /* SizeOfHeapReserve */
    put32(img + opt + 84, 0x1000);      /* SizeOfHeapCommit */

    /* Section Header: .text */
    DWORD sec = opt + 0xE0;
    memcpy(img + sec, ".text", 5);
    put32(img + sec + 8, 3);            /* VirtualSize */
    put32(img + sec + 12, 0x1000);      /* VirtualAddress */
    put32(img + sec + 16, 0x200);       /* SizeOfRawData */
    put32(img + sec + 20, 0x200);       /* PointerToRawData */
    put32(img + sec + 36, 0x60000020);  /* CODE | EXECUTE | READ */

    /* 代码：xor eax,eax ; ret */
    img[0x200] = 0x31; img[0x201] = 0xC0; img[0x202] = 0xC3;

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_HIDDEN, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, img, sizeof(img), &w, NULL) && w == sizeof(img);
    CloseHandle(h);
    return ok;
}

static BOOL write_probe_txt(const wchar_t* path)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_HIDDEN, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    const char* s = "ok";
    DWORD w = 0;
    BOOL ok = WriteFile(h, s, 2, &w, NULL) && w == 2;
    CloseHandle(h);
    return ok;
}

/* ---------- 探针校验 ---------- */

static BOOL probe_txt_ok(const wchar_t* path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char buf[8] = {0};
    DWORD r = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &r, NULL);
    CloseHandle(h);
    return r >= 2 && buf[0] == 'o' && buf[1] == 'k';
}

/* 注意：不再运行探针 test.exe 校验。
   原实现每次启动 test.exe，被其它安全软件拦下或自身被杀时会被
   当成“探针被破坏”，是勒索阻止误报的主要来源之一。
   现在只校验文件存在性与内容，零进程开销。 */

/* ---------- 回滚 + 蓝屏 ---------- */

/* 备份路径 → 原始路径：FileBackup\C_\Users\... → C:\Users\...
   （备份时仅把盘符冒号替换为下划线） */
static void backup_to_orig(const wchar_t* bakPath, wchar_t* orig, int cap)
{
    const wchar_t* rel = bakPath + wcslen(BD_FILE_BAK_DIR);
    if (*rel == L'\\') rel++;
    swprintf(orig, cap, L"%s", rel);
    /* 盘符后的 '_' 还原为 ':' */
    if (orig[1] == L'_') orig[1] = L':';
}

static int rollback_tree(const wchar_t* bakDir, int depth)
{
    if (depth > 8) return 0;
    wchar_t search[MAX_PATH * 2];
    swprintf(search, MAX_PATH * 2, L"%s\\*", bakDir);

    int restored = 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(search, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        wchar_t full[MAX_PATH * 2];
        swprintf(full, MAX_PATH * 2, L"%s\\%s", bakDir, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                restored += rollback_tree(full, depth + 1);
        } else {
            wchar_t orig[MAX_PATH * 2];
            backup_to_orig(full, orig, MAX_PATH * 2);
            SetFileAttributesW(orig, FILE_ATTRIBUTE_NORMAL);
            if (CopyFileW(full, orig, FALSE)) {
                wchar_t rec[MAX_PATH];
                wcsncpy(rec, orig, MAX_PATH - 1); rec[MAX_PATH - 1] = 0;
                bd_record_add(L"勒索阻止", rec, L"回滚成功");
                restored++;
            }
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return restored;
}

static void rollback_user_files(void)
{
    /* 从文件备份目录恢复桌面/文档/下载中被改动过的文件，
       拦截记录里写明回滚成功的位置 */
    wchar_t userProfile[MAX_PATH];
    if (!GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH)) return;

    static const wchar_t* dirs[] = { L"\\Desktop", L"\\Documents", L"\\Downloads" };
    int total = 0;

    /* 回滚是“自己写文件”，先打上自身忙碌标记，文件防护不会把这些写入当成勒索 */
    bd_self_busy(TRUE);

    for (int d = 0; d < 3; d++) {
        wchar_t bakRoot[MAX_PATH * 2];
        swprintf(bakRoot, MAX_PATH * 2, L"%s\\%s%s", BD_FILE_BAK_DIR, userProfile, dirs[d]);
        size_t bl = wcslen(BD_FILE_BAK_DIR) + 1;
        for (size_t i = bl; bakRoot[i]; i++)
            if (bakRoot[i] == L':') bakRoot[i] = L'_';
        total += rollback_tree(bakRoot, 0);
    }

    bd_self_busy(FALSE);

    if (total == 0)
        bd_record_add(L"勒索阻止", L"用户文件", L"无文件需要回滚");
    else
        bd_log(L"[Ransom] 已回滚 %d 个用户文件", total);
}

/* ---------- 探针补全 ---------- */

/* 把三个位置的探针补齐（缺哪个补哪个，已存在且内容正确则不覆盖） */
static void ensure_probes(void)
{
    bd_self_busy(TRUE);   /* 写探针文件是自己的动作，别让文件防护计数 */
    for (int i = 0; i < g_probe_dir_count; i++) {
        wchar_t txt[MAX_PATH], exe[MAX_PATH];
        swprintf(txt, MAX_PATH, L"%s\\%s", g_probe_dirs[i], PROBE_TXT_NAME);
        swprintf(exe, MAX_PATH, L"%s\\%s", g_probe_dirs[i], PROBE_EXE_NAME);

        BOOL txtOk = (GetFileAttributesW(txt) != INVALID_FILE_ATTRIBUTES) && probe_txt_ok(txt);
        if (!txtOk) write_probe_txt(txt);
        if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) build_probe_exe(exe);

        SetFileAttributesW(txt, FILE_ATTRIBUTE_HIDDEN);
        SetFileAttributesW(exe, FILE_ATTRIBUTE_HIDDEN);
    }
    bd_self_busy(FALSE);
}

/* ---------- 监控线程 ---------- */

static DWORD WINAPI ransom_watch_thread(LPVOID param)
{
    (void)param;
    BOOL wasOn = FALSE;

    while (1) {
        if (g_bPaused) { Sleep(1000); continue; }

        if (!g_bRansomPrt) {
            wasOn = FALSE;
            Sleep(1000);
            continue;
        }

        /* 刚打开开关：先把探针补全，再开始校验。
           否则“探针不存在”会被当成“探针被破坏”，一开就触发。 */
        if (!wasOn) {
            ensure_probes();
            bd_log(L"[Ransom] 已启用，探针已补全（%d 个位置）", g_probe_dir_count);
            Sleep(2000);
            wasOn = TRUE;
            continue;
        }

        Sleep(3000);

        for (int i = 0; i < g_probe_dir_count; i++) {
            wchar_t txt[MAX_PATH], exe[MAX_PATH];
            swprintf(txt, MAX_PATH, L"%s\\%s", g_probe_dirs[i], PROBE_TXT_NAME);
            swprintf(exe, MAX_PATH, L"%s\\%s", g_probe_dirs[i], PROBE_EXE_NAME);

            BOOL bad = FALSE;
            if (GetFileAttributesW(txt) == INVALID_FILE_ATTRIBUTES ||
                GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) {
                bad = TRUE;
                bd_log(L"[Ransom] 探针缺失: %s", g_probe_dirs[i]);
            } else if (!probe_txt_ok(txt)) {
                bad = TRUE;
                bd_log(L"[Ransom] 探针内容被改: %s", g_probe_dirs[i]);
            }

            if (!bad) continue;

            /* 探针被删除/篡改：一次就认定是勒索，立即回滚 + 急停。
               “开启开关瞬间探针还不存在”的情况已由上面的 ensure_probes 排除。 */
            bd_record_add(L"勒索阻止", g_probe_dirs[i], L"探针被破坏");
            rollback_user_files();
            bd_show_popup(L"勒索阻止",
                          L"检测到勒索软件破坏了安全探针！\n\n"
                          L"受影响的探针位置已记录，用户文件已尽量从备份回滚。\n"
                          L"系统将立即蓝屏以保护剩余数据。",
                          6, 5);   /* 5 秒后自动关闭并蓝屏 */
            bd_trigger_bsod();
            return 0;
        }
    }
    return 0;
}

void bd_ransom_monitor_start(void)
{
    wchar_t buf[MAX_PATH];

    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, buf)) &&
        g_probe_dir_count < 3) {
        wcsncpy(g_probe_dirs[g_probe_dir_count], buf, MAX_PATH - 1);
        g_probe_dirs[g_probe_dir_count][MAX_PATH - 1] = 0;
        g_probe_dir_count++;
    }
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, 0, buf)) &&
        g_probe_dir_count < 3) {
        wcsncpy(g_probe_dirs[g_probe_dir_count], buf, MAX_PATH - 1);
        g_probe_dirs[g_probe_dir_count][MAX_PATH - 1] = 0;
        g_probe_dir_count++;
    }
    wcscpy(g_probe_dirs[g_probe_dir_count], L"C:\\");
    g_probe_dir_count++;

    /* 启动时就把探针补齐，功能是否开启都放好，
       这样用户随时打开开关都不会因为“探针不存在”被误判 */
    ensure_probes();
    bd_log(L"[Ransom] 已在 %d 个位置释放探针文件", g_probe_dir_count);

    CreateThread(NULL, 0, ransom_watch_thread, NULL, 0, NULL);
}
