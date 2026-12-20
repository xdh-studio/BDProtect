#include "bd_common.h"
#include <tlhelp32.h>

/* 程序行为预判（1.0.6）：发现新启动的陌生程序时，解析其 PE 导入表，
 * 推断所需的权限与功能，弹窗展示给用户选择“继续运行 / 不运行”。
 * 选择结果持久化到 behavior_list.txt（路径<TAB>allow|deny），
 * 下次同一程序启动不再询问（deny 则直接结束进程）。
 */

#define BEHAVIOR_FILE  bd_cache_path(L"behavior_list.txt")
#define MAX_SEEN_PIDS  1024

static DWORD g_seen[MAX_SEEN_PIDS];
static int g_seen_count = 0;

/* 导入表 → 权限/功能描述 */
typedef struct { const char* dll; const char* func; const wchar_t* desc; } IMP_RULE;

static const IMP_RULE g_rules[] = {
    { "kernel32.dll", "CreateFile",            L"读写文件" },
    { "kernel32.dll", "WriteFile",             L"写入文件" },
    { "kernel32.dll", "DeleteFile",            L"删除文件" },
    { "kernel32.dll", "MoveFile",              L"移动/重命名文件" },
    { "kernel32.dll", "CreateProcess",         L"创建新进程" },
    { "kernel32.dll", "OpenProcess",           L"访问其他进程" },
    { "kernel32.dll", "VirtualAllocEx",        L"向其他进程写入内存（注入）" },
    { "kernel32.dll", "WriteProcessMemory",    L"向其他进程写入内存（注入）" },
    { "kernel32.dll", "CreateRemoteThread",    L"远程线程注入" },
    { "kernel32.dll", "RegSetValue",           L"修改注册表" },
    { "advapi32.dll", "RegSetValue",           L"修改注册表" },
    { "advapi32.dll", "RegCreateKey",          L"修改注册表" },
    { "advapi32.dll", "RegDeleteKey",          L"删除注册表项" },
    { "advapi32.dll", "CreateService",         L"安装系统服务/驱动" },
    { "advapi32.dll", "StartService",          L"启动系统服务" },
    { "advapi32.dll", "OpenSCManager",         L"访问服务控制管理器" },
    { "advapi32.dll", "AdjustTokenPrivileges", L"提升自身权限" },
    { "advapi32.dll", "LookupPrivilegeValue",  L"请求系统特权" },
    { "ws2_32.dll",   "socket",                L"建立网络连接" },
    { "ws2_32.dll",   "connect",               L"连接远程服务器" },
    { "ws2_32.dll",   "send",                  L"发送网络数据" },
    { "wininet.dll",  "InternetOpen",          L"访问互联网" },
    { "winhttp.dll",  "WinHttpOpen",           L"访问互联网" },
    { "user32.dll",   "SetWindowsHookEx",      L"键盘/鼠标钩子（可能记录输入）" },
    { "user32.dll",   "GetAsyncKeyState",      L"读取键盘输入" },
    { "gdi32.dll",    "BitBlt",                L"屏幕截图" },
    { "shell32.dll",  "ShellExecute",          L"启动外部程序" },
    { "ole32.dll",    "CoCreateInstance",      L"调用系统组件" },
    { "crypt32.dll",  "CryptEncrypt",          L"加密数据（勒索软件常见行为）" },
    { "bcrypt.dll",   "BCryptEncrypt",         L"加密数据（勒索软件常见行为）" },
    { "ntdll.dll",    "NtSetInformationProcess", L"底层进程操作" },
    { "ntdll.dll",    "NtWriteVirtualMemory",  L"底层内存写入（注入）" },
    { "psapi.dll",    "EnumProcesses",         L"枚举系统进程" },
    { "iphlpapi.dll", "GetAdaptersInfo",       L"读取网络配置" },
};

/* 解析 PE 导入表，生成权限描述文本。返回描述长度。 */
static int analyze_pe_imports(const wchar_t* path, wchar_t* out, int cap)
{
    out[0] = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    DWORD size = GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size < 0x400 || size > 200 * 1024 * 1024) {
        CloseHandle(h);
        return 0;
    }

    HANDLE map = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!map) { CloseHandle(h); return 0; }
    BYTE* base = (BYTE*)MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    if (!base) { CloseHandle(map); CloseHandle(h); return 0; }

    int len = 0;
    BOOL found[64] = {0};


    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) < size) {
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
        BOOL is64 = (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        DWORD impRva = is64
            ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress
            : nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        DWORD impSize = is64
            ? nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size
            : nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

        if (impRva && impRva < size) {
            /* 简单 RVA→文件偏移：遍历节表 */
            IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
            int secCount = nt->FileHeader.NumberOfSections;
            for (DWORD off = impRva; off < impRva + impSize && off + 20 <= size; ) {
                DWORD fileOff = 0;
                for (int s = 0; s < secCount; s++) {
                    if (off >= sec[s].VirtualAddress &&
                        off < sec[s].VirtualAddress + sec[s].Misc.VirtualSize) {
                        fileOff = sec[s].PointerToRawData + (off - sec[s].VirtualAddress);
                        break;
                    }
                }
                if (!fileOff || fileOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) > size) break;
                IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + fileOff);
                if (d->Name == 0 && d->OriginalFirstThunk == 0) break;

                /* DLL 名 */
                DWORD nameOff = 0;
                for (int s = 0; s < secCount; s++) {
                    if (d->Name >= sec[s].VirtualAddress &&
                        d->Name < sec[s].VirtualAddress + sec[s].Misc.VirtualSize) {
                        nameOff = sec[s].PointerToRawData + (d->Name - sec[s].VirtualAddress);
                        break;
                    }
                }
                const char* dllName = nameOff && nameOff < size ? (const char*)(base + nameOff) : "";

                /* 遍历 thunk */
                DWORD thunkRva = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk;
                DWORD thunkOff = 0;
                for (int s = 0; s < secCount; s++) {
                    if (thunkRva >= sec[s].VirtualAddress &&
                        thunkRva < sec[s].VirtualAddress + sec[s].Misc.VirtualSize) {
                        thunkOff = sec[s].PointerToRawData + (thunkRva - sec[s].VirtualAddress);
                        break;
                    }
                }
                if (thunkOff && thunkOff < size) {
                    int step = is64 ? 8 : 4;
                    for (DWORD t = thunkOff; t + step <= size; t += step) {
                        ULONGLONG val = is64
                            ? *(ULONGLONG*)(base + t)
                            : *(DWORD*)(base + t);
                        if (val == 0) break;
                        ULONGLONG ordFlag = is64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
                        if (val & ordFlag) continue;   /* 按序数导入，跳过 */
                        DWORD hintRva = (DWORD)val;
                        DWORD hintOff = 0;
                        for (int s = 0; s < secCount; s++) {
                            if (hintRva >= sec[s].VirtualAddress &&
                                hintRva < sec[s].VirtualAddress + sec[s].Misc.VirtualSize) {
                                hintOff = sec[s].PointerToRawData + (hintRva - sec[s].VirtualAddress);
                                break;
                            }
                        }
                        if (!hintOff || hintOff + 2 >= size) continue;
                        const char* func = (const char*)(base + hintOff + 2);

                        for (int r = 0; r < (int)(sizeof(g_rules) / sizeof(g_rules[0])); r++) {
                            if (found[r]) continue;
                            if (_stricmp(dllName, g_rules[r].dll) == 0 &&
                                strncmp(func, g_rules[r].func, strlen(g_rules[r].func)) == 0) {
                                found[r] = TRUE;
                                
                            }
                        }
                    }
                }
                off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
            }
        }
    }

    /* 生成描述 */
    for (int r = 0; r < (int)(sizeof(g_rules) / sizeof(g_rules[0])) && len < cap - 64; r++) {
        if (!found[r]) continue;
        BOOL dup = FALSE;
        for (int q = 0; q < r; q++)
            if (found[q] && wcscmp(g_rules[q].desc, g_rules[r].desc) == 0) { dup = TRUE; break; }
        if (dup) continue;
        wchar_t line[128];
        swprintf(line, 128, L"  - %s\n", g_rules[r].desc);
        wcsncpy(out + len, line, cap - len - 1);
        len += (int)wcslen(line);
    }

    UnmapViewOfFile(base);
    CloseHandle(map);
    CloseHandle(h);
    out[len] = 0;
    return len;
}

/* 查询历史选择：0 未记录 / 1 允许 / 2 拒绝 */
static int behavior_lookup(const wchar_t* path)
{
    FILE* f = _wfopen(BEHAVIOR_FILE, L"r, ccs=UTF-8");
    if (!f) return 0;
    wchar_t line[MAX_PATH + 16];
    int result = 0;
    while (fgetws(line, MAX_PATH + 16, f)) {
        wchar_t* tab = wcschr(line, L'\t');
        if (!tab) continue;
        *tab = 0;
        if (_wcsicmp(line, path) == 0) {
            result = (wcsncmp(tab + 1, L"deny", 4) == 0) ? 2 : 1;
            break;
        }
    }
    fclose(f);
    return result;
}

static void behavior_save(const wchar_t* path, BOOL allow)
{
    FILE* f = _wfopen(BEHAVIOR_FILE, L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"%s\t%s\n", path, allow ? L"allow" : L"deny"); fclose(f); }
}

static BOOL behavior_excluded(const wchar_t* image)
{
    if (bd_is_own_app_path(image)) return TRUE;
    if (bd_is_probe_path(image)) return TRUE;   /* 勒索探针 test.exe 由本软件拉起 */
    const wchar_t* base = wcsrchr(image, L'\\');
    base = base ? base + 1 : image;
    static const wchar_t* trusted[] = {
        L"System", L"Idle", L"csrss.exe", L"smss.exe", L"wininit.exe",
        L"winlogon.exe", L"services.exe", L"lsass.exe", L"svchost.exe",
        L"dwm.exe", L"explorer.exe", L"taskhostw.exe", L"RuntimeBroker.exe",
        L"conhost.exe", L"ctfmon.exe", L"sihost.exe", L"fontdrvhost.exe",
        L"SearchUI.exe", L"ShellExperienceHost.exe", L"ApplicationFrameHost.exe",
        L"dllhost.exe", L"WmiPrvSE.exe", L"spoolsv.exe", L"BDProtect.exe"
    };
    for (int i = 0; i < (int)(sizeof(trusted) / sizeof(trusted[0])); i++)
        if (_wcsicmp(base, trusted[i]) == 0) return TRUE;
    /* 系统目录下的程序不预判 */
    wchar_t winDir[MAX_PATH];
    if (GetWindowsDirectoryW(winDir, MAX_PATH) &&
        _wcsnicmp(image, winDir, wcslen(winDir)) == 0)
        return TRUE;
    return FALSE;
}

static BOOL seen_pid(DWORD pid)
{
    for (int i = 0; i < g_seen_count; i++)
        if (g_seen[i] == pid) return TRUE;
    return FALSE;
}

static void mark_seen(DWORD pid)
{
    if (g_seen_count >= MAX_SEEN_PIDS) g_seen_count = 0;
    g_seen[g_seen_count++] = pid;
}

static void handle_new_process(DWORD pid, const wchar_t* image)
{
    if (behavior_excluded(image)) return;

    int history = behavior_lookup(image);
    if (history == 1) return;                 /* 已允许，不再询问 */
    if (history == 2) {                       /* 已拒绝：映像拦截 + 结束 */
        bd_suspend_pid(pid);
        bd_kill_pid(pid);
        bd_set_ifeo_block(image, TRUE);       /* 映像劫持：以后再启动直接拦下 */
        bd_record_add(L"行为预判", image, L"已阻止运行");
        return;
    }

    /* 只冻结这一个相关进程（弹窗期间），解析导入表后询问用户 */
    bd_freeze_add_target(pid);
    bd_freeze_all();

    wchar_t perms[1024];
    int plen = analyze_pe_imports(image, perms, 1024);

    wchar_t text[1600];
    if (plen > 0)
        swprintf(text, 1600,
                 L"检测到陌生程序正在运行！\n\n程序：%s\n\n根据程序组成分析，它可能需要以下权限：\n%s\n是否允许其继续运行？（结果将保存，下次不再询问）",
                 image, perms);
    else
        swprintf(text, 1600,
                 L"检测到陌生程序正在运行！\n\n程序：%s\n\n未能分析出该程序的具体权限需求。\n是否允许其继续运行？（结果将保存，下次不再询问）",
                 image);

    /* 20 秒超时；超时按“同意/继续运行”处理，避免弹窗把程序卡死 */
    int r = bd_show_popup(L"程序行为预判", text, 9, 20);
    if (r == IDYES) {
        bd_thaw_all();
        behavior_save(image, TRUE);
        bd_record_add(L"行为预判", image, L"继续运行");
        bd_log(L"[Behavior] 允许运行: %s", image);
    } else {
        bd_kill_pid(pid);
        bd_thaw_all();
        bd_set_ifeo_block(image, TRUE);       /* 映像劫持：以后再启动直接拦下 */
        behavior_save(image, FALSE);
        bd_record_add(L"行为预判", image, L"不运行（已映像拦截）");
        bd_log(L"[Behavior] 已阻止并映像拦截: %s", image);
    }
}

static DWORD WINAPI behavior_watch_thread(LPVOID param)
{
    (void)param;
    while (1) {
        if (g_bPaused || !g_bBehaviorPrt) { Sleep(1000); continue; }
        Sleep(1000);

        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == INVALID_HANDLE_VALUE) continue;
        PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID <= 4) continue;
                if (seen_pid(pe.th32ProcessID)) continue;
                mark_seen(pe.th32ProcessID);

                wchar_t image[MAX_PATH] = {0};
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (h) {
                    DWORD sz = MAX_PATH;
                    QueryFullProcessImageNameW(h, 0, image, &sz);
                    CloseHandle(h);
                }
                if (!image[0]) continue;

                /* 启动静默期内的新进程只登记不弹窗（多为系统自启） */
                if (bd_popup_grace_active()) {
                    behavior_save(image, TRUE);
                    continue;
                }
                handle_new_process(pe.th32ProcessID, image);
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }
    return 0;
}

void bd_behavior_monitor_start(void)
{
    CreateThread(NULL, 0, behavior_watch_thread, NULL, 0, NULL);
}
