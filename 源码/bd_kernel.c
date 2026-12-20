#include "bd_common.h"
#include <fltuser.h>
#include <tlhelp32.h>
#include <shlobj.h>

/* 内核驱动客户端（1.0.6）：
 * 连接 BDProtect 内核驱动（BDkdrv.sys）的通信端口，处理两类事件：
 *   BD_EVENT_FILE  非系统程序写入未记录文件夹 → 弹窗询问（20 秒，
 *                  允许 / 不允许 / 永久允许；超时默认不允许），
 *                  选择结果持久化，同一程序再次访问同一文件夹不再询问。
 *   BD_EVENT_PROC  程序启动前云端病毒库比对（修复7），命中即弹窗
 *                  拦截运行 / 同意运行。
 *
 * 驱动不存在时自动尝试安装（需 BDkdrv.sys 与程序同目录，且系统
 * 允许加载该签名）。装不上则功能静默关闭，不影响其余防护。
 */

#define BD_PORT_NAME     L"\\BDProtectPort"
#define BD_MAX_PATH_K    512
#define BD_EVENT_FILE    1
#define BD_EVENT_PROC    2
#define BD_VERDICT_ALLOW        1
#define BD_VERDICT_DENY         2
#define BD_VERDICT_ALLOW_ALWAYS 3

#define PERM_FILE    bd_cache_path(L"kernel_allow.txt")    /* 永久允许的程序 */
#define RULES_FILE   bd_cache_path(L"kernel_rules.txt")    /* 程序+文件夹 规则 */

typedef struct {
    ULONG Type;
    ULONG ProcessId;
    ULONG Id;
    WCHAR Path[BD_MAX_PATH_K];
} BD_MESSAGE_K;

typedef struct {
    ULONG Id;
    ULONG Verdict;
} BD_REPLY_K;

/* 安装并启动内核驱动（尽力而为） */
static BOOL kernel_ensure_driver(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return FALSE;

    SC_HANDLE svc = OpenServiceW(scm, L"BDProtectKernel", SERVICE_ALL_ACCESS);
    if (!svc) {
        wchar_t sysPath[MAX_PATH];
        bd_get_app_file(L"BDkdrv.sys", sysPath, MAX_PATH);
        if (GetFileAttributesW(sysPath) == INVALID_FILE_ATTRIBUTES) {
            CloseServiceHandle(scm);
            return FALSE;
        }
        svc = CreateServiceW(scm, L"BDProtectKernel", L"BDProtect Kernel Guard",
                             SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                             SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                             sysPath, NULL, NULL, NULL, NULL, NULL);
    }
    BOOL ok = FALSE;
    if (svc) {
        if (StartServiceW(svc, 0, NULL) ||
            GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
            ok = TRUE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    bd_log(L"[Kernel] 驱动%s", ok ? L"已启动" : L"未能启动（功能关闭）");
    return ok;
}

static void pid_image(DWORD pid, wchar_t* out, int cap)
{
    out[0] = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    DWORD sz = cap;
    QueryFullProcessImageNameW(h, 0, out, &sz);
    CloseHandle(h);
}

/* 取路径的“文件夹键”：目录部分前 3 级，如 C:\Users\me\Desktop */
static void folder_key(const wchar_t* path, wchar_t* out, int cap)
{
    wcsncpy(out, path, cap - 1);
    out[cap - 1] = 0;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (slash) *slash = 0;
    int seps = 0;
    for (size_t i = 0; out[i]; i++) {
        if (out[i] == L'\\') {
            seps++;
            if (seps >= 3) { out[i] = 0; break; }
        }
    }
    CharLowerW(out);
}

static BOOL list_has(const wchar_t* file, const wchar_t* key)
{
    FILE* f = _wfopen(file, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    wchar_t line[1024];
    BOOL found = FALSE;
    while (fgetws(line, 1024, f)) {
        size_t l = wcslen(line);
        while (l > 0 && (line[l-1] == L'\r' || line[l-1] == L'\n')) line[--l] = 0;
        if (l && _wcsicmp(line, key) == 0) { found = TRUE; break; }
    }
    fclose(f);
    return found;
}

static void list_add(const wchar_t* file, const wchar_t* key)
{
    FILE* f = _wfopen(file, L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"%s\n", key); fclose(f); }
}

/* 规则键：image|folder → allow / deny */
static int rule_lookup(const wchar_t* image, const wchar_t* folder)
{
    FILE* f = _wfopen(RULES_FILE, L"r, ccs=UTF-8");
    if (!f) return 0;
    wchar_t line[1200];
    int result = 0;
    while (fgetws(line, 1200, f)) {
        wchar_t* t1 = wcschr(line, L'\t');
        if (!t1) continue;
        *t1 = 0;
        wchar_t* t2 = wcschr(t1 + 1, L'\t');
        if (!t2) continue;
        *t2 = 0;
        if (_wcsicmp(line, image) == 0 && _wcsicmp(t1 + 1, folder) == 0) {
            result = (wcsncmp(t2 + 1, L"deny", 4) == 0) ? 2 : 1;
            break;
        }
    }
    fclose(f);
    return result;
}

static void rule_save(const wchar_t* image, const wchar_t* folder, BOOL allow)
{
    FILE* f = _wfopen(RULES_FILE, L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"%s\t%s\t%s\n", image, folder, allow ? L"allow" : L"deny"); fclose(f); }
}

static BOOL kernel_excluded(const wchar_t* image)
{
    if (!image[0]) return TRUE;
    if (bd_is_own_app_path(image)) return TRUE;
    const wchar_t* base = wcsrchr(image, L'\\');
    base = base ? base + 1 : image;
    static const wchar_t* trusted[] = {
        L"System", L"csrss.exe", L"smss.exe", L"wininit.exe", L"winlogon.exe",
        L"services.exe", L"lsass.exe", L"svchost.exe", L"explorer.exe",
        L"taskhostw.exe", L"RuntimeBroker.exe", L"dwm.exe", L"BDProtect.exe",
        L"SearchIndexer.exe", L"MsMpEng.exe"
    };
    for (int i = 0; i < (int)(sizeof(trusted) / sizeof(trusted[0])); i++)
        if (_wcsicmp(base, trusted[i]) == 0) return TRUE;
    return FALSE;
}

/* 文件写入事件裁决 */
static ULONG handle_file_event(DWORD pid, const wchar_t* path)
{
    wchar_t image[MAX_PATH];
    pid_image(pid, image, MAX_PATH);
    if (kernel_excluded(image)) return BD_VERDICT_ALLOW;

    /* 永久允许的程序 */
    if (list_has(PERM_FILE, image)) return BD_VERDICT_ALLOW;

    wchar_t folder[512];
    folder_key(path, folder, 512);

    int rule = rule_lookup(image, folder);
    if (rule == 1) return BD_VERDICT_ALLOW;
    if (rule == 2) return BD_VERDICT_DENY;

    /* 未记录文件夹：弹窗询问（挂起目标进程，20 秒超时默认不允许） */
    bd_suspend_pid(pid);
    wchar_t text[1400];
    swprintf(text, 1400,
             L"检测到程序试图写入未记录的文件夹！\n\n程序：%s\n目标：%s\n\n"
             L"[允许] 本次允许，并记住此程序可访问该文件夹\n"
             L"[永久允许] 该程序以后可访问任意文件夹\n"
             L"[不允许] 撤销本次写入（超时同）",
             image, path);
    int r = bd_show_popup(L"程序读写限制", text, 7, 20);
    bd_resume_pid(pid);

    if (r == IDYES) {
        rule_save(image, folder, TRUE);
        bd_record_add(L"读写限制", path, L"允许");
        bd_log(L"[Kernel] 允许写入: %s -> %s", image, path);
        return BD_VERDICT_ALLOW;
    }
    if (r == IDRETRY) {
        list_add(PERM_FILE, image);
        bd_record_add(L"读写限制", image, L"永久允许");
        bd_log(L"[Kernel] 永久允许: %s", image);
        return BD_VERDICT_ALLOW_ALWAYS;
    }
    /* 不允许 / 超时 */
    rule_save(image, folder, FALSE);
    bd_record_add(L"读写限制", path, L"已撤销");
    bd_log(L"[Kernel] 已拒绝写入: %s -> %s", image, path);
    return BD_VERDICT_DENY;
}

/* 进程启动事件：启动前云端病毒库比对（修复7） */
static ULONG handle_proc_event(DWORD pid, const wchar_t* path)
{
    (void)pid;
    if (!g_bCloudPrt) return BD_VERDICT_ALLOW;   /* 未启用云端比对时不拦启动 */
    if (bd_is_own_path(path)) return BD_VERDICT_ALLOW;
    if (bd_is_probe_path(path)) return BD_VERDICT_ALLOW;

    wchar_t virus[128] = {0};
    int level = bd_cloud_check_file(path, virus, 128);
    if (level == 0) return BD_VERDICT_ALLOW;

    /* 命中病毒库：弹窗（复用云端拦截样式，超时默认拦截） */
    wchar_t text[1200];
    unsigned long long size = 0;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(path, GetFileExInfoStandard, &fad))
        size = ((unsigned long long)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    swprintf(text, 1200,
             L"%s%s病毒！\n\n程序：%s\n大小：%llu 字节\n\n程序即将启动，是否允许运行？",
             level == 1 ? L"已发现" : L"疑似", virus, path, size);
    int r = bd_show_popup(L"启动前病毒检查", text, 5, level == 1 ? 3 : 15);
    if (r == IDYES || r == BD_POPUP_SUPPRESSED) {
        bd_record_add(L"云端病毒库", path, L"拦截运行");
        bd_set_ifeo_block(path, TRUE);
        bd_log(L"[Kernel] 启动前拦截: %s", path);
        return BD_VERDICT_DENY;
    }
    bd_record_add(L"云端病毒库", path, L"同意运行");
    return BD_VERDICT_ALLOW;
}

static DWORD WINAPI kernel_client_thread(LPVOID param)
{
    (void)param;

    if (!kernel_ensure_driver()) {
        bd_log(L"[Kernel] 内核驱动不可用，改用用户态读写限制");
        bd_rwlimit_user_start();
        return 0;
    }

    HANDLE port = NULL;
    HRESULT hr = FilterConnectCommunicationPort(BD_PORT_NAME, 0, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        bd_log(L"[Kernel] 无法连接驱动端口 (0x%08lx)，改用用户态读写限制", hr);
        bd_rwlimit_user_start();
        return 0;
    }
    bd_log(L"[Kernel] 已连接内核驱动");

    /* 消息缓冲必须按 FILTER_MESSAGE_HEADER 对齐分配 */
    for (;;) {
        if (g_bPaused || !g_bKernelPrt) { Sleep(500); continue; }

        BYTE buf[sizeof(FILTER_MESSAGE_HEADER) + sizeof(BD_MESSAGE_K)];
        hr = FilterGetMessage(port, (PFILTER_MESSAGE_HEADER)buf, sizeof(buf), NULL);
        if (FAILED(hr)) { Sleep(500); continue; }

        PFILTER_MESSAGE_HEADER hdr = (PFILTER_MESSAGE_HEADER)buf;
        BD_MESSAGE_K* msg = (BD_MESSAGE_K*)(hdr + 1);

        ULONG verdict = BD_VERDICT_ALLOW;
        if (msg->Type == BD_EVENT_FILE) {
            verdict = handle_file_event(msg->ProcessId, msg->Path);
        } else if (msg->Type == BD_EVENT_PROC) {
            verdict = handle_proc_event(msg->ProcessId, msg->Path);
        }

        /* 回复缓冲：FILTER_REPLY_HEADER + 裁决体 */
        struct {
            FILTER_REPLY_HEADER hdr;
            BD_REPLY_K body;
        } reply;
        reply.hdr.Status = 0;
        reply.hdr.MessageId = hdr->MessageId;
        reply.body.Id = msg->Id;
        reply.body.Verdict = verdict;
        FilterReplyMessage(port, (PFILTER_REPLY_HEADER)&reply, sizeof(reply));
    }
    return 0;
}

void bd_kernel_monitor_start(void)
{
    CreateThread(NULL, 0, kernel_client_thread, NULL, 0, NULL);
}

/* =====================================================================
 * “程序读写限制”的用户态实现（2.0.1）
 * 内核驱动（BDkdrv.sys）无法提供时的替代方案：
 *   1. 对受保护目录（桌面 / 文档 / 下载）做目录变更监视（ReadDirectoryChangesW）
 *   2. 出现可疑扩展名的新建/改名/修改时，用 Restart Manager 反查“谁在写”
 *   3. 写入程序未记录 → 挂起进程 + 弹窗（允许 / 永久允许 / 不允许，20 秒默认不允许）
 *      允许 → 记住“程序+文件夹”；不允许 → 结束进程并删除刚写入的文件
 * 局限（必须说明）：用户态只能在写入发生后撤销，做不到内核那样
 * “写入动作本身被拒绝”；对内存中已加载的内容无效。
 * ===================================================================== */

#include <restartmanager.h>

#define RW_MAX_ROOTS     3
#define RW_RISKY_MAX     26

static const wchar_t* g_rwRiskyExt[] = {
    L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".pdf",
    L".txt", L".rtf", L".odt", L".csv",
    L".jpg", L".jpeg", L".png", L".bmp", L".gif", L".psd", L".raw",
    L".zip", L".rar", L".7z", L".tar", L".gz",
    L".mp4", L".avi", L".mp3"
};

static BOOL rw_risky_path(const wchar_t* path)
{
    const wchar_t* dot = wcsrchr(path, L'.');
    if (!dot) return FALSE;
    for (int i = 0; i < (int)(sizeof(g_rwRiskyExt) / sizeof(g_rwRiskyExt[0])); i++)
        if (_wcsicmp(dot, g_rwRiskyExt[i]) == 0) return TRUE;
    return FALSE;
}

/* 用 Restart Manager 反查正在使用某文件的进程（返回找到的个数） */
static int rm_find_writer(const wchar_t* file, DWORD* out, int cap)
{
    DWORD  session = 0;
    WCHAR  key[CCH_RM_SESSION_KEY + 1] = {0};
    int    found = 0;

    if (RmStartSession(&session, 0, key) != ERROR_SUCCESS) return 0;

    LPCWSTR files[1] = { file };
    if (RmRegisterResources(session, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS) {
        UINT needed = 0, count = 0;
        RM_PROCESS_INFO* info = NULL;
        DWORD reboot = 0;
        DWORD rc = RmGetList(session, &needed, &count, NULL, &reboot);
        if (rc == ERROR_MORE_DATA && needed > 0) {
            info = (RM_PROCESS_INFO*)malloc(sizeof(RM_PROCESS_INFO) * needed);
            if (info) {
                count = needed;
                if (RmGetList(session, &needed, &count, info, &reboot) == ERROR_SUCCESS) {
                    for (UINT i = 0; i < count && found < cap; i++)
                        out[found++] = info[i].Process.dwProcessId;
                }
                free(info);
            }
        }
    }
    RmEndSession(session);
    return found;
}

/* 单个目录的监视线程 */
typedef struct { wchar_t dir[MAX_PATH]; } RW_ROOT;

static DWORD WINAPI rw_root_thread(LPVOID param)
{
    RW_ROOT* root = (RW_ROOT*)param;
    const DWORD bufsz = 64 * 1024;
    BYTE* buf = (BYTE*)malloc(bufsz);
    if (!buf) return 0;

    for (;;) {
        if (g_bPaused || !g_bKernelPrt) { Sleep(1000); continue; }

        HANDLE h = CreateFileW(root->dir, FILE_LIST_DIRECTORY,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(3000); continue; }

        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

        for (;;) {
            if (g_bPaused || !g_bKernelPrt) { Sleep(1000); continue; }

            DWORD ret = 0;
            ResetEvent(ov.hEvent);
            if (!ReadDirectoryChangesW(h, buf, bufsz, TRUE,
                                       FILE_NOTIFY_CHANGE_FILE_NAME |
                                       FILE_NOTIFY_CHANGE_LAST_WRITE |
                                       FILE_NOTIFY_CHANGE_SIZE,
                                       &ret, &ov, NULL)) break;

            if (WaitForSingleObject(ov.hEvent, 3000) != WAIT_OBJECT_0) continue;
            if (!GetOverlappedResult(h, &ov, &ret, FALSE) || ret == 0) continue;

            BYTE* p = buf;
            for (;;) {
                FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)p;
                DWORD act = fni->Action;

                if (act == FILE_ACTION_ADDED || act == FILE_ACTION_RENAMED_NEW_NAME ||
                    act == FILE_ACTION_MODIFIED) {

                    wchar_t full[MAX_PATH];
                    int n = (int)(fni->FileNameLength / sizeof(wchar_t));
                    if (n > MAX_PATH - 2) n = MAX_PATH - 2;
                    wmemcpy(full, fni->FileName, n);
                    full[n] = 0;

                    wchar_t path[MAX_PATH * 2];
                    swprintf(path, MAX_PATH * 2, L"%s\\%s", root->dir, full);

                    if (rw_risky_path(path) &&
                        GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES &&
                        !(GetFileAttributesW(path) & FILE_ATTRIBUTE_DIRECTORY) &&
                        !bd_is_own_path(path) && !bd_is_probe_path(path)) {

                        DWORD pids[8];
                        int cnt = rm_find_writer(path, pids, 8);
                        for (int i = 0; i < cnt; i++) {
                            if (pids[i] == GetCurrentProcessId()) continue;
                            wchar_t image[MAX_PATH] = {0};
                            pid_image(pids[i], image, MAX_PATH);
                            if (!image[0] || kernel_excluded(image)) continue;
                            if (list_has(PERM_FILE, image)) continue;

                            wchar_t folder[512];
                            folder_key(path, folder, 512);
                            int rule = rule_lookup(image, folder);
                            if (rule == 1) continue;

                            if (rule == 2) {
                                bd_kill_pid(pids[i]);
                                bd_record_add(L"读写限制", path, L"已阻止");
                                continue;
                            }

                            bd_suspend_pid(pids[i]);
                            wchar_t text[1400];
                            swprintf(text, 1400,
                                     L"检测到程序正在写入受保护目录！\n\n程序：%s\n目标：%s\n\n"
                                     L"[允许] 本次允许，并记住此程序可写入该目录\n"
                                     L"[永久允许] 该程序以后可写入任意目录\n"
                                     L"[不允许] 结束该程序并删除刚写入的文件（超时同）",
                                     image, path);
                            int r = bd_show_popup(L"程序读写限制", text, 7, 20);
                            bd_resume_pid(pids[i]);

                            if (r == IDYES) {
                                rule_save(image, folder, TRUE);
                                bd_record_add(L"读写限制", path, L"允许");
                            } else if (r == IDRETRY) {
                                list_add(PERM_FILE, image);
                                bd_record_add(L"读写限制", image, L"永久允许");
                            } else {
                                rule_save(image, folder, FALSE);
                                bd_kill_pid(pids[i]);
                                if (act != FILE_ACTION_MODIFIED) DeleteFileW(path);
                                bd_record_add(L"读写限制", path, L"已撤销");
                            }
                            break;
                        }
                    }
                }

                if (fni->NextEntryOffset == 0) break;
                p += fni->NextEntryOffset;
            }
        }
        CloseHandle(ov.hEvent);
        CloseHandle(h);
        Sleep(2000);
    }
    return 0;
}

static BOOL g_rwUserStarted = FALSE;

void bd_rwlimit_user_start(void)
{
    if (g_rwUserStarted) return;
    g_rwUserStarted = TRUE;

    static RW_ROOT roots[RW_MAX_ROOTS];
    int n = 0;
    wchar_t buf[MAX_PATH];

    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, buf))) {
        wcscpy(roots[n].dir, buf);
        CreateThread(NULL, 0, rw_root_thread, &roots[n], 0, NULL);
        n++;
    }
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, 0, buf))) {
        wcscpy(roots[n].dir, buf);
        CreateThread(NULL, 0, rw_root_thread, &roots[n], 0, NULL);
        n++;
    }
    /* 下载目录不是 CSIDL，直接拼 */
    wchar_t profile[MAX_PATH];
    if (GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH)) {
        swprintf(roots[n].dir, MAX_PATH, L"%s\\Downloads", profile);
        if (GetFileAttributesW(roots[n].dir) != INVALID_FILE_ATTRIBUTES) {
            CreateThread(NULL, 0, rw_root_thread, &roots[n], 0, NULL);
            n++;
        }
    }
    bd_log(L"[RWLimit] 用户态读写限制已启动，监视 %d 个目录", n);
}
