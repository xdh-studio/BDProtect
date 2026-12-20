#include "bd_common.h"
#include <pdh.h>
#include <tlhelp32.h>

#ifndef PDH_MORE_DATA
#define PDH_MORE_DATA ((PDH_STATUS)0x800007D2L)
#endif

/* 资源持续占用防护（1.0.6）：监控程序后台持续占用 CPU / GPU / 磁盘
 * 超过 360 秒时弹出询问（10 秒超时，默认继续运行且以后不再询问）；
 * 用户选择“阻止运行”则杀掉该进程。
 *
 * 说明：按进程的网络占用在用户态没有可靠的计数器（需要 ETW/驱动），
 * 这里以 CPU/GPU/磁盘三类为准；网络异常连接由网络防护模块负责。
 */

#define RES_THRESHOLD_SEC   360
#define RES_SAMPLE_MS       5000
#define MAX_PROC_TRACK      256
#define ASKED_FILE          bd_cache_path(L"resource_ok.txt")

typedef struct {
    DWORD pid;
    wchar_t image[MAX_PATH];
    double cpu_sec, gpu_sec, disk_sec;
} PROC_TRACK;

static PROC_TRACK g_track[MAX_PROC_TRACK];
static int g_track_count = 0;
static CRITICAL_SECTION g_res_cs;
static volatile LONG g_res_inited = 0;

static void res_init(void)
{
    if (InterlockedCompareExchange(&g_res_inited, 1, 0) == 0)
        InitializeCriticalSection(&g_res_cs);
}

static PROC_TRACK* track_get(DWORD pid, const wchar_t* image)
{
    for (int i = 0; i < g_track_count; i++)
        if (g_track[i].pid == pid) return &g_track[i];
    if (g_track_count >= MAX_PROC_TRACK) {
        /* 简单淘汰：清零重来（持续占用者会在下一轮重新累计） */
        g_track_count = 0;
    }
    PROC_TRACK* t = &g_track[g_track_count++];
    ZeroMemory(t, sizeof(*t));
    t->pid = pid;
    wcsncpy(t->image, image, MAX_PATH - 1);
    return t;
}

/* 已被用户“继续运行”过、以后不再询问的程序（按映像路径持久化） */
static BOOL res_asked_before(const wchar_t* image)
{
    FILE* f = _wfopen(ASKED_FILE, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    wchar_t line[MAX_PATH];
    BOOL found = FALSE;
    while (fgetws(line, MAX_PATH, f)) {
        size_t l = wcslen(line);
        while (l > 0 && (line[l-1] == L'\r' || line[l-1] == L'\n')) line[--l] = 0;
        if (l && _wcsicmp(line, image) == 0) { found = TRUE; break; }
    }
    fclose(f);
    return found;
}

static void res_mark_asked(const wchar_t* image)
{
    FILE* f = _wfopen(ASKED_FILE, L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"%s\n", image); fclose(f); }
}

/* 排除：系统关键进程与本软件自身 */
static BOOL res_excluded(const wchar_t* image)
{
    if (bd_is_own_app_path(image)) return TRUE;
    const wchar_t* base = wcsrchr(image, L'\\');
    base = base ? base + 1 : image;
    static const wchar_t* trusted[] = {
        L"System", L"Idle", L"csrss.exe", L"smss.exe", L"wininit.exe",
        L"winlogon.exe", L"services.exe", L"lsass.exe", L"svchost.exe",
        L"dwm.exe", L"explorer.exe", L"taskhostw.exe", L"RuntimeBroker.exe",
        L"SearchIndexer.exe", L"MsMpEng.exe", L"sqlservr.exe", L"BDProtect.exe"
    };
    for (int i = 0; i < (int)(sizeof(trusted) / sizeof(trusted[0])); i++)
        if (_wcsicmp(base, trusted[i]) == 0) return TRUE;
    return FALSE;
}

/* 从 PDH 实例名解析 PID：进程计数器实例名为 "name" 或 "name#N"，
   需要映射到 PID；GPU 引擎实例名形如 "pid_1234_engtype_3D"。 */
static DWORD pid_from_image(const wchar_t* base)
{
    DWORD pid = 0;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, base) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return pid;
}

static void image_of_pid(DWORD pid, wchar_t* out, int cap)
{
    out[0] = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    DWORD sz = cap;
    QueryFullProcessImageNameW(h, 0, out, &sz);
    CloseHandle(h);
}

/* 累加某计数器数组到跟踪表。kind: 0=CPU 1=GPU 2=DISK */
static void accumulate(PDH_HCOUNTER counter, int kind, double seconds)
{
    DWORD bufSize = 0, itemCount = 0;
    if (PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &bufSize, &itemCount, NULL)
            != PDH_MORE_DATA || bufSize == 0)
        return;
    PPDH_FMT_COUNTERVALUE_ITEM_W items = (PPDH_FMT_COUNTERVALUE_ITEM_W)malloc(bufSize);
    if (!items) return;
    if (PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &bufSize, &itemCount, items)
            != ERROR_SUCCESS) {
        free(items);
        return;
    }

    for (DWORD i = 0; i < itemCount; i++) {
        double v = items[i].FmtValue.doubleValue;
        DWORD pid = 0;
        wchar_t image[MAX_PATH] = {0};

        if (kind == 1) {
            /* GPU: 实例名 pid_1234_... */
            const wchar_t* p = items[i].szName;
            if (wcsncmp(p, L"pid_", 4) != 0) continue;
            pid = (DWORD)_wtoi(p + 4);
            if (pid <= 4) continue;
            image_of_pid(pid, image, MAX_PATH);
        } else {
            /* Process 计数器：实例名是映像名（不带 .exe 的要补） */
            const wchar_t* name = items[i].szName;
            if (_wcsicmp(name, L"_Total") == 0 || _wcsicmp(name, L"Idle") == 0) continue;
            wchar_t base[MAX_PATH];
            wcsncpy(base, name, MAX_PATH - 1); base[MAX_PATH - 1] = 0;
            wchar_t* hash = wcschr(base, L'#');
            if (hash) *hash = 0;   /* 去掉 #N 序号 */
            if (!wcschr(base, L'.')) wcscat(base, L".exe");
            pid = pid_from_image(base);
            if (pid <= 4) continue;
            image_of_pid(pid, image, MAX_PATH);
        }

        if (!image[0] || res_excluded(image)) continue;

        EnterCriticalSection(&g_res_cs);
        PROC_TRACK* t = track_get(pid, image);
        if (kind == 0) {
            /* % Processor Time 是所有核总和，按核数折算 */
            DWORD cores = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
            if (cores == 0) cores = 1;
            t->cpu_sec += (v / 100.0 / cores) * seconds;
        } else if (kind == 1) {
            t->gpu_sec += (v / 100.0) * seconds;
        } else {
            /* IO Data Bytes/sec：按 50MB/s 记满负荷折算秒数 */
            t->disk_sec += (v / (50.0 * 1024 * 1024)) * seconds;
        }
        LeaveCriticalSection(&g_res_cs);
    }
    free(items);
}

static void check_thresholds(void)
{
    /* 一次只挑出一个超限进程，取完立即释放锁；
       弹窗、挂起、结束进程等耗时操作全部在锁外完成。
       （旧写法在“已询问过”分支 Enter 后直接 continue，锁没有配对的 Leave，
        一旦循环以 continue/return 退出，g_res_cs 就被永久占用，资源线程死锁。） */
    for (;;) {
        DWORD pid = 0;
        wchar_t image[MAX_PATH] = {0};
        const wchar_t* what = L"CPU";
        BOOL found = FALSE;

        EnterCriticalSection(&g_res_cs);
        for (int i = 0; i < g_track_count; i++) {
            PROC_TRACK* t = &g_track[i];
            double worst = t->cpu_sec;
            const wchar_t* w = L"CPU";
            if (t->gpu_sec > worst) { worst = t->gpu_sec; w = L"GPU"; }
            if (t->disk_sec > worst) { worst = t->disk_sec; w = L"磁盘"; }
            if (worst < RES_THRESHOLD_SEC) continue;

            pid = t->pid;
            wcsncpy(image, t->image, MAX_PATH - 1); image[MAX_PATH - 1] = 0;
            what = w;
            /* 先清零，避免弹窗期间重复触发 */
            t->cpu_sec = t->gpu_sec = t->disk_sec = 0;
            found = TRUE;
            break;
        }
        LeaveCriticalSection(&g_res_cs);

        if (!found) return;
        if (!image[0] || res_asked_before(image)) continue;

        /* 只冻结这一个相关进程，防止用户决定前继续占用 */
        bd_freeze_add_target(pid);
        bd_freeze_all();
        wchar_t text[1200];
        swprintf(text, 1200,
                 L"检测到程序持续占用系统资源！\n\n程序：%s\n资源：%s\n持续时长：超过 %d 秒\n\n"
                 L"[继续运行] 允许该程序继续运行（以后不再询问）\n"
                 L"[阻止运行] 立即结束该程序",
                 image, what, RES_THRESHOLD_SEC);
        int r = bd_show_popup(L"资源占用防护", text, 8, 10);
        bd_thaw_all();

        if (r == IDNO) {
            bd_kill_pid(pid);
            bd_record_add(L"资源占用防护", image, L"已阻止运行");
            bd_log(L"[Res] 已结束持续占用进程: %s", image);
        } else {
            /* 继续运行 / 超时：以后不再询问 */
            res_mark_asked(image);
            bd_record_add(L"资源占用防护", image, L"继续运行");
            bd_log(L"[Res] 用户允许继续运行: %s", image);
        }
    }
}

static DWORD WINAPI resource_watch_thread(LPVOID param)
{
    (void)param;
    PDH_HQUERY query = NULL;
    PDH_HCOUNTER cCpu = NULL, cGpu = NULL, cDisk = NULL;

    if (PdhOpenQueryW(NULL, 0, &query) != ERROR_SUCCESS) return 0;
    PdhAddCounterW(query, L"\\Process(*)\\% Processor Time", 0, &cCpu);
    /* Win10 1709+ 才有 GPU 计数器；失败不影响其余两项 */
    PdhAddCounterW(query, L"\\GPU Engine(*)\\Utilization Percentage", 0, &cGpu);
    PdhAddCounterW(query, L"\\Process(*)\\IO Data Bytes/sec", 0, &cDisk);
    PdhCollectQueryData(query);
    Sleep(1000);

    while (1) {
        if (g_bPaused || !g_bResPrt) { Sleep(2000); continue; }
        PdhCollectQueryData(query);
        if (cCpu) accumulate(cCpu, 0, RES_SAMPLE_MS / 1000.0);
        if (cGpu) accumulate(cGpu, 1, RES_SAMPLE_MS / 1000.0);
        if (cDisk) accumulate(cDisk, 2, RES_SAMPLE_MS / 1000.0);
        check_thresholds();
        Sleep(RES_SAMPLE_MS);
    }
    return 0;
}

void bd_resource_monitor_start(void)
{
    res_init();
    CreateThread(NULL, 0, resource_watch_thread, NULL, 0, NULL);
}
