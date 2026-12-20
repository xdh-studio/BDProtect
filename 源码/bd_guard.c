#include "bd_common.h"
#include <shlobj.h>
#include <shlwapi.h>
#include <wctype.h>

/* 1.0.6 防护守卫模块：启动项 / 关联项 / 驱动加载 / 组策略 / 映像劫持
 *
 * 共同模式：对目标做快照 → 周期性对比 → 发现新增/修改时弹出拦截弹窗
 * （弹窗期间冻结全部用户进程）→ 超时或“不允许”撤销本次修改，
 * “允许”则把新状态设为基线。
 *
 * 拦截记录 target 统一编码（控制中心可据此事后撤销）：
 *   REG|HKLM|subkey|value     删除该值
 *   REGDEF|HKLM|subkey        （仅展示）
 *   REGKEY|HKLM|subkey        递归删除整个键
 *   FILE|path                 删除该文件
 */

#define MAX_VALS   256
#define MAX_NAMES  512

typedef struct {
    wchar_t name[256];
    DWORD type;
    DWORD size;
    BYTE* data;
} GVAL;

typedef struct {
    HKEY root;
    LPCWSTR subkey;
    const wchar_t* rootName;
} WATCH_KEY;

/* ---------- 值快照 ---------- */

static void gvals_free(GVAL* vals, int n)
{
    for (int i = 0; i < n; i++) free(vals[i].data);
}

static int gvals_read(HKEY hKey, GVAL* vals, int cap)
{
    int n = 0;
    for (DWORD i = 0; n < cap; i++) {
        wchar_t name[256];
        DWORD nameLen = 256, type = 0, dataSize = 0;
        LONG r = RegEnumValueW(hKey, i, name, &nameLen, NULL, &type, NULL, &dataSize);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA) break;
        BYTE* data = (BYTE*)malloc(dataSize ? dataSize : 1);
        if (!data) break;
        nameLen = 256;
        r = RegEnumValueW(hKey, i, name, &nameLen, NULL, &type, data, &dataSize);
        if (r != ERROR_SUCCESS) { free(data); if (r == ERROR_NO_MORE_ITEMS) break; continue; }
        wcsncpy(vals[n].name, name, 255); vals[n].name[255] = 0;
        vals[n].type = type; vals[n].size = dataSize; vals[n].data = data;
        n++;
    }
    return n;
}

static int gvals_find(const GVAL* vals, int n, const wchar_t* name)
{
    for (int i = 0; i < n; i++)
        if (_wcsicmp(vals[i].name, name) == 0) return i;
    return -1;
}

/* ---------- 名称集合快照（子键名 / 文件名） ---------- */

static BOOL name_in(wchar_t names[][256], int n, const wchar_t* name)
{
    for (int i = 0; i < n; i++)
        if (_wcsicmp(names[i], name) == 0) return TRUE;
    return FALSE;
}

/* ---------- 撤销动作 ---------- */

static void revert_reg_value(HKEY root, LPCWSTR subkey, const wchar_t* value)
{
    HKEY hKey;
    if (RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hKey, value);
        RegCloseKey(hKey);
    }
}

static void revert_reg_key(HKEY root, LPCWSTR subkey)
{
    SHDeleteKeyW(root, subkey);
}

/* ---------- 弹窗通用流程：返回 TRUE=允许 / FALSE=不允许或超时 ----------
   弹窗期间冻结全部用户进程（找不到具体目标进程时让系统定住）。 */
static BOOL guard_popup(const wchar_t* title, const wchar_t* detail, int timeoutSec)
{
    bd_freeze_all();
    int r = bd_show_popup(title, detail, 10, timeoutSec);
    bd_thaw_all();
    return r == IDYES;
}

/* ========== 1. 启动项防护：Run/RunOnce 新增值（15 秒超时） ========== */

static BOOL g_bStartupGuardEnabled(void)
{
    return !g_bPaused && g_bStartupPrt;
}

static DWORD WINAPI startup_value_watch(LPVOID param)
{
    WATCH_KEY* k = (WATCH_KEY*)param;
    HKEY hKey = NULL;
    if (RegOpenKeyExW(k->root, k->subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return 0;

    GVAL* baseline = (GVAL*)calloc(MAX_VALS, sizeof(GVAL));
    if (!baseline) { RegCloseKey(hKey); return 0; }
    int baseCount = gvals_read(hKey, baseline, MAX_VALS);
    RegCloseKey(hKey);

    while (1) {
        if (!g_bStartupGuardEnabled()) { Sleep(1000); continue; }
        Sleep(1500);

        HKEY hk;
        if (RegOpenKeyExW(k->root, k->subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;
        GVAL* cur = (GVAL*)calloc(MAX_VALS, sizeof(GVAL));
        if (!cur) { RegCloseKey(hk); continue; }
        int curCount = gvals_read(hk, cur, MAX_VALS);

        /* 只拦截“新增”，修改已有值由原有注册表防护负责 */
        wchar_t added[256]; added[0] = 0;
        wchar_t addedData[1024]; addedData[0] = 0;
        for (int i = 0; i < curCount; i++) {
            if (gvals_find(baseline, baseCount, cur[i].name) < 0) {
                wcsncpy(added, cur[i].name, 255); added[255] = 0;
                /* 字符串型值取出内容（可能是带空格的命令行），其他类型不取 */
                if ((cur[i].type == REG_SZ || cur[i].type == REG_EXPAND_SZ) &&
                    cur[i].data && cur[i].size >= sizeof(wchar_t)) {
                    DWORD copy = cur[i].size < sizeof(addedData) - sizeof(wchar_t)
                               ? cur[i].size : (DWORD)(sizeof(addedData) - sizeof(wchar_t));
                    memcpy(addedData, cur[i].data, copy);
                    addedData[copy / sizeof(wchar_t)] = 0;
                }
                break;
            }
        }

        /* 2.0.2：本软件自己新增的启动项（名字或命令行指向自己的目录/程序）直接纳入基线，不弹窗 */
        if (added[0] && (bd_is_self_ref(added) || bd_is_self_ref(addedData))) {
            bd_log(L"[Guard] 自身启动项，跳过: %s\\%s\\%s", k->rootName, k->subkey, added);
            gvals_free(baseline, baseCount);
            memset(baseline, 0, sizeof(GVAL) * MAX_VALS);
            for (int i = 0; i < curCount; i++) { baseline[i] = cur[i]; cur[i].data = NULL; }
            baseCount = curCount;
        } else if (added[0]) {
            wchar_t detail[1024];
            swprintf(detail, 1024,
                     L"检测到有程序正在添加开机启动项！\n\n位置：%s\\%s\n名称：%s\n\n是否允许？（超时将撤销）",
                     k->rootName, k->subkey, added);
            BOOL allow = guard_popup(L"启动项防护", detail, 15);
            if (allow) {
                wchar_t target[768];
                swprintf(target, 768, L"REG|%s|%s|%s", k->rootName, k->subkey, added);
                bd_record_add(L"启动项防护", target, L"允许");
                /* 新状态成为基线 */
                gvals_free(baseline, baseCount);
                memset(baseline, 0, sizeof(GVAL) * MAX_VALS);
                for (int i = 0; i < curCount; i++) { baseline[i] = cur[i]; cur[i].data = NULL; }
                baseCount = curCount;
                bd_log(L"[Guard] 允许新增启动项: %s\\%s\\%s", k->rootName, k->subkey, added);
            } else {
                revert_reg_value(k->root, k->subkey, added);
                wchar_t target[768];
                swprintf(target, 768, L"REG|%s|%s|%s", k->rootName, k->subkey, added);
                bd_record_add(L"启动项防护", target, L"已撤销");
                bd_log(L"[Guard] 已撤销新增启动项: %s\\%s\\%s", k->rootName, k->subkey, added);
                /* 撤销后重新读取基线，防止遗漏后续新增 */
                RegCloseKey(hk);
                if (RegOpenKeyExW(k->root, k->subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
                    gvals_free(baseline, baseCount);
                    memset(baseline, 0, sizeof(GVAL) * MAX_VALS);
                    baseCount = gvals_read(hk, baseline, MAX_VALS);
                }
            }
        }
        gvals_free(cur, curCount);
        free(cur);
        RegCloseKey(hk);
    }
    return 0;
}

/* ========== 1b. 启动文件夹 / 计划任务目录新增文件（15 秒） ========== */

typedef struct { wchar_t dir[MAX_PATH]; const wchar_t* label; } DIR_WATCH;

static DWORD WINAPI dir_watch_thread(LPVOID param)
{
    DIR_WATCH* w = (DIR_WATCH*)param;
    wchar_t pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%s\\*", w->dir);

    wchar_t baseline[MAX_NAMES][256];
    int baseCount = 0;
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (baseCount < MAX_NAMES) {
            wcsncpy(baseline[baseCount], fd.cFileName, 255);
            baseline[baseCount][255] = 0;
            baseCount++;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    while (1) {
        if (!g_bStartupGuardEnabled()) { Sleep(1000); continue; }
        Sleep(2000);

        HANDLE hf = FindFirstFileW(pattern, &fd);
        if (hf == INVALID_HANDLE_VALUE) continue;
        wchar_t added[256]; added[0] = 0;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (!name_in(baseline, baseCount, fd.cFileName)) {
                wcsncpy(added, fd.cFileName, 255); added[255] = 0;
                break;
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);

        if (added[0]) {
            wchar_t full[MAX_PATH];
            swprintf(full, MAX_PATH, L"%s\\%s", w->dir, added);

            /* 2.0.2：自己创建的计划任务/快捷方式（名字或路径指向自己）静默纳入基线 */
            if (bd_is_self_ref(added) || bd_is_self_ref(full)) {
                bd_log(L"[Guard] 自身启动项文件，跳过: %s", full);
                if (baseCount < MAX_NAMES) {
                    wcsncpy(baseline[baseCount], added, 255);
                    baseline[baseCount][255] = 0;
                    baseCount++;
                }
                continue;
            }

            wchar_t detail[1024];
            swprintf(detail, 1024,
                     L"检测到有程序正在%s添加启动项！\n\n文件：%s\n\n是否允许？（超时将撤销）",
                     w->label, full);
            BOOL allow = guard_popup(L"启动项防护", detail, 15);
            wchar_t target[MAX_PATH + 8];
            swprintf(target, MAX_PATH + 8, L"FILE|%s", full);
            if (allow) {
                bd_record_add(L"启动项防护", target, L"允许");
                if (baseCount < MAX_NAMES) {
                    wcsncpy(baseline[baseCount], added, 255);
                    baseline[baseCount][255] = 0;
                    baseCount++;
                }
                bd_log(L"[Guard] 允许启动项文件: %s", full);
            } else {
                SetFileAttributesW(full, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full);
                bd_record_add(L"启动项防护", target, L"已撤销");
                bd_log(L"[Guard] 已撤销启动项文件: %s", full);
                /* 删除后重建基线 */
                baseCount = 0;
                HANDLE hf2 = FindFirstFileW(pattern, &fd);
                if (hf2 != INVALID_HANDLE_VALUE) {
                    do {
                        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                        if (baseCount < MAX_NAMES) {
                            wcsncpy(baseline[baseCount], fd.cFileName, 255);
                            baseline[baseCount][255] = 0;
                            baseCount++;
                        }
                    } while (FindNextFileW(hf2, &fd));
                    FindClose(hf2);
                }
            }
        }
    }
    return 0;
}

/* ========== 1c. Winlogon Shell/Userinit 被改写（15 秒，修改即拦截） ========== */

static DWORD WINAPI winlogon_watch(LPVOID param)
{
    const wchar_t* sub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0,
                      KEY_READ | KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return 0;

    wchar_t baseShell[512] = {0}, baseUserinit[512] = {0};
    DWORD sz = sizeof(baseShell);
    RegQueryValueExW(hk, L"Shell", NULL, NULL, (LPBYTE)baseShell, &sz);
    sz = sizeof(baseUserinit);
    RegQueryValueExW(hk, L"Userinit", NULL, NULL, (LPBYTE)baseUserinit, &sz);
    RegCloseKey(hk);

    while (1) {
        if (!g_bStartupGuardEnabled()) { Sleep(1000); continue; }
        Sleep(1500);

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0,
                          KEY_READ | KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;

        const wchar_t* names[2] = { L"Shell", L"Userinit" };
        wchar_t* base[2] = { baseShell, baseUserinit };
        for (int i = 0; i < 2; i++) {
            wchar_t cur[512] = {0};
            DWORD c = sizeof(cur);
            if (RegQueryValueExW(hk, names[i], NULL, NULL, (LPBYTE)cur, &c) != ERROR_SUCCESS) continue;
            if (base[i][0] && _wcsicmp(cur, base[i]) != 0) {
                /* 2.0.2：新值指向本软件自己 → 直接接受为新基线，不弹窗 */
                if (bd_is_self_ref(cur)) {
                    wcscpy(base[i], cur);
                    bd_log(L"[Guard] 自身 Winlogon 值，跳过: %s", names[i]);
                    continue;
                }
                wchar_t detail[1024];
                swprintf(detail, 1024,
                         L"检测到 Winlogon 自启动项被改写！\n\n项：%s\n原值：%s\n新值：%s\n\n是否允许？（超时将撤销）",
                         names[i], base[i], cur);
                BOOL allow = guard_popup(L"启动项防护", detail, 15);
                wchar_t target[768];
                swprintf(target, 768, L"REG|HKLM|%s|%s", sub, names[i]);
                if (allow) {
                    bd_record_add(L"启动项防护", target, L"允许");
                    wcscpy(base[i], cur);
                    bd_log(L"[Guard] 允许 Winlogon 改写: %s", names[i]);
                } else {
                    HKEY hw;
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0,
                                      KEY_SET_VALUE | KEY_WOW64_64KEY, &hw) == ERROR_SUCCESS) {
                        RegSetValueExW(hw, names[i], 0, REG_SZ, (const BYTE*)base[i],
                                       (DWORD)((wcslen(base[i]) + 1) * sizeof(wchar_t)));
                        RegCloseKey(hw);
                    }
                    bd_record_add(L"启动项防护", target, L"已撤销");
                    bd_log(L"[Guard] 已撤销 Winlogon 改写: %s", names[i]);
                }
            }
        }
        RegCloseKey(hk);
    }
    return 0;
}

/* ========== 2. 关联项防护：扩展名默认 ProgId 被改写（5 秒） ========== */

typedef struct { wchar_t ext[16]; wchar_t baseline[256]; } ASSOC_WATCH;

static DWORD WINAPI assoc_watch(LPVOID param)
{
    static const wchar_t* exts[] = {
        L".exe", L".com", L".bat", L".cmd", L".txt", L".reg",
        L".js", L".vbs", L".lnk", L".msi", L".ps1"
    };
    int count = (int)(sizeof(exts) / sizeof(exts[0]));
    ASSOC_WATCH* items = (ASSOC_WATCH*)calloc(count, sizeof(ASSOC_WATCH));
    if (!items) return 0;

    for (int i = 0; i < count; i++) {
        wcscpy(items[i].ext, exts[i]);
        wchar_t sub[64];
        swprintf(sub, 64, L"SOFTWARE\\Classes\\%s", exts[i]);
        HKEY hk;
        DWORD sz = sizeof(items[i].baseline);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            RegQueryValueExW(hk, NULL, NULL, NULL, (LPBYTE)items[i].baseline, &sz);
            RegCloseKey(hk);
        }
    }

    while (1) {
        if (g_bPaused || !g_bAssocPrt) { Sleep(1000); continue; }
        Sleep(1500);

        for (int i = 0; i < count; i++) {
            wchar_t sub[64];
            swprintf(sub, 64, L"SOFTWARE\\Classes\\%s", items[i].ext);
            HKEY hk;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                continue;
            wchar_t cur[256] = {0};
            DWORD sz = sizeof(cur);
            LONG r = RegQueryValueExW(hk, NULL, NULL, NULL, (LPBYTE)cur, &sz);
            RegCloseKey(hk);
            if (r != ERROR_SUCCESS || !items[i].baseline[0]) continue;

            if (_wcsicmp(cur, items[i].baseline) != 0) {
                /* 2.0.2：新关联指向本软件自己 → 接受为新基线，不弹窗 */
                if (bd_is_self_ref(cur)) {
                    wcscpy(items[i].baseline, cur);
                    bd_log(L"[Guard] 自身关联项，跳过: %s", items[i].ext);
                    continue;
                }
                wchar_t detail[1024];
                swprintf(detail, 1024,
                         L"检测到程序关联项被修改！\n\n扩展名：%s\n原关联：%s\n新关联：%s\n\n是否允许？（超时将撤销）",
                         items[i].ext, items[i].baseline, cur);
                BOOL allow = guard_popup(L"关联项防护", detail, 5);
                /* 记录中带原值：控制中心事后可据此恢复 */
                wchar_t target[768];
                swprintf(target, 768, L"REGDEF|HKLM|%s|%s", sub, items[i].baseline);
                if (allow) {
                    bd_record_add(L"关联项防护", target, L"允许");
                    wcscpy(items[i].baseline, cur);
                    bd_log(L"[Guard] 允许关联项修改: %s -> %s", items[i].ext, cur);
                } else {
                    HKEY hw;
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0,
                                      KEY_SET_VALUE | KEY_WOW64_64KEY, &hw) == ERROR_SUCCESS) {
                        RegSetValueExW(hw, NULL, 0, REG_SZ, (const BYTE*)items[i].baseline,
                                       (DWORD)((wcslen(items[i].baseline) + 1) * sizeof(wchar_t)));
                        RegCloseKey(hw);
                    }
                    bd_record_add(L"关联项防护", target, L"已撤销");
                    bd_log(L"[Guard] 已撤销关联项修改: %s", items[i].ext);
                }
            }
        }
    }
    return 0;
}

/* ========== 3. 驱动/服务加载防护：Services 新增子键（5 秒） ========== */

static DWORD service_type_of(HKEY root, LPCWSTR subkey)
{
    HKEY hk;
    DWORD t = 0, sz = sizeof(t);
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        RegQueryValueExW(hk, L"Type", NULL, NULL, (LPBYTE)&t, &sz);
        RegCloseKey(hk);
    }
    return t;
}

/* 系统自带服务名单：这些服务由系统按需重建（SamSs 等），
   其注册表键常带特殊 ACL、以管理员身份也读不到 ImagePath，
   若按“新增服务”处理就会删了又被系统重建 → 无限弹窗（v2.0.2 修复）。 */
static BOOL service_name_is_system(const wchar_t* name)
{
    static const wchar_t* list[] = {
        L"SamSs", L"LanmanServer", L"LanmanWorkstation", L"RpcSs", L"DcomLaunch",
        L"Winmgmt", L"Schedule", L"EventLog", L"PlugPlay", L"Power", L"ProfSvc",
        L"Themes", L"Audiosrv", L"AudioEndpointBuilder", L"Dhcp", L"Dnscache",
        L"Wcmsvc", L"NlaSvc", L"netprofm", L"LSM", L"SessionEnv", L"TermService",
        L"UmRdpService", L"CryptSvc", L"BFE", L"mpssvc", L"WinDefend", L"wscsvc",
        L"SecurityHealthService", L"WpnService", L"StateRepository",
        L"TrustedInstaller", L"wuauserv", L"BITS", L"DoSvc", L"gpsvc",
        L"UserManager", L"ShellHWDetection", L"Spooler", L"SysMain", L"FontCache",
        L"CDPSvc", L"TokenBroker", L"TextInputManagementService",
        L"CoreMessagingRegistrar", L"TimeBrokerSvc", L"SystemEventsBroker",
        L"BrokerInfrastructure", L"SgrmBroker", L"W32Time", L"WerSvc",
        L"InstallService", L"ClipSVC", L"LicenseManager", L"AppXSvc",
        L"ClipboardUserService", L"DeviceInstall", L"DsmSvc", L"KeyIso",
        L"SamSs", L"seclogon", L"vmicheartbeat", L"WlanSvc", L"lmhosts",
        L"iphlpsvc", L"NcaSvc", L"WinHttpAutoProxySvc", L"DiagTrack"
    };
    for (int i = 0; i < (int)(sizeof(list) / sizeof(list[0])); i++)
        if (_wcsicmp(name, list[i]) == 0) return TRUE;
    return FALSE;
}

/* ImagePath 是否指向本软件自己（自己的内核驱动、自己的服务）→ 一律放行 */
static BOOL service_is_self(HKEY root, LPCWSTR subkey, LPCWSTR name)
{
    if (bd_is_self_ref(name) || bd_is_self_ref(subkey)) return TRUE;
    HKEY hk;
    wchar_t raw[1024] = {0};
    DWORD sz = sizeof(raw);
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return FALSE;
    RegQueryValueExW(hk, L"ImagePath", NULL, NULL, (LPBYTE)raw, &sz);
    RegCloseKey(hk);
    return bd_is_self_ref(raw);
}

/* ImagePath 是否指向 Windows 系统目录（如 %SystemRoot%\system32\lsass.exe）。
   系统自带服务（SamSs/Winmgmt/RpcSs 等）会被系统按需重建，
   若按“新增服务”处理并撤销，删掉后系统立刻重建 → 再次告警，形成无限弹窗。 */
static BOOL service_image_is_system(HKEY root, LPCWSTR subkey)
{
    HKEY hk;
    wchar_t raw[1024] = {0};
    DWORD sz = sizeof(raw), type = 0;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return TRUE;    /* 读不到（系统级 ACL）→ 当作系统服务，不动它 */
    LONG r = RegQueryValueExW(hk, L"ImagePath", NULL, &type, (LPBYTE)raw, &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS || !raw[0]) return TRUE;   /* 同上：读不到就放手 */

    wchar_t exp[MAX_PATH * 2];
    DWORD n = ExpandEnvironmentStringsW(raw, exp, MAX_PATH * 2);
    const wchar_t* p = (n > 0 && n <= MAX_PATH * 2) ? exp : raw;

    wchar_t low[MAX_PATH * 2];
    int i = 0;
    for (; p[i] && i < MAX_PATH * 2 - 1; i++) {
        wchar_t c = p[i];
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c - L'A' + L'a');
        low[i] = c;
    }
    low[i] = 0;

    if (wcsstr(low, L"\\windows\\system32\\")) return TRUE;
    if (wcsstr(low, L"\\windows\\syswow64\\")) return TRUE;
    if (wcsstr(low, L"%systemroot%"))     return TRUE;
    return FALSE;
}

static DWORD WINAPI services_watch(LPVOID param)
{
    const wchar_t* sub = L"SYSTEM\\CurrentControlSet\\Services";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return 0;

    wchar_t baseline[MAX_NAMES][256];
    int baseCount = 0;
    for (DWORD i = 0; baseCount < MAX_NAMES; i++) {
        DWORD len = 256;
        LONG r = RegEnumKeyExW(hk, i, baseline[baseCount], &len, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) break;
        baseline[baseCount][255] = 0;
        baseCount++;
    }
    RegCloseKey(hk);
    bd_log(L"[Guard] 服务/驱动基线共 %d 项", baseCount);

    while (1) {
        BOOL enabled = !g_bPaused && (g_bDrvPrt || g_bStartupPrt);
        if (!enabled) { Sleep(1000); continue; }
        Sleep(2000);

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;

        wchar_t added[256]; added[0] = 0;
        for (DWORD i = 0; ; i++) {
            wchar_t name[256];
            DWORD len = 256;
            LONG r = RegEnumKeyExW(hk, i, name, &len, NULL, NULL, NULL, NULL);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS) break;
            name[255] = 0;
            if (!name_in(baseline, baseCount, name)) {
                wcsncpy(added, name, 255);
                added[255] = 0;
                break;
            }
        }
        RegCloseKey(hk);

        if (added[0]) {
            wchar_t full[512];
            swprintf(full, 512, L"%s\\%s", sub, added);
            DWORD stype = service_type_of(HKEY_LOCAL_MACHINE, full);
            BOOL isDriver = (stype == 1 || stype == 2); /* 内核驱动 / 文件系统驱动 */

            /* 类型为 0 说明读取失败，按服务处理 */
            const wchar_t* rtype = isDriver ? L"驱动加载防护" : L"启动项防护";
            BOOL featureOn = isDriver ? g_bDrvPrt : g_bStartupPrt;

            /* 系统目录里的服务（SamSs/lsass 等）属系统自带，删了会被系统立刻重建，
               反复询问没有意义且会卡死用户 → 直接放行并补进基线 */
            if (!isDriver && (service_name_is_system(added) ||
                              service_image_is_system(HKEY_LOCAL_MACHINE, full))) {
                if (baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], added);
                    baseCount++;
                }
                bd_log(L"[Guard] 系统自带服务，直接放行: %s", added);
                continue;
            }

            /* 2.0.2：本软件自己注册的服务/内核驱动（如 BDProtectKernel）直接放行 */
            if (service_is_self(HKEY_LOCAL_MACHINE, full, added)) {
                if (baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], added);
                    baseCount++;
                }
                bd_log(L"[Guard] 自身服务/驱动，直接放行: %s", added);
                continue;
            }

            if (!featureOn) {
                /* 对应功能未开启时不拦，但补进基线避免误报 */
                if (baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], added);
                    baseCount++;
                }
                continue;
            }

            wchar_t detail[1024];
            if (isDriver)
                swprintf(detail, 1024,
                         L"检测到正在加载新的驱动程序！\n\n驱动名称：%s\n\n是否允许加载？（超时将撤销）",
                         added);
            else
                swprintf(detail, 1024,
                         L"检测到有程序正在添加自启动服务！\n\n服务名称：%s\n\n是否允许？（超时将撤销）",
                         added);

            BOOL allow = guard_popup(rtype, detail, 15);
            wchar_t target[768];
            swprintf(target, 768, L"REGKEY|HKLM|%s", full);
            if (allow) {
                bd_record_add(rtype, target, L"允许");
                if (baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], added);
                    baseCount++;
                }
                bd_log(L"[Guard] 允许新增服务/驱动: %s", added);
            } else {
                revert_reg_key(HKEY_LOCAL_MACHINE, full);
                bd_record_add(rtype, target, L"已撤销");
                bd_log(L"[Guard] 已撤销新增服务/驱动: %s", added);
                /* 重建基线，并把该名字也记进基线：
                   服务被删除后系统常常立刻重建同名键（如 SamSs），
                   不记住它就会“删→重建→再问→再删”无限循环。 */
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
                    baseCount = 0;
                    for (DWORD i = 0; baseCount < MAX_NAMES; i++) {
                        DWORD len = 256;
                        LONG r = RegEnumKeyExW(hk, i, baseline[baseCount], &len, NULL, NULL, NULL, NULL);
                        if (r != ERROR_SUCCESS) break;
                        baseline[baseCount][255] = 0;
                        baseCount++;
                    }
                    RegCloseKey(hk);
                }
                if (!name_in(baseline, baseCount, added) && baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], added);
                    baseCount++;
                    bd_log(L"[Guard] 已记住被拒绝的服务名，不再重复询问: %s", added);
                }
            }
        }
    }
    return 0;
}

/* ========== 7. 组策略防护：Policies 下新增值（5 秒） ========== */

typedef struct {
    HKEY root;
    wchar_t sub[512];
    wchar_t value[256];
} POLICY_ITEM;

#define MAX_POLICY 1024

static int policy_collect(HKEY root, LPCWSTR sub, POLICY_ITEM* items, int n, int cap)
{
    HKEY hk;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return n;

    /* 收集本键的值 */
    for (DWORD i = 0; n < cap; i++) {
        wchar_t vname[256];
        DWORD len = 256;
        LONG r = RegEnumValueW(hk, i, vname, &len, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) break;
        vname[255] = 0;
        items[n].root = root;
        wcsncpy(items[n].sub, sub, 511); items[n].sub[511] = 0;
        wcsncpy(items[n].value, vname, 255); items[n].value[255] = 0;
        n++;
    }
    /* 递归子键 */
    for (DWORD i = 0; n < cap; i++) {
        wchar_t kname[256];
        DWORD len = 256;
        LONG r = RegEnumKeyExW(hk, i, kname, &len, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) break;
        kname[255] = 0;
        wchar_t child[512];
        swprintf(child, 512, L"%s\\%s", sub, kname);
        n = policy_collect(root, child, items, n, cap);
    }
    RegCloseKey(hk);
    return n;
}

static BOOL policy_find(POLICY_ITEM* items, int n, HKEY root, const wchar_t* sub, const wchar_t* value)
{
    for (int i = 0; i < n; i++)
        if (items[i].root == root && _wcsicmp(items[i].sub, sub) == 0 &&
            _wcsicmp(items[i].value, value) == 0)
            return TRUE;
    return FALSE;
}

typedef struct { HKEY root; LPCWSTR sub; const wchar_t* rootName; } POLICY_ROOT;

static DWORD WINAPI policy_watch(LPVOID param)
{
    POLICY_ROOT* pr = (POLICY_ROOT*)param;

    POLICY_ITEM* baseline = (POLICY_ITEM*)calloc(MAX_POLICY, sizeof(POLICY_ITEM));
    POLICY_ITEM* cur = (POLICY_ITEM*)calloc(MAX_POLICY, sizeof(POLICY_ITEM));
    if (!baseline || !cur) { free(baseline); free(cur); return 0; }

    int baseCount = policy_collect(pr->root, pr->sub, baseline, 0, MAX_POLICY);

    while (1) {
        if (g_bPaused || !g_bPolicyPrt) { Sleep(1000); continue; }
        Sleep(2000);

        int curCount = policy_collect(pr->root, pr->sub, cur, 0, MAX_POLICY);

        POLICY_ITEM* added = NULL;
        for (int i = 0; i < curCount; i++) {
            if (!policy_find(baseline, baseCount, cur[i].root, cur[i].sub, cur[i].value)) {
                added = &cur[i];
                break;
            }
        }

        if (added) {
            /* 2.0.2：本软件自己写的策略键/值 → 纳入基线，不弹窗 */
            if (bd_is_self_ref(added->sub) || bd_is_self_ref(added->value)) {
                memcpy(baseline, cur, sizeof(POLICY_ITEM) * MAX_POLICY);
                baseCount = curCount;
                bd_log(L"[Guard] 自身组策略项，跳过: %s", added->value);
                continue;
            }
            wchar_t detail[1024];
            swprintf(detail, 1024,
                     L"检测到组策略新增了禁用项！\n\n位置：%s\\%s\n名称：%s\n\n是否允许？（超时将撤销）",
                     pr->rootName, added->sub, added->value);
            BOOL allow = guard_popup(L"组策略防护", detail, 5);
            wchar_t target[768];
            swprintf(target, 768, L"REG|%s|%s|%s", pr->rootName, added->sub, added->value);
            if (allow) {
                bd_record_add(L"组策略防护", target, L"允许");
                memcpy(baseline, cur, sizeof(POLICY_ITEM) * MAX_POLICY);
                baseCount = curCount;
                bd_log(L"[Guard] 允许组策略新增: %s\\%s\\%s", pr->rootName, added->sub, added->value);
            } else {
                revert_reg_value(added->root, added->sub, added->value);
                bd_record_add(L"组策略防护", target, L"已撤销");
                bd_log(L"[Guard] 已撤销组策略新增: %s\\%s\\%s", pr->rootName, added->sub, added->value);
                baseCount = policy_collect(pr->root, pr->sub, baseline, 0, MAX_POLICY);
            }
        }
    }
    return 0;
}

/* ========== 8. 映像劫持防护：IFEO 下新增 Debugger（10 秒） ========== */

/* 该 Debugger 是否指向本程序自己（安装目录白名单）。
   2.0.2：原来只靠“最近 10 秒内存标记”，标记过期/跨线程/重启后
   就把自己写的行为（/blocked、/shutdownguard）当成外部劫持来拦，
   表现为“杀毒软件总拦截自己”。这里改成看指向路径，永久免疫。 */
static BOOL ifeo_points_to_self(const wchar_t* dbg)
{
    if (!dbg || !*dbg) return FALSE;

    wchar_t appDir[MAX_PATH] = {0};
    bd_get_app_dir(appDir, MAX_PATH);
    if (!appDir[0]) return FALSE;

    const wchar_t* p = dbg;
    while (*p == L' ' || *p == L'"') p++;

    if (_wcsnicmp(p, appDir, wcslen(appDir)) != 0) return FALSE;

    /* 目录对上了，还必须确实是 BDProtect.exe */
    wchar_t rest[MAX_PATH];
    wcsncpy(rest, p + wcslen(appDir), MAX_PATH - 1);
    rest[MAX_PATH - 1] = 0;
    for (wchar_t* q = rest; *q; q++) *q = (wchar_t)towlower(*q);
    return wcsstr(rest, L"bdprotect.exe") != NULL;
}

static DWORD WINAPI ifeo_watch(LPVOID param)
{
    const wchar_t* sub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return 0;

    wchar_t baseline[MAX_NAMES][256];
    BYTE baseDbg[MAX_NAMES];   /* 基线时该键是否已带 Debugger */
    int baseCount = 0;
    for (DWORD i = 0; baseCount < MAX_NAMES; i++) {
        DWORD len = 256;
        LONG r = RegEnumKeyExW(hk, i, baseline[baseCount], &len, NULL, NULL, NULL, NULL);
        if (r != ERROR_SUCCESS) break;
        baseline[baseCount][255] = 0;
        /* 记录基线时是否已有 Debugger，避免对已有劫持项反复告警 */
        wchar_t child[512];
        swprintf(child, 512, L"%s\\%s", sub, baseline[baseCount]);
        HKEY hc;
        baseDbg[baseCount] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, child, 0, KEY_READ | KEY_WOW64_64KEY, &hc) == ERROR_SUCCESS) {
            wchar_t d[16]; DWORD sz = sizeof(d);
            if (RegQueryValueExW(hc, L"Debugger", NULL, NULL, (LPBYTE)d, &sz) == ERROR_SUCCESS)
                baseDbg[baseCount] = 1;
            RegCloseKey(hc);
        }
        baseCount++;
    }
    RegCloseKey(hk);

    while (1) {
        if (g_bPaused || !g_bIfeoPrt) { Sleep(1000); continue; }
        Sleep(1500);

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
            continue;

        for (DWORD i = 0; ; i++) {
            wchar_t name[256];
            DWORD len = 256;
            LONG r = RegEnumKeyExW(hk, i, name, &len, NULL, NULL, NULL, NULL);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS) break;
            name[255] = 0;

            int bIdx = -1;
            for (int j = 0; j < baseCount; j++)
                if (_wcsicmp(baseline[j], name) == 0) { bIdx = j; break; }
            BOOL known = (bIdx >= 0);

            wchar_t child[512];
            swprintf(child, 512, L"%s\\%s", sub, name);
            HKEY hc;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, child, 0, KEY_READ | KEY_WOW64_64KEY, &hc) != ERROR_SUCCESS)
                continue;
            wchar_t dbg[512] = {0};
            DWORD sz = sizeof(dbg);
            LONG dr = RegQueryValueExW(hc, L"Debugger", NULL, NULL, (LPBYTE)dbg, &sz);
            RegCloseKey(hc);

            BOOL hasDebugger = (dr == ERROR_SUCCESS && dbg[0]);
            /* 告警条件：新增子键；或已知键“从无故有”出现了 Debugger */
            BOOL isNew = !known || (hasDebugger && !baseDbg[bIdx]);
            if (!isNew) continue;

            /* 本软件自己写入的 IFEO 拦截跳过（落盘自身标记 + 指向自己路径，双保险） */
            if (bd_ifeo_self_recent(name) ||
                (hasDebugger && (ifeo_points_to_self(dbg) || bd_is_self_ref(dbg))) ||
                bd_is_self_ref(name)) {
                if (!known && baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], name);
                    baseDbg[baseCount] = 1;
                    baseCount++;
                } else if (known && hasDebugger) {
                    baseDbg[bIdx] = 1;
                }
                continue;
            }

            wchar_t detail[1024];
            if (hasDebugger)
                swprintf(detail, 1024,
                         L"检测到有程序正在设置映像劫持！\n\n目标程序：%s\n劫持指向：%s\n\n是否允许？（超时将撤销）",
                         name, dbg);
            else
                swprintf(detail, 1024,
                         L"检测到有程序正在添加映像劫持选项！\n\n目标程序：%s\n\n是否允许？（超时将撤销）",
                         name);

            BOOL allow = guard_popup(L"映像劫持防护", detail, 10);
            wchar_t target[768];
            swprintf(target, 768, L"REGKEY|HKLM|%s", child);
            if (allow) {
                bd_record_add(L"映像劫持防护", target, L"允许");
                if (!known && baseCount < MAX_NAMES) {
                    wcscpy(baseline[baseCount], name);
                    baseDbg[baseCount] = hasDebugger ? 1 : 0;
                    baseCount++;
                } else if (known && hasDebugger) {
                    baseDbg[bIdx] = 1;
                }
                bd_log(L"[Guard] 允许 IFEO 新增: %s", name);
            } else {
                /* 只删 Debugger 值；无 Debugger 时删除整个子键 */
                if (hasDebugger)
                    revert_reg_value(HKEY_LOCAL_MACHINE, child, L"Debugger");
                else
                    revert_reg_key(HKEY_LOCAL_MACHINE, child);
                bd_record_add(L"映像劫持防护", target, L"已撤销");
                bd_log(L"[Guard] 已撤销 IFEO 新增: %s", name);
                /* 重建基线 */
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hc) == ERROR_SUCCESS) {
                    baseCount = 0;
                    for (DWORD j = 0; baseCount < MAX_NAMES; j++) {
                        DWORD l2 = 256;
                        LONG r2 = RegEnumKeyExW(hc, j, baseline[baseCount], &l2, NULL, NULL, NULL, NULL);
                        if (r2 != ERROR_SUCCESS) break;
                        baseline[baseCount][255] = 0;
                        wchar_t child2[512];
                        swprintf(child2, 512, L"%s\\%s", sub, baseline[baseCount]);
                        HKEY hc2;
                        baseDbg[baseCount] = 0;
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, child2, 0, KEY_READ | KEY_WOW64_64KEY, &hc2) == ERROR_SUCCESS) {
                            wchar_t d[16]; DWORD sz2 = sizeof(d);
                            if (RegQueryValueExW(hc2, L"Debugger", NULL, NULL, (LPBYTE)d, &sz2) == ERROR_SUCCESS)
                                baseDbg[baseCount] = 1;
                            RegCloseKey(hc2);
                        }
                        baseCount++;
                    }
                    RegCloseKey(hc);
                }
                break;  /* 基线重建后退出本轮扫描 */
            }
        }
        RegCloseKey(hk);
    }
    return 0;
}

/* ========== 启动全部守卫 ========== */

void bd_guard_monitor_start(void)
{
    static WATCH_KEY run_keys[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKLM" },
        { HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKCU" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM" },
        { HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKCU" }
    };
    for (int i = 0; i < 4; i++)
        CreateThread(NULL, 0, startup_value_watch, &run_keys[i], 0, NULL);

    CreateThread(NULL, 0, winlogon_watch, NULL, 0, NULL);
    CreateThread(NULL, 0, assoc_watch, NULL, 0, NULL);
    CreateThread(NULL, 0, services_watch, NULL, 0, NULL);
    CreateThread(NULL, 0, ifeo_watch, NULL, 0, NULL);

    static POLICY_ROOT policies[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies", L"HKLM" },
        { HKEY_CURRENT_USER,  L"SOFTWARE\\Policies", L"HKCU" },
        { HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies", L"HKCU" }
    };
    for (int i = 0; i < 3; i++)
        CreateThread(NULL, 0, policy_watch, &policies[i], 0, NULL);

    /* 启动文件夹 + 计划任务目录 */
    static DIR_WATCH dirs[4];
    int dn = 0;
    wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_STARTUP, NULL, 0, buf))) {
        wcsncpy(dirs[dn].dir, buf, MAX_PATH - 1);
        dirs[dn].label = L"在启动文件夹";
        dn++;
    }
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_STARTUP, NULL, 0, buf))) {
        wcsncpy(dirs[dn].dir, buf, MAX_PATH - 1);
        dirs[dn].label = L"在公共启动文件夹";
        dn++;
    }
    wcscpy(dirs[dn].dir, L"C:\\Windows\\System32\\Tasks");
    dirs[dn].label = L"在计划任务目录";
    dn++;
    wcscpy(dirs[dn].dir, L"C:\\Windows\\Tasks");
    dirs[dn].label = L"在计划任务目录";
    dn++;

    for (int i = 0; i < dn; i++)
        CreateThread(NULL, 0, dir_watch_thread, &dirs[i], 0, NULL);
}

/* =====================================================================
 * 关机阻止（2.0.1）
 * 原理：把 Image File Execution Options\shutdown.exe 的 Debugger 指向
 *       "<安装目录>\BDProtect.exe" /shutdownguard
 * 之后任何程序调用 shutdown.exe 时，被启动的是 BDProtect.exe /shutdownguard，
 * 收到原命令行后弹窗询问（15 秒，超时按“不同意”），
 * 同意才转发给真正的 C:\Windows\System32\shutdown.exe 执行。
 * ===================================================================== */

#define BD_IFEO_BASE L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"

static void shutdown_hijack(BOOL on)
{
    wchar_t sub[MAX_PATH * 2];
    swprintf(sub, MAX_PATH * 2, L"%s\\shutdown.exe", BD_IFEO_BASE);

    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0,
                        KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS)
        return;

    if (on) {
        wchar_t app[MAX_PATH], dbg[MAX_PATH + 64];
        bd_get_app_file(L"BDProtect.exe", app, MAX_PATH);
        if (GetFileAttributesW(app) == INVALID_FILE_ATTRIBUTES) { RegCloseKey(hk); return; }
        swprintf(dbg, MAX_PATH + 64, L"\"%s\" /shutdownguard", app);
        RegSetValueExW(hk, L"Debugger", 0, REG_SZ, (const BYTE*)dbg,
                       (DWORD)((wcslen(dbg) + 1) * sizeof(wchar_t)));
        bd_ifeo_self_mark(L"shutdown.exe");
        bd_log(L"[Shutdown] 已启用关机阻止（IFEO 劫持 shutdown.exe）");
    } else {
        RegDeleteValueW(hk, L"Debugger");
        bd_log(L"[Shutdown] 已关闭关机阻止");
    }
    RegCloseKey(hk);
}

static DWORD WINAPI shutdown_guard_thread(LPVOID param)
{
    (void)param;
    BOOL applied = FALSE;
    while (1) {
        Sleep(2000);
        BOOL want = g_bShutdownPrt && !g_bPaused;
        if (want == applied) continue;
        shutdown_hijack(want);
        applied = want;
    }
    return 0;
}

void bd_shutdown_guard_start(void)
{
    CreateThread(NULL, 0, shutdown_guard_thread, NULL, 0, NULL);
}
