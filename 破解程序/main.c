#define _WIN32_WINNT 0x0601
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>

#define DIR_PATH       L"C:\\ProgramData\\Microsoft\\Windows\\Caches\\BDProtectData"
#define FILE_USERUP    L"C:\\ProgramData\\Microsoft\\Windows\\Caches\\BDProtectData\\UserUp.txt"
#define FILE_RESTRICT  L"C:\\ProgramData\\Microsoft\\Windows\\Caches\\BDProtectData\\Restricted.txt"
#define FILE_FAILFLAG  L"C:\\ProgramData\\Microsoft\\Windows\\Caches\\BDProtectData\\fail.flag"

/* ============================================================
 *  通用工具
 * ============================================================ */

static int ReadLL(const wchar_t *path, long long *out) {
    FILE *f = _wfopen(path, L"rb");
    if (!f) return 0;

    unsigned char buf[128] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return 0;

    /* 统一转成 ASCII 串，兼容 UTF-8 / UTF-16(BE/LE) 的 BOM */
    char ascii[128] = {0};
    size_t ai = 0;
    if (n >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) {
        for (size_t i = 3; i < n && ai < sizeof(ascii) - 1; ++i)
            ascii[ai++] = (char)buf[i];
    } else if (n >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) {
        for (size_t i = 2; i + 1 < n && ai < sizeof(ascii) - 1; i += 2)
            ascii[ai++] = (char)buf[i];          /* UTF-16LE 低字节 */
    } else if (n >= 2 && buf[0] == 0xFE && buf[1] == 0xFF) {
        for (size_t i = 2; i + 1 < n && ai < sizeof(ascii) - 1; i += 2)
            ascii[ai++] = (char)buf[i + 1];      /* UTF-16BE 低字节 */
    } else {
        for (size_t i = 0; i < n && ai < sizeof(ascii) - 1; ++i)
            ascii[ai++] = (char)buf[i];
    }
    ascii[ai] = 0;

    char *p = ascii;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;

    char *end = NULL;
    long long v = _strtoi64(p, &end, 10);
    if (end == p) return 0;          /* 没有任何数字 */
    *out = v;
    return 1;
}

static int WriteLL(const wchar_t *path, long long v) {
    FILE *f = _wfopen(path, L"wb");   /* 二进制写，绝不产生 BOM / CRLF */
    if (!f) return 0;
    fprintf(f, "%lld", v);
    fclose(f);
    return 1;
}

static int FileExistsW(const wchar_t *path) {
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static void EnsureDir(void) {
    CreateDirectoryW(L"C:\\ProgramData\\Microsoft\\Windows\\Caches", NULL);
    CreateDirectoryW(DIR_PATH, NULL);
}

/* 首次运行/文件缺失时写入默认值，避免直接报“校验出错” */
static void InitDataFiles(void) {
    if (!FileExistsW(FILE_USERUP))   WriteLL(FILE_USERUP, 0);
    if (!FileExistsW(FILE_RESTRICT)) WriteLL(FILE_RESTRICT, 0);
}

/* ============================================================
 *  15 秒自动关闭的 MessageBox（自绘，不依赖未文档 API）
 * ============================================================ */

static LRESULT CALLBACK AutoMsgWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
    static UINT_PTR timerId = 0;
    switch (msg) {
    case WM_CREATE: {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        // 文本
        CreateWindowW(L"STATIC", (LPCWSTR)cs->lpCreateParams,
                      WS_CHILD | WS_VISIBLE | SS_CENTER,
                      10, 10, 380, 80, hWnd, NULL, cs->hInstance, NULL);
        // OK 按钮
        CreateWindowW(L"BUTTON", L"确定",
                      WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                      160, 100, 80, 30, hWnd, (HMENU)IDOK, cs->hInstance, NULL);
        timerId = SetTimer(hWnd, 1, 15000, NULL);
        return 0;
    }
    case WM_TIMER:
        KillTimer(hWnd, timerId);
        DestroyWindow(hWnd);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) DestroyWindow(hWnd);
        return 0;
    case WM_CLOSE:
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
}

static void MsgBoxAutoClose15(const wchar_t *text, const wchar_t *title) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = AutoMsgWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"BDAutoMsg";
    RegisterClassW(&wc);

    HWND hWnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
        L"BDAutoMsg", title,
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 420, 200,
        NULL, NULL, GetModuleHandleW(NULL), (LPVOID)text);

    MSG msg;
    while (IsWindow(hWnd)) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        } else {
            Sleep(1);
        }
    }
}

/* ============================================================
 *  数字输入对话框
 * ============================================================ */

typedef struct {
    long long value;
    int ok;
    long long minVal, maxVal;
    wchar_t prompt[256];
    wchar_t errMsg[256];
    int showPermBtn;      /* 是否显示“尝试获取永久版权限”按钮 */
    int permDisabled;     /* 该按钮是否置灰 */
    int permClicked;      /* 用户是否点击了该按钮 */
} NumInputCtx;

static LRESULT CALLBACK NumWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
    static NumInputCtx *ctx = NULL;
    static HWND hEdit;
    switch (msg) {
    case WM_CREATE: {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        ctx = (NumInputCtx *)cs->lpCreateParams;
        CreateWindowW(L"STATIC", ctx->prompt, WS_CHILD | WS_VISIBLE,
                      10, 10, 400, 25, hWnd, NULL, cs->hInstance, NULL);
        hEdit = CreateWindowW(L"EDIT", L"",
                      WS_CHILD | WS_VISIBLE | WS_BORDER | ES_NUMBER | ES_AUTOHSCROLL,
                      10, 45, 400, 25, hWnd, NULL, cs->hInstance, NULL);
        CreateWindowW(L"BUTTON", L"确定",
                      WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                      240, 90, 75, 28, hWnd, (HMENU)1003, cs->hInstance, NULL);
        CreateWindowW(L"BUTTON", L"取消",
                      WS_CHILD | WS_VISIBLE,
                      320, 90, 75, 28, hWnd, (HMENU)IDCANCEL, cs->hInstance, NULL);
        if (ctx->showPermBtn) {
            HWND hPerm = CreateWindowW(L"BUTTON", L"尝试获取永久版权限",
                          WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          120, 140, 200, 36, hWnd, (HMENU)2002, cs->hInstance, NULL);
            if (ctx->permDisabled) EnableWindow(hPerm, FALSE);
        }
        SetFocus(hEdit);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == 2002 && ctx->showPermBtn) {
            if (ctx->permDisabled) return 0;
            ctx->permClicked = 1;
            ctx->ok = 0;
            DestroyWindow(hWnd);
        } else if (LOWORD(wp) == 1003) {
            wchar_t buf[64];
            GetWindowTextW(hEdit, buf, 64);
            for (wchar_t *p = buf; *p; ++p) {
                if (*p < L'0' || *p > L'9') {
                    MessageBoxW(hWnd, ctx->errMsg, L"输入异常", MB_OK | MB_ICONWARNING);
                    return 0;
                }
            }
            if (!buf[0]) {
                MessageBoxW(hWnd, ctx->errMsg, L"输入异常", MB_OK | MB_ICONWARNING);
                return 0;
            }
            long long v = _wtoi64(buf);
            if (v < ctx->minVal || v > ctx->maxVal) {
                MessageBoxW(hWnd, ctx->errMsg, L"输入异常", MB_OK | MB_ICONWARNING);
                return 0;
            }
            ctx->value = v;
            ctx->ok = 1;
            DestroyWindow(hWnd);
        } else if (LOWORD(wp) == IDCANCEL) {
            DestroyWindow(hWnd);
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
}

static int PromptNumber(HWND owner, const wchar_t *prompt, long long minV,
                        long long maxV, const wchar_t *errMsg, long long *out,
                        int showPermBtn, int permDisabled, int *permClickedOut) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = NumWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"BDNumWnd";
    RegisterClassW(&wc);

    NumInputCtx ctx = {0};
    wcscpy(ctx.prompt, prompt);
    wcscpy(ctx.errMsg, errMsg);
    ctx.minVal = minV;
    ctx.maxVal = maxV;
    ctx.showPermBtn = showPermBtn;
    ctx.permDisabled = permDisabled;

    HWND hWnd = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_TOPMOST,
        L"BDNumWnd", L"输入",
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 440, showPermBtn ? 270 : 200,
        owner, NULL, GetModuleHandleW(NULL), &ctx);

    MSG msg;
    while (IsWindow(hWnd)) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        } else {
            Sleep(1);
        }
    }
    if (permClickedOut) *permClickedOut = ctx.permClicked;
    if (ctx.ok) { *out = ctx.value; return 1; }
    return 0;
}

/* ============================================================
 *  进度条窗口
 * ============================================================ */

typedef struct {
    wchar_t title[256];
    int totalMs;
    wchar_t* (*stageFn)(int elapsedMs, wchar_t *buf, int bufSize);
    void (*tickFn)(int elapsedMs);
    void *tickData;
    int cancelled;
} ProgCtx;

/* 当前正在运行的进度窗口（供 tick 回调动态调整总时长） */
static ProgCtx *g_currentProg = NULL;

static LRESULT CALLBACK ProgWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
    static ProgCtx *ctx = NULL;
    static HWND hBar, hLabel;
    static DWORD startTick;
    static UINT_PTR timerId;
    static int lastTick500 = -1;
    static int lastTotal = -1;

    switch (msg) {
    case WM_CREATE: {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        ctx = (ProgCtx *)cs->lpCreateParams;
        g_currentProg = ctx;
        lastTick500 = -1;
        lastTotal = -1;
        hLabel = CreateWindowW(L"STATIC", L"准备中...", WS_CHILD | WS_VISIBLE,
                               15, 20, 475, 25, hWnd, NULL, cs->hInstance, NULL);
        hBar = CreateWindowExW(0, PROGRESS_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                               15, 52, 475, 25, hWnd, NULL, cs->hInstance, NULL);
        SendMessageW(hBar, PBM_SETRANGE, 0, MAKELPARAM(0, ctx->totalMs));
        startTick = GetTickCount();
        timerId = SetTimer(hWnd, 1, 20, NULL);
        return 0;
    }
    case WM_TIMER: {
        DWORD elapsed = GetTickCount() - startTick;

        /* 总时长可能被 tick 回调动态改大/改小，及时刷新进度条范围 */
        if (ctx->totalMs != lastTotal) {
            lastTotal = ctx->totalMs;
            SendMessageW(hBar, PBM_SETRANGE, 0, MAKELPARAM(0, ctx->totalMs));
        }
        SendMessageW(hBar, PBM_SETPOS, elapsed, 0);

        int slot = elapsed / 500;
        if (slot != lastTick500) {
            lastTick500 = slot;
            if (ctx->tickFn) ctx->tickFn((int)elapsed);
        }
        wchar_t buf[256] = L"";
        if (ctx->stageFn) ctx->stageFn((int)elapsed, buf, 256);
        SetWindowTextW(hLabel, buf);

        if ((int)elapsed >= ctx->totalMs) {
            KillTimer(hWnd, timerId);
            DestroyWindow(hWnd);
        }
        return 0;
    }
    case WM_CLOSE:
        ctx->cancelled = 1;
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
}

static int RunProgress(HWND owner, ProgCtx *ctx) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = ProgWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"BDProgWnd";
    RegisterClassW(&wc);

    HWND hWnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
        L"BDProgWnd", ctx->title,
        WS_CAPTION | WS_VISIBLE,          /* 去掉 WS_SYSMENU：右上角不再出现叉号 */
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 155,
        owner, NULL, GetModuleHandleW(NULL), ctx);

    MSG msg;
    while (IsWindow(hWnd)) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        } else {
            Sleep(5);
        }
    }
    return !ctx->cancelled;
}

/* ============================================================
 *  阶段函数（全部文件级，返回 wchar_t*）
 * ============================================================ */

/* 全局指针（供 tick 回调取得数据） */
static void *g_modifyDataPtr = NULL;
static void *g_permDataPtr = NULL;

typedef struct {
    long long target;
    long long current;
    long long original;
    int patchEndMs;   /* 补丁阶段（数字到达目标）结束时间，-1 表示尚未结束 */
    int lastIncSec;   /* 上一次写入文件的秒数，确保“每秒”加一次 */
} ModifyData;

static wchar_t *StageConst(int ms, wchar_t *buf, int n) {
    (void)ms; (void)n;
    wcscpy(buf, L"正在校验哈希值");
    return buf;
}

static int g_failPatchSec = 12;

static wchar_t *StageModifySuccess(int ms, wchar_t *buf, int n) {
    (void)n;
    ModifyData *D = (ModifyData *)g_modifyDataPtr;
    if (ms < 2000) wcscpy(buf, L"正在备份缓存哈希文件");
    else if (ms < 10000) wcscpy(buf, L"正在破译哈希文件");
    else if (!D || D->patchEndMs < 0) wcscpy(buf, L"正在补丁哈希文件");
    else if (ms < D->patchEndMs + 5000) wcscpy(buf, L"将要完成");
    else wcscpy(buf, L"正在保存修改");
    return buf;
}

static wchar_t *StageModifyFail(int ms, wchar_t *buf, int n) {
    (void)n;
    int p1 = 2000;
    int p2 = p1 + 8000;
    int p3 = p2 + g_failPatchSec * 1000;
    int p4 = p3 + 5000;
    if (ms < p1) wcscpy(buf, L"正在备份缓存哈希文件");
    else if (ms < p2) wcscpy(buf, L"正在破译哈希文件");
    else if (ms < p3) wcscpy(buf, L"正在补丁哈希文件");
    else if (ms < p4) wcscpy(buf, L"修改异常正在恢复备份");
    else wcscpy(buf, L"");
    return buf;
}

static wchar_t *StagePermSuccess(int ms, wchar_t *buf, int n) {
    (void)n;
    int p1 = 2000, p2 = p1 + 13000, p3 = p2 + 8000, p4 = p3 + 7000, p5 = p4 + 3000;
    if (ms < p1) wcscpy(buf, L"正在备份缓存哈希文件组");
    else if (ms < p2) wcscpy(buf, L"正在破译哈希文件");
    else if (ms < p3) wcscpy(buf, L"正在补丁哈希文件");
    else if (ms < p4) wcscpy(buf, L"保存本次修改");
    else if (ms < p5) wcscpy(buf, L"清除备份文件");
    else wcscpy(buf, L"");
    return buf;
}

static wchar_t *StagePermFail(int ms, wchar_t *buf, int n) {
    (void)n;
    int p1 = 2000, p2 = p1 + 13000, p3 = p2 + 8000, p4 = p3 + 8000, p5 = p4 + 5000;
    if (ms < p1) wcscpy(buf, L"正在备份缓存哈希文件组");
    else if (ms < p2) wcscpy(buf, L"正在破译哈希文件");
    else if (ms < p3) wcscpy(buf, L"正在补丁哈希文件");
    else if (ms < p4) wcscpy(buf, L"保存失败日志");
    else if (ms < p5) wcscpy(buf, L"恢复备份文件");
    else wcscpy(buf, L"");
    return buf;
}

/* ============================================================
 *  修改时长：tick 回调 + 数据
 * ============================================================ */

static void TickModifySuccess(int ms) {
    ModifyData *D = (ModifyData *)g_modifyDataPtr;
    if (!D) return;
    /* 补胎阶段从第 10 秒开始；每过一秒把数字增加随机 1~40，直到等于目标 */
    if (ms >= 10000 && D->patchEndMs < 0) {
        int sec = ms / 1000;
        if (sec != D->lastIncSec) {
            D->lastIncSec = sec;
            if (D->current < D->target) {
                D->current += 1 + rand() % 40;
                if (D->current > D->target) D->current = D->target;
                WriteLL(FILE_RESTRICT, D->current);
            }
            if (D->current >= D->target) {
                D->patchEndMs = ms;
                if (g_currentProg) g_currentProg->totalMs = ms + 5000 + 2000;
            } else if (g_currentProg && g_currentProg->totalMs - ms <= 2000) {
                /* 保底：还没到目标就快走完进度条时，自动延长 */
                g_currentProg->totalMs = ms + 2000;
            }
        }
    }
}

static void TickModifyFail(int ms) {
    // 失败阶段本来就不写数值（备份中），最后恢复在 TryModifyDuration 里
    (void)ms;
}

/* ============================================================
 *  修改时长主流程
 * ============================================================ */

static int TryModifyDuration(long long newValue) {
    int r = rand() % 100;
    int success = (r < 80);

    long long original = 0;
    ReadLL(FILE_RESTRICT, &original);

    if (success) {
        ModifyData D = { newValue, original, original, -1, -1 };
        g_modifyDataPtr = &D;

        /* 预估补丁耗时（平均每秒约 20，略保守），实际到目标时再校正 */
        long long delta = newValue - original;
        if (delta < 1) delta = 1;
        int estPatchMs = (int)(delta * 1000 / 15);
        if (estPatchMs < 1000) estPatchMs = 1000;

        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在校验哈希值");
        ctx.totalMs = 10000 + estPatchMs + 5000 + 2000;
        ctx.stageFn = StageModifySuccess;
        ctx.tickFn = TickModifySuccess;
        RunProgress(NULL, &ctx);

        // 最终确保写入 target
        WriteLL(FILE_RESTRICT, newValue);

        g_modifyDataPtr = NULL;
        MessageBoxW(NULL, L"恭喜，本次修改成功！", L"提示", MB_OK | MB_ICONINFORMATION);
        return 1;
    } else {
        int patchSec = 12 + rand() % 19; // 12~30
        g_failPatchSec = patchSec;

        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在校验哈希值");
        ctx.totalMs = 2000 + 8000 + patchSec * 1000 + 5000;
        ctx.stageFn = StageModifyFail;
        ctx.tickFn = TickModifyFail;
        RunProgress(NULL, &ctx);

        WriteLL(FILE_RESTRICT, original); // 恢复
        MessageBoxW(NULL, L"本次修改失败，请稍后重试！", L"提示", MB_OK | MB_ICONWARNING);
        return 0;
    }
}

/* ============================================================
 *  永久权限：tick 回调 + 数据
 * ============================================================ */

typedef struct {
    long long val;
    long long original;
    long long floor;    /* 本次下坡的目标地板值 */
    int ticks;          /* 已写文件的次数（用于加速下坡） */
    int wrote4;
    int wroteFlag;
} PermData;

static void TickPermSuccess(int ms) {
    PermData *D = (PermData *)g_permDataPtr;
    if (!D) return;
    // 补丁阶段 [15s, 23s)：每 0.5s 真实改写 Restricted.txt
    // 加速“爬坡”下坡，最终落到随机地板（-10000 ~ -6000）
    if (ms >= 15000 && ms < 23000) {
        D->ticks++;
        long long step = 100 + (long long)D->ticks * (60 + rand() % 41);
        D->val -= step;
        if (D->val < D->floor) D->val = D->floor;
        WriteLL(FILE_RESTRICT, D->val);
    }
    // 收尾：数字必须回到 1
    if (ms >= 23000 && ms < 24000) {
        D->val = 1;
        WriteLL(FILE_RESTRICT, 1);
    }
    // 保存阶段 [23s, 30s) 写 UserUp=4（只写一次）
    if (ms >= 23000 && ms < 30000 && !D->wrote4) {
        WriteLL(FILE_USERUP, 4);
        D->wrote4 = 1;
    }
}

static void TickPermFail(int ms) {
    PermData *D = (PermData *)g_permDataPtr;
    if (!D) return;
    // 补丁阶段 [15s, 23s)：每 0.5s 真实改写 Restricted.txt
    // 加速下坡到随机地板（-1200 ~ -600）
    if (ms >= 15000 && ms < 23000) {
        D->ticks++;
        long long step = 10 + (long long)D->ticks * (8 + rand() % 8);
        D->val -= step;
        if (D->val < D->floor) D->val = D->floor;
        WriteLL(FILE_RESTRICT, D->val);
    }
    if (ms >= 23000 && ms < 31000 && !D->wroteFlag) {
        WriteLL(FILE_FAILFLAG, 1);
        D->wroteFlag = 1;
    }
    if (ms >= 31000) {
        WriteLL(FILE_RESTRICT, D->original);
    }
}

static int TryPermanent(void) {
    int r = rand() % 100;
    int success = (r < 35);

    long long original = 0;
    ReadLL(FILE_RESTRICT, &original);

    if (success) {
        PermData D = { 0, original, -(6000 + rand() % 4001), 0, 0, 0 };
        g_permDataPtr = &D;

        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在获取永久版权限");
        ctx.totalMs = 2000 + 13000 + 8000 + 7000 + 3000;
        ctx.stageFn = StagePermSuccess;
        ctx.tickFn = TickPermSuccess;
        RunProgress(NULL, &ctx);

        WriteLL(FILE_RESTRICT, 1);
        WriteLL(FILE_USERUP, 4);

        g_permDataPtr = NULL;
        MessageBoxW(NULL, L"你已成功获取到永久版权限！", L"提示", MB_OK | MB_ICONINFORMATION);
        return 1;
    } else {
        PermData D = { 0, original, -(600 + rand() % 601), 0, 0, 0 };
        g_permDataPtr = &D;

        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在获取永久版权限");
        ctx.totalMs = 2000 + 13000 + 8000 + 8000 + 5000;
        ctx.stageFn = StagePermFail;
        ctx.tickFn = TickPermFail;
        RunProgress(NULL, &ctx);

        WriteLL(FILE_RESTRICT, original);
        WriteLL(FILE_FAILFLAG, 1);

        g_permDataPtr = NULL;
        MessageBoxW(NULL, L"对不起，您的电脑无法获取永久版权限", L"提示", MB_OK | MB_ICONWARNING);
        return 0;
    }
}

/* ============================================================
 *  主流程
 * ============================================================ */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmd, int nShow) {
    (void)hInst; (void)hPrev; (void)cmd; (void)nShow;
    srand((unsigned)time(NULL) ^ GetTickCount());
    EnsureDir();
    InitDataFiles();
    InitCommonControls();

    long long userUp = 0;
    if (!ReadLL(FILE_USERUP, &userUp)) {
        MessageBoxW(NULL, L"校验出错，请重新安装软件！", L"错误", MB_OK | MB_ICONERROR);
        return 1;
    }

    if (userUp >= 3) {
        MsgBoxAutoClose15(L"已获取到会员", L"提示");
        return 0;
    }

    if (!FileExistsW(FILE_RESTRICT)) {
        MessageBoxW(NULL, L"校验出错，请重新安装软件！", L"错误", MB_OK | MB_ICONERROR);
        return 1;
    }

    long long inputVal = 0;
    if (!PromptNumber(NULL, L"请输入当前剩余时长：", 0, 999,
                     L"输入异常", &inputVal, 0, 0, NULL)) {
        return 0;
    }

    long long restrictedVal = 0;
    if (!ReadLL(FILE_RESTRICT, &restrictedVal)) {
        MessageBoxW(NULL, L"校验出错，请重新安装软件！", L"错误", MB_OK | MB_ICONERROR);
        return 1;
    }

    if (inputVal != restrictedVal) {
        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在校验哈希值");
        ctx.totalMs = 3000;
        ctx.stageFn = StageConst;
        RunProgress(NULL, &ctx);
        MessageBoxW(NULL, L"输入错误", L"提示", MB_OK | MB_ICONWARNING);
        return 0;
    }

    /* 校验一致：5 秒进度条 */
    {
        ProgCtx ctx = {0};
        wcscpy(ctx.title, L"正在校验哈希值");
        ctx.totalMs = 5000;
        ctx.stageFn = StageConst;
        RunProgress(NULL, &ctx);
    }

    /* 第二个输入框：下方带“尝试获取永久版权限”按钮
       只允许输入 大于当前剩余时长 且 小于 255 的数值 */
    long long targetVal = 0;
    int permClicked = 0;
    int permDisabled = FileExistsW(FILE_FAILFLAG);
    int ok = PromptNumber(NULL, L"请输入希望试用剩余时长",
                          restrictedVal + 1, 254,
                          L"你输入的数值应大于当前剩余时长并小于255",
                          &targetVal, 1, permDisabled, &permClicked);

    if (permClicked) {
        TryPermanent();
        return 0;
    }
    if (!ok) return 0;   /* 取消 */

    TryModifyDuration(targetVal);
    return 0;
}