#include "bd_common.h"

/* 硬盘分区防护（1.0.6 扩展）：监控所有物理磁盘的第一扇区
   （MBR 分区表 / GPT 保护引导头）。电脑插了几块盘就防护几块盘，
   修改或写入逻辑锁都会触发拦截弹窗；超时或“不允许”自动回写恢复。 */

#define MAX_DRIVES 16

typedef struct {
    int  index;          /* PhysicalDriveN 的 N */
    BYTE baseline[512];
    BOOL valid;
} DRIVE_WATCH;

static BOOL drive_read_sector(int index, BYTE* buf)
{
    wchar_t dev[64];
    swprintf(dev, 64, L"\\\\.\\PhysicalDrive%d", index);
    HANDLE h = CreateFileW(dev, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD bytes = 0;
    BOOL ok = ReadFile(h, buf, 512, &bytes, NULL);
    CloseHandle(h);
    return ok && bytes == 512;
}

static BOOL drive_write_sector(int index, const BYTE* buf)
{
    wchar_t dev[64];
    swprintf(dev, 64, L"\\\\.\\PhysicalDrive%d", index);
    HANDLE h = CreateFileW(dev, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    DWORD bytes = 0;
    BOOL ok = WriteFile(h, buf, 512, &bytes, NULL) && bytes == 512;
    CloseHandle(h);
    return ok;
}

static DWORD WINAPI partition_watch_thread(LPVOID param)
{
    DRIVE_WATCH* w = (DRIVE_WATCH*)param;
    wchar_t target[64];
    swprintf(target, 64, L"PhysicalDrive%d 第一扇区(分区表)", w->index);

    if (!drive_read_sector(w->index, w->baseline)) {
        bd_log(L"[Part] PhysicalDrive%d 无法读取，跳过", w->index);
        w->valid = FALSE;
        return 0;
    }
    w->valid = TRUE;
    bd_log(L"[Part] 已挂载分区防护: PhysicalDrive%d", w->index);

    /* 兼容旧逻辑：0 号盘继续写 mbr.bak，控制中心“恢复并急停”仍然可用 */
    if (w->index == 0) {
        FILE* f = _wfopen(BD_MBR_BAK, L"wb");
        if (f) { fwrite(w->baseline, 1, 512, f); fclose(f); }
    }

    BYTE current[512];
    while (1) {
        if (g_bPaused || (!g_bMbrPrt && !g_bPartPrt)) { Sleep(1000); continue; }
        Sleep(2000);

        if (!drive_read_sector(w->index, current)) continue;

        if (memcmp(w->baseline, current, 512) != 0) {
            bd_log(L"[Part] 检测到分区表被修改: %s", target);

            /* 弹窗期间冻结全部用户进程，阻止破坏程序继续写入 */
            bd_freeze_all();
            int decision = bd_show_popup(L"硬盘分区防护告警",
                                         L"硬盘分区表被修改（可能正在被写入逻辑锁）！\n"
                                         L"[同意] 放行并更新基线\n"
                                         L"[覆写并急停] 恢复原分区表并蓝屏\n"
                                         L"（5 秒无操作将自动恢复原分区表，不蓝屏）",
                                         2, 5);
            bd_thaw_all();
            if (decision == BD_POPUP_SUPPRESSED) continue;

            const wchar_t* rtype = (w->index == 0) ? L"MBR防护" : L"分区防护";
            if (decision == IDYES) {
                bd_log(L"[Part] 用户同意分区表修改，更新基线: %s", target);
                bd_record_add(rtype, target, L"同意");
                memcpy(w->baseline, current, 512);
                if (w->index == 0) {
                    FILE* f = _wfopen(BD_MBR_BAK, L"wb");
                    if (f) { fwrite(w->baseline, 1, 512, f); fclose(f); }
                }
            } else {
                BOOL restored = drive_write_sector(w->index, w->baseline);
                bd_log(L"[Part] 回写%s: %s", restored ? L"完成" : L"失败", target);

                if (decision == IDNO) {
                    bd_record_add(rtype, target, L"恢复并急停");
                    bd_trigger_bsod();
                } else {
                    bd_record_add(rtype, target, L"已恢复");
                }
            }
        }
    }
    return 0;
}

void bd_mbr_monitor_start(void)
{
    for (int i = 0; i < MAX_DRIVES; i++) {
        BYTE probe[512];
        if (!drive_read_sector(i, probe)) {
            /* 磁盘编号连续排布，连续失败两个后停止探测 */
            if (!drive_read_sector(i + 1, probe)) break;
        }
        DRIVE_WATCH* w = (DRIVE_WATCH*)calloc(1, sizeof(DRIVE_WATCH));
        if (!w) continue;
        w->index = i;
        CreateThread(NULL, 0, partition_watch_thread, w, 0, NULL);
    }
}
