#ifndef BD_COMMON_H
#define BD_COMMON_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdarg.h>
#include <shellapi.h>
#include "bd_paths.h"

/* 缓存目录下的文件/目录路径：由 bd_paths 按当前缓存位置（默认 C:\BDtemp，
   安装时可改）生成。返回线程本地缓冲，勿在同一表达式中多次使用，
   使用前必须先调用 bd_paths_init()。 */
#define BD_TEMP_DIR      bd_cache_root()
#define BD_FILES_SNAP    bd_cache_path(L"files.snap")
#define BD_MBR_BAK       bd_cache_path(L"mbr.bak")
#define BD_LOG_FILE      bd_cache_path(L"bd.log")
#define BD_RECORDS_FILE  bd_cache_path(L"records.log")
#define BD_FILE_BAK_DIR  bd_cache_path(L"FileBackup")
#define BD_WHITELIST     bd_cache_path(L"net_whitelist.txt")
#define BD_TOOL_CACHE    bd_cache_path(L"PracticalToolbox.txt")

/* 运行状态目录：配置和“退出”标志文件放在这里，并收紧 ACL，
   只允许 SYSTEM / Administrators 写入。这样普通进程无法通过
   写 stop.flag 或改 config.ini 来关闭防护。 */
#define BD_STATE_DIR     L"C:\\ProgramData\\BDProtect"
#define BD_STOP_FLAG     BD_STATE_DIR L"\\stop.flag"
#define BD_CONFIG_FILE   BD_STATE_DIR L"\\config.ini"

/* 旧的配置位置：升级时迁移一次，之后不再使用 */
#define BD_OLD_CONFIG_FILE bd_cache_path(L"config.ini")

/* 用于保存“标志类文件”的深层目录。
   这些文件在卸载和更新时都不能被删除或修改。 */
#define BD_STORE_DIR     L"C:\\ProgramData\\Microsoft\\Windows\\Caches\\BDProtectData"
#define BD_RESTRICTED    BD_STORE_DIR L"\\Restricted.txt"
#define BD_USERUP        BD_STORE_DIR L"\\UserUp.txt"

/* 文件阈值 */
#define FILE_DELETE_THRESHOLD   10
#define FILE_MODIFY_THRESHOLD   5
#define FILE_RECHECK_INTERVAL_MS 15000

/* 文件保护抑制期（用户点击“继续”后） */
#define FILE_SUSPEND_MS          (5 * 60 * 1000)

/* 弹窗超时 */
#define FILE_DIALOG_TIMEOUT_MS   15000

/* 启动静默期内弹窗被抑制时的返回值：调用方应“不做任何动作” */
#define BD_POPUP_SUPPRESSED      (-99)

/* 云端病毒库试用：初始 90 分钟，提交 3 个样本后永久解锁 */
#define BD_TRIAL_MINUTES         90
#define BD_UNLOCK_SAMPLES        3

/* 后台防护进程启动后的静默期：这段时间内不弹任何防护弹窗 */
#define BD_STARTUP_GRACE_MS      30000

extern HANDLE g_hFileSuspendEvent;
extern BOOL g_bPaused;
extern BOOL g_bFilePrt, g_bRegPrt, g_bMbrPrt, g_bNetPrt, g_bInjectPrt, g_bCloudPrt;
/* 1.0.6 新增防护开关 */
extern BOOL g_bStartupPrt, g_bAssocPrt, g_bDrvPrt, g_bPolicyPrt, g_bIfeoPrt;
extern BOOL g_bPartPrt, g_bRansomPrt, g_bResPrt, g_bBehaviorPrt, g_bKernelPrt;
extern BOOL g_bShutdownPrt;   /* 2.0.1 关机阻止 */

void bd_log(const wchar_t* fmt, ...);
BOOL bd_enable_privilege(LPCWSTR name);
void bd_enable_core_privileges(void);
void bd_force_reboot(void);
void bd_trigger_bsod(void);
void bd_cleanup_critical(void);
void bd_start_self_guard(void);
void bd_install_crash_guard(void);
void bd_ui_init(void);
void bd_ui_no_grace(void);   /* 关闭启动静默期（关机阻止这类短命实例用） */

/* 首次初始化进度条（2.0.2）：缓存目录不存在 / 首次运行时显示 */
void bd_splash_show(void);
void bd_splash_step(const wchar_t* text, int percent);
void bd_splash_close(void);

/* 初始文件备份是否已完成（首次启动进度条等待它） */
extern volatile LONG g_backupDone;
BOOL bd_popup_grace_active(void);

/* 路径辅助 */
void bd_get_app_dir(wchar_t* out, int cap);
void bd_get_app_file(const wchar_t* name, wchar_t* out, int cap);
void bd_ensure_store_dir(void);
void bd_ensure_state_dir(void);
void bd_harden_dir(const wchar_t* dir);
BOOL bd_is_own_app_path(const wchar_t* path);
/* 安装目录或缓存目录（含旧默认 C:\BDtemp）→ 扫描/防护一律放行 */
BOOL bd_is_own_path(const wchar_t* path);
/* 文本（值数据/命令行/键名/任务名）是否出自本软件自己 → 各防护模块统一放行 */
BOOL bd_is_self_ref(const wchar_t* text);
/* 本软件自己正在批量写文件（勒索回滚/探针补全/初始备份）时置位，
   文件防护据此丢弃这些“自己造成”的变更通知，不再自己拦自己 */
void bd_self_busy(BOOL on);
BOOL bd_is_self_busy(void);

/* 文件哈希（MD5，32 位小写十六进制）。失败返回 FALSE，out 置空。 */
BOOL bd_file_md5(const wchar_t* path, wchar_t* out, int cap);
BOOL bd_is_hex32(const wchar_t* s);

/* UI 弹窗 (返回 IDYES/IDNO/IDCANCEL/IDOK/IDRETRY)
   type: 1 文件/注册表 2 MBR/分区 3 网络 4 静默提示(3秒) 5 病毒拦截 6 单按钮提示
         7 读写限制(允许/不允许/永久允许，超时默认不允许)
         8 资源占用/行为预判(继续运行/阻止运行，超时默认继续)
         9 行为预判(继续运行/不运行，默认继续) */
int bd_show_popup(const wchar_t* title, const wchar_t* text, int type, int timeoutSec);

/* 进程挂起/恢复/结束（用线程遍历实现，不依赖 ntdll 未导出接口） */
void bd_suspend_pid(DWORD pid);
void bd_resume_pid(DWORD pid);
BOOL bd_kill_pid(DWORD pid);
/* 冻结/解冻“与本次告警有关”的进程（弹窗期间阻止目标继续破坏）。
   先 bd_freeze_add_target 登记目标 PID，再 bd_freeze_all；不再冻结全系统。 */
void bd_freeze_add_target(DWORD pid);
void bd_freeze_all(void);
void bd_thaw_all(void);

/* 记录本软件自己写入的 IFEO 映像劫持（防止自身拦截被自己报“映像劫持防护”） */
void bd_ifeo_self_mark(const wchar_t* baseName);
BOOL bd_ifeo_self_recent(const wchar_t* baseName);
/* 设置/解除 IFEO 拦截（劫持到本程序 /blocked） */
void bd_set_ifeo_block(const wchar_t* exePath, BOOL block);

/* 勒索探针路径判断（探针文件不进入文件/云端防护统计） */
BOOL bd_is_probe_path(const wchar_t* path);

/* 云端病毒库对单个文件做 size+MD5 比对，返回 0 无命中/1 精确/2 疑似 */
int bd_cloud_check_file(const wchar_t* path, wchar_t* outName, int cap);

/* 拦截记录 */
void bd_record_add(const wchar_t* type, const wchar_t* target, const wchar_t* choice);

/* 云端病毒库试用状态 */
int  bd_cloud_get_minutes(void);
void bd_cloud_set_minutes(int minutes);
int  bd_cloud_get_userup(void);
void bd_cloud_inc_userup(void);
BOOL bd_cloud_is_unlocked(void);
BOOL bd_cloud_expired(void);

/* 监控模块 */
void bd_file_monitor_start(void);
void bd_reg_monitor_start(void);
void bd_mbr_monitor_start(void);
void bd_net_monitor_start(void);
void bd_inject_monitor_start(void);
void bd_cloud_monitor_start(void);
/* 1.0.6 新增监控模块 */
void bd_guard_monitor_start(void);     /* 启动项/关联项/驱动/组策略/映像劫持 */
void bd_ransom_monitor_start(void);    /* 勒索探针 */
void bd_resource_monitor_start(void);  /* 资源持续占用 */
void bd_behavior_monitor_start(void);  /* 程序行为预判 */
void bd_kernel_monitor_start(void);    /* 内核驱动客户端（读写限制 + 启动前云查） */
void bd_rwlimit_user_start(void);      /* 用户态读写限制（驱动不可用时） */

/* 关机阻止（2.0.1）：IFEO 劫持 shutdown.exe → 询问 → 转发真实关机 */
void bd_shutdown_guard_start(void);

#endif
