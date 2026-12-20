/* BDProtect 内核驱动 (1.0.6)
 *
 * 功能：
 *   1. Minifilter：拦截非系统进程对“未记录文件夹”的写入/删除，
 *      通过通信端口把事件发给用户态 BDProtect.exe，等待裁决
 *      （允许 / 不允许 / 永久允许），超时 25 秒默认放行（失败开放，
 *      避免用户态异常时卡死系统）。
 *   2. 进程创建通知：新进程启动时通知用户态做“启动前云端病毒库比对”，
 *      用户态判定为病毒时返回拒绝，驱动将 CreationStatus 置为
 *      STATUS_ACCESS_DENIED，程序无法启动。
 *
 * 通信：FltMgr 通信端口 \BDProtectPort
 *   消息 BD_MESSAGE { Type, ProcessId, Path[] }  （驱动 → 用户态）
 *   回复 BD_REPLY   { Id, Verdict }              （用户态 → 驱动）
 *
 * 注意：x64 系统需要有效签名（测试模式可用测试签名）。
 */

#include <fltKernel.h>
#include <ntddk.h>

#define BD_PORT_NAME     L"\\BDProtectPort"
#define BD_MAX_PATH      512
#define BD_REPLY_TIMEOUT (25 * 1000)   /* 毫秒 */

#define BD_EVENT_FILE    1   /* 文件写入/删除 */
#define BD_EVENT_PROC    2   /* 进程启动前检查 */

#define BD_VERDICT_ALLOW        1
#define BD_VERDICT_DENY         2
#define BD_VERDICT_ALLOW_ALWAYS 3

typedef struct _BD_MESSAGE {
    ULONG Type;
    ULONG ProcessId;
    ULONG Id;                 /* 事件编号，回复时带回 */
    WCHAR Path[BD_MAX_PATH];
} BD_MESSAGE, *PBD_MESSAGE;

typedef struct _BD_REPLY {
    ULONG Id;
    ULONG Verdict;
} BD_REPLY, *PBD_REPLY;

/* 等待用户态裁决的挂起事件 */
typedef struct _BD_PENDING {
    ULONG Id;
    ULONG Verdict;            /* 0 = 未裁决 */
    KEVENT Event;
    LIST_ENTRY Link;
} BD_PENDING, *PBD_PENDING;

static PFLT_FILTER gFilter = NULL;
static PFLT_PORT gPort = NULL;
static PFLT_PORT gClientPort = NULL;
static LIST_ENTRY gPendingList;
static KSPIN_LOCK gPendingLock;
static ULONG gNextId = 1;

/* ---------------- 端口 ---------------- */

static NTSTATUS BdPortConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie,
                              PVOID ConnectionContext, ULONG SizeOfContext,
                              PVOID* PortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *PortCookie = NULL;
    gClientPort = ClientPort;
    DbgPrint("[BDKdrv] user-mode connected\n");
    return STATUS_SUCCESS;
}

static VOID BdPortDisconnect(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gClientPort) {
        FltCloseClientPort(gFilter, &gClientPort);
        gClientPort = NULL;
    }
    DbgPrint("[BDKdrv] user-mode disconnected\n");
}

/* 用户态裁决送达 */
static NTSTATUS BdPortMessage(PVOID PortCookie, PVOID InputBuffer, ULONG InputBufferLength,
                              PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(ReturnOutputBufferLength);

    if (!InputBuffer || InputBufferLength < sizeof(BD_REPLY))
        return STATUS_INVALID_PARAMETER;

    PBD_REPLY reply = (PBD_REPLY)InputBuffer;
    KIRQL irql;
    KeAcquireSpinLock(&gPendingLock, &irql);
    PLIST_ENTRY e = gPendingList.Flink;
    while (e != &gPendingList) {
        PBD_PENDING p = CONTAINING_RECORD(e, BD_PENDING, Link);
        if (p->Id == reply->Id) {
            p->Verdict = reply->Verdict;
            KeSetEvent(&p->Event, IO_NO_INCREMENT, FALSE);
            break;
        }
        e = e->Flink;
    }
    KeReleaseSpinLock(&gPendingLock, irql);
    return STATUS_SUCCESS;
}

/* 发送事件并等待用户态裁决；返回裁决（超时/未连接 = 放行） */
static ULONG BdAskUserMode(ULONG type, ULONG pid, PCWSTR path)
{
    if (!gClientPort) return BD_VERDICT_ALLOW;

    BD_PENDING pending;
    pending.Id = InterlockedIncrement(&gNextId);
    pending.Verdict = 0;
    KeInitializeEvent(&pending.Event, NotificationEvent, FALSE);

    KIRQL irql;
    KeAcquireSpinLock(&gPendingLock, &irql);
    InsertTailList(&gPendingList, &pending.Link);
    KeReleaseSpinLock(&gPendingLock, irql);

    BD_MESSAGE msg;
    msg.Type = type;
    msg.ProcessId = pid;
    msg.Id = pending.Id;
    wcsncpy(msg.Path, path, BD_MAX_PATH - 1);
    msg.Path[BD_MAX_PATH - 1] = 0;

    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)BD_REPLY_TIMEOUT * 10 * 1000);

    NTSTATUS st = FltSendMessage(gFilter, &gClientPort, &msg, sizeof(msg),
                                 NULL, NULL, &timeout);
    if (st == STATUS_SUCCESS)
        KeWaitForSingleObject(&pending.Event, Executive, KernelMode, FALSE, &timeout);

    ULONG verdict = pending.Verdict;
    if (verdict == 0) verdict = BD_VERDICT_ALLOW;   /* 超时失败开放 */

    KeAcquireSpinLock(&gPendingLock, &irql);
    RemoveEntryList(&pending.Link);
    KeReleaseSpinLock(&gPendingLock, irql);
    return verdict;
}

/* ---------------- Minifilter：文件写入拦截 ---------------- */

/* 是否系统路径（驱动侧粗筛，减少上行消息量） */
static BOOLEAN BdIsSystemPath(PCWSTR path)
{
    static const WCHAR* prefixes[] = {
        L"\\Windows\\", L"\\windows\\",
        L"\\Program Files\\", L"\\Program Files (x86)\\",
        L"\\ProgramData\\Microsoft\\",
        L"\\$Recycle.Bin\\", L"\\System Volume Information\\"
    };
    for (int i = 0; i < (int)(sizeof(prefixes) / sizeof(prefixes[0])); i++) {
        const WCHAR* p = prefixes[i];
        /* 简单包含匹配 */
        SIZE_T pl = wcslen(p);
        for (const WCHAR* s = path; *s; s++) {
            SIZE_T j = 0;
            while (j < pl && s[j] && (s[j] | 0x20) == (p[j] | 0x20)) j++;
            if (j == pl) return TRUE;
        }
    }
    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS BdPreCreate(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    HANDLE pid = PsGetCurrentProcessId();
    if ((ULONG)(ULONG_PTR)pid <= 4)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* 只关心写入/删除意图 */
    ACCESS_MASK access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!(access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
                    DELETE | WRITE_DAC | WRITE_OWNER)))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS st = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(st)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FltParseFileNameInformation(nameInfo);

    /* 目录创建本身不管；系统路径不管 */
    if (BdIsSystemPath(nameInfo->Name.Buffer)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    WCHAR pathBuf[BD_MAX_PATH];
    ULONG copyLen = nameInfo->Name.Length / sizeof(WCHAR);
    if (copyLen >= BD_MAX_PATH) copyLen = BD_MAX_PATH - 1;
    wcsncpy(pathBuf, nameInfo->Name.Buffer, copyLen);
    pathBuf[copyLen] = 0;
    FltReleaseFileNameInformation(nameInfo);

    ULONG verdict = BdAskUserMode(BD_EVENT_FILE, (ULONG)(ULONG_PTR)pid, pathBuf);
    if (verdict == BD_VERDICT_DENY) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------------- 进程创建通知：启动前云查 ---------------- */

static void BdProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    if (!CreateInfo) return;   /* 进程退出 */
    if (!CreateInfo->FileOpenNameAvailable || !CreateInfo->ImageFileName)
        return;

    PCWSTR path = CreateInfo->ImageFileName->Buffer;
    /* 系统目录下的程序不查（驱动侧粗筛） */
    if (BdIsSystemPath(path)) return;

    ULONG verdict = BdAskUserMode(BD_EVENT_PROC, (ULONG)(ULONG_PTR)ProcessId, path);
    if (verdict == BD_VERDICT_DENY) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        DbgPrint("[BDKdrv] blocked process start: %ws\n", path);
    }
}

/* ---------------- 注册 ---------------- */

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE, 0, BdPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gFilterReg = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,                      /* Flags */
    NULL,                   /* ContextRegistration */
    gCallbacks,
    NULL,                   /* FilterUnload */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    InitializeListHead(&gPendingList);
    KeInitializeSpinLock(&gPendingLock);

    NTSTATUS st = FltRegisterFilter(DriverObject, &gFilterReg, &gFilter);
    if (!NT_SUCCESS(st)) return st;

    /* 通信端口 */
    PSECURITY_DESCRIPTOR sd = NULL;
    UNICODE_STRING portName;
    RtlInitUnicodeString(&portName, BD_PORT_NAME);
    st = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(st)) {
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName,
                                   OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                                   NULL, sd);
        st = FltCreateCommunicationPort(gFilter, &gPort, &oa, NULL,
                                        BdPortConnect, BdPortDisconnect,
                                        BdPortMessage, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (!NT_SUCCESS(st)) {
        FltUnregisterFilter(gFilter);
        return st;
    }

    st = PsSetCreateProcessNotifyRoutineEx(BdProcessNotify, FALSE);
    if (!NT_SUCCESS(st)) {
        FltCloseCommunicationPort(gPort);
        FltUnregisterFilter(gFilter);
        return st;
    }

    st = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(st)) {
        PsSetCreateProcessNotifyRoutineEx(BdProcessNotify, TRUE);
        FltCloseCommunicationPort(gPort);
        FltUnregisterFilter(gFilter);
        return st;
    }

    DbgPrint("[BDKdrv] BDProtect kernel driver started\n");
    return STATUS_SUCCESS;
}
