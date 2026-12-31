#pragma once
/* Host only. Never call console services or the loader. */
#define DATA_DIR "state"
#define PLDMGR_DIR "catalog"
#ifdef __APPLE__
#define st_mtim st_mtimespec
#endif
struct kinfo_proc {
    int ki_structsize, ki_pid, ki_rssize;
    char ki_comm[20];
};
#ifndef SEQMGR_TEST_LAN
/* lan.h leaves out its state in host tests. The listener is closed, so no pairing code is shown. */
static struct {
    int listener;
    char pair_code[8];
} lan = {.listener = -1};
#endif
#define CTL_KERN 1
#define KERN_PROC 2
#define KERN_PROC_PROC 3
#define sysctl(...) (-1)
#define sysctlbyname(...) (-1)
#define klog_printf(...) ((void)0)
#define kernel_dynlib_resolve(...) ((intptr_t)0)
#define socket(...) (-1)
