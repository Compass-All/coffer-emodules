#include "syscalls.h"
#include <types.h>
#include "../panic/panic.h"
#include "../debug/debug.h"
#include "../memory/page_pool.h"
#include "../memory/memory.h"
#include "../emod_table/emod_table.h"
#include "../eval/eval.h"
#include <util/gnu_attribute.h>
#include <util/register.h>
#include <emodules/ecall.h>
#include <enclave/enclave_ops.h>
#include <enclave/syscall.h>
#include <emodules/emod_manager/emod_manager.h>
#include <emodules/emodule_id.h>
#include <message/message.h>
#include <message/short_message.h>
#include "../memory/page_table.h"
#include "../util/string.h"
#include "../util/sysinfo.h"
#include "emodules/debug.h"
#include "emodules/emod_futex/emod_futex.h"
#include "emodules/grand_lock.h"
#include "enclave/threads.h"
#include "memory/memory.h"
#include "sys/types.h"

#include <emodules/emod_uart/emod_uart.h>
#include <emodules/emod_vfs/emod_vfs.h>
#include <emodules/emod_net/emod_net.h>

#include "enclave/proxy_syscalls.h"
#include "../util/uaccess.h"

#include <sys/stat.h>
#include <time.h>

// to be implemented:
/**
 * fsync, unlink, ftruncate, fcntl, gettimeofday,
 * getpid, geteuid, getcwd, time, getdents64,
 * rt_sigaction, rt_sigprocmask, execve, uname,
 * readlink, arch_prctl, set_tid_address,
 * set_robust_list, prlimit64
 */

// Syscall numbers for RISC-V
#define SYS_getcwd 			17
#define SYS_dup 			23
#define SYS_fcntl 			25
#define SYS_mkdirat 		34	// 0x22
#define SYS_unlinkat 		35
#define SYS_ftruncate		46
#define SYS_faccessat 		48
#define SYS_chdir 			49
#define SYS_openat 			56
#define SYS_close 			57	// 0x39
#define SYS_getdents 		61
#define SYS_lseek 			62
#define SYS_read 			63
#define SYS_write 			64	// 0x40
#define SYS_readv 			65
#define SYS_writev 			66
#define SYS_pread 			67
#define SYS_pwrite 			68
#define SYS_fstatat 		79
#define SYS_fstat 			80	// 0x50
#define SYS_fsync			82
#define SYS_exit 			93	// 0x5d
#define SYS_exit_group 		94
#define SYS_set_tid_address 96
#define SYS_futex	 		98
#define SYS_nanosleep		101
#define SYS_clock_gettime	113
#define SYS_sched_setaffinity 122
#define SYS_sched_getaffinity 122
#define SYS_sched_yield		124
#define SYS_kill 			129
#define SYS_signalstack		132
#define SYS_rt_sigaction 	134
#define SYS_times 			153
#define SYS_uname 			160
#define SYS_getrusage 		165
#define SYS_prctl			167
#define SYS_getcpu	 		168
#define SYS_gettimeofday 	169 // 0xa9
#define SYS_getpid 			172
#define SYS_getppid 		173
#define SYS_getuid 			174
#define SYS_geteuid 		175
#define SYS_getgid 			176
#define SYS_getegid 		177
#define SYS_gettid			178
#define SYS_sysinfo 		179

/*** Proxy network syscalls ***/
#define SYS_epoll_create1   20
#define SYS_epoll_ctl		21
#define SYS_epoll_pwait     22

#define SYS_pipe2			59

#define SYS_socket 			198
#define SYS_socketpair 		199
#define SYS_bind 			200
#define SYS_listen 			201
#define SYS_accept 			202
#define SYS_connect 		203
#define SYS_getsockname 	204
#define SYS_getpeername 	205
#define SYS_sendto 			206
#define SYS_recvfrom 		207
#define SYS_setsockopt 		208
#define SYS_getsockopt 		209
#define SYS_shutdown 		210
#define SYS_sendmsg 		211
#define SYS_recvmsg 		212
#define SYS_readahead 		213
#define SYS_accept4 		242
/*******************************/

#define SYS_brk 			214
#define SYS_munmap 			215
#define SYS_mremap 			216
#define SYS_clone 			220
#define SYS_mmap 			222
#define SYS_prlimit64 		261
#define SYS_open 			1024
#define SYS_link 			1025
#define SYS_unlink 			1026
// #define SYS_mkdir 			1030
#define SYS_access 			1033
#define SYS_stat 			1038
#define SYS_lstat 			1039
#define SYS_time 			1062
#define SYS_getmainvars 	2011

#define MAX_OPTION_LEN 256  // used by SYS_setsockopt

static emod_vfs_t emod_vfs;
static emod_uart_t emod_uart;
// static emod_net_t emod_net;
static emod_futex_t emod_futex;

// u64 coffer_pid = 0;
// int proxy_IO = 0;
// fd_proxy_map_t fd_proxy_map;
#define MAX_FD_NUM 1024
int fd_proxy_map[1024] = {0};

static void load_emod_vfs()
{
	static u8 loaded = 0;
	
	if (!loaded) {
		START_TIMER(module);
		STOP_TIMER(syscall);

		debug("vfs not loaded\n");
		vaddr_t emod_vfs_getter = acquire_emodule(EMODULE_ID_VFS);
		emod_vfs = ((emod_vfs_t (*)(void))emod_vfs_getter)();

		START_TIMER(syscall);
		STOP_TIMER(module);

		loaded = 1;
	}

	info("CP1\n");
}

static void load_emod_uart(void)
{
	static u8 loaded = 0;
	vaddr_t emod_uart_getter;

	if (!loaded) {
		START_TIMER(module);
		STOP_TIMER(syscall);

		emod_uart_getter = acquire_emodule(EMODULE_ID_UART);
		emod_uart = ((emod_uart_t (*)(void))emod_uart_getter)();

		START_TIMER(syscall);
		STOP_TIMER(module);

		loaded = 1;
	}
}

static void load_emod_futex()
{
	static u8 loaded = 0;
	
	if (!loaded) {
		START_TIMER(module);
		STOP_TIMER(syscall);

		debug("emod_futex not loaded\n");
		vaddr_t emod_futex_getter = acquire_emodule(EMODULE_ID_FUTEX);
		emod_futex = ((emod_futex_t (*)(void))emod_futex_getter)();

		START_TIMER(syscall);
		STOP_TIMER(module);

		loaded = 1;
	}

	info("CP1\n");
}

// static void load_emod_net(void)
// {
// 	static u8 loaded = 0;
// 	vaddr_t emod_net_getter;

// 	if (!loaded) {
// 		START_TIMER(module);
// 		STOP_TIMER(syscall);

// 		emod_net_getter = acquire_emodule(EMODULE_ID_NET);
// 		emod_net = ((emod_net_t (*)(void))emod_net_getter)();

// 		START_TIMER(syscall);
// 		STOP_TIMER(module);

// 		loaded = 1;
// 	}
// }

// simple syscall handlers

static u64 syscall_handler_getpid()
{
	return __ecall_ebi_get_tid();
	// return coffer_pid;
}

static pid_t syscall_handler_gettid()
{
	return __ecall_ebi_get_tid();
	// return coffer_pid;
}

static int syscall_handler_geteuid()
{
	return 0;
}

static int syscall_handler_getrusage(int who, struct rusage *usage)
{
	memset((void *)usage, 0, sizeof(struct rusage));

	return 0;
}

static int syscall_handler_getcpu(unsigned int *cpu, unsigned int *node)
{
	if (cpu)
		*cpu = 0;
	if (node)
		*node = 0;

	return 0;
}

static int syscall_handler_uname(struct utsname *buf)
{
	if (!buf) {
		panic("syscall_handler_uname buf is NULL\n");
	}
	// if (buf->sysname != NULL)
	// 	memcpy(buf->sysname, "Coffer", 6);
	// if (buf->nodename != NULL)
	// 	memcpy(buf->nodename, "Coffer", 6);
	// if (buf->release != NULL)
	// 	memcpy(buf->release, "0.1", 3);
	// if (buf->version != NULL)
	// 	memcpy(buf->version, "0.1", 3);
	// if (buf->machine != NULL)
	// 	memcpy(buf->machine, "riscv64", 7);
	// if (buf->domainname != NULL)
	// 	memcpy(buf->domainname, "Coffer", 6);

	return 0;
}

static uint64_t syscall_handler_prlimit64_proxy(pid_t pid, int resource,
		const struct rlimit *new_limit, struct rlimit *old_limit)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_prlimit64;
	sargs_SYS_prlimit64 *args = (sargs_SYS_prlimit64 *) proxy_syscall->data;

	args->pid = pid;
	args->resource = resource;

	if (new_limit) {
		args->new_limit_is_null = 0;
		copy_from_user((void *)&args->new_limit, (void *)new_limit, sizeof(struct rlimit));
	}
		
	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_prlimit64);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	
	if (old_limit) {
		args->old_limit_is_null = 0;
		copy_to_user((void *)old_limit, (void *)&args->old_limit, sizeof(struct rlimit));
	}

	debug("proxied syscall prlimit4 ret (from host): %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static int syscall_handler_prlimit64(pid_t pid, int resource,
		const struct rlimit *new_limit, struct rlimit *old_limit)
{
	// For our prototype, this syscall is not proxied to Host
	// and no resource limits for Enclavenow
	int ret = 0;
	switch (resource) {
		case RLIMIT_NOFILE:  // to make it compatible with host for proxied syscalls
			if (new_limit) {
				debug("setrlimit with rlim_cur = 0x%lx rlim_max = 0x%lx\n",
					new_limit->rlim_cur, new_limit->rlim_max);
			}
			ret = syscall_handler_prlimit64_proxy(pid, resource, new_limit, old_limit);
			if (old_limit)
				debug("rlim_cur = 0x%lx rlim_max = 0x%lx\n",
					old_limit->rlim_cur, old_limit->rlim_max);
			break;
		default:
			// If the new_limit argument is a not NULL, then the rlimit 
			// structure to which it points is used to set new values for 
			// the soft and hard limits for resource.
			if (new_limit) {
				return ret;
			}

			// If the old_limit argument is a not NULL, then a successful 
			// call places soft and hard limits for resource in the rlimit
			// structure pointed to by old_limit.	
			if (old_limit) {
				old_limit->rlim_cur = RLIM_INFINITY;
				old_limit->rlim_max = RLIM_INFINITY;
			}
			break;
	}
	return ret;
}

static int syscall_handler_sysinfo(struct sysinfo *info)
{
	info->uptime = 0;
	info->loads[0] = 0;
	info->loads[1] = 0;
	info->loads[2] = 0;
	info->totalram = 1024 * 1024 * 1024;
	info->freeram = 1024 * 1024 * 1024;
	info->sharedram = 0;
	info->bufferram = 0;
	info->totalswap = 0;
	info->freeswap = 0;
	info->procs = 0;
	info->totalhigh = 0;
	info->freehigh = 0;
	info->mem_unit = 0;

	return 0;
}

static uint64_t syscall_handler_socket(int domain, int type, int protocol)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_socket;
	sargs_SYS_socket *args = (sargs_SYS_socket *) proxy_syscall->data;
	args->domain = domain; 
	args->type = type; 
	args->protocol = protocol;

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_socket);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	info("proxied socket, ret (from host) = %d \r\n", ret);
	spin_unlock_proxy();
	return ret; 
}

// static int syscall_handler_socketpair()
// {
// 	return 0;
// }

static uint64_t syscall_handler_bind(int sockfd, uintptr_t addr, socklen_t addrlen)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_bind;
	sargs_SYS_bind *args = (sargs_SYS_bind *) proxy_syscall->data;

	args->sockfd = sockfd;
	args->addrlen = addrlen;

	if(addrlen > sizeof(struct sockaddr_storage)) {
    	return -1; 
  	}

	copy_from_user((void *)&args->addr, (void *) addr, (size_t)addrlen);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_bind);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	debug("proxied syscall bind ret: %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_listen(int sockfd, int backlog)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_listen;
	sargs_SYS_listen *args = (sargs_SYS_listen *) proxy_syscall->data;

	args->sockfd = sockfd;
	args->backlog = backlog;
	
	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_listen);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	debug("proxied syscall listen ret: %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	// addr and addlen are nullable pointers in user space.
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_accept4;
	sargs_SYS_accept4 *args = (sargs_SYS_accept4 *) proxy_syscall->data;

	args->sockfd = sockfd;
	args->flags = flags;
	
	// When addr is NULL, nothing is filled in;
	// in this case, addrlen is not used, and should also be NULL.
	// args->addr = NULL;
	if (addrlen) {
		args->addrlen_is_null = 0;
		copy_from_user((void *)&args->addrlen, (void *) addrlen, sizeof(socklen_t));
	} else {
		args->addrlen_is_null = 1;
	}

	if (addr) {
		args->addr_is_null = 0;
		copy_from_user((void *)&args->addr, (void *) addr, (unsigned long)args->addrlen);
	} else {
		args->addr_is_null = 1;
	}

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_accept4);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	info("proxied syscall accept4 ret (from host): %d\r\n", ret);

	if (addrlen) {
		copy_to_user((void *) addrlen, (void *)&args->addrlen, sizeof(socklen_t));
	}
	if (addr) {
		copy_to_user((void *) addr, (void *)&args->addr, args->addrlen);
	}
	
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_connect(int sockfd, uintptr_t addr, socklen_t addrlen)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_connect;
	sargs_SYS_connect *args = (sargs_SYS_connect *) proxy_syscall->data;
	
	args->sockfd = sockfd;
	args->addrlen = addrlen;
	
	if(addrlen > sizeof(struct sockaddr_storage)) {
    	return -1;
	}

  	copy_from_user(&args->addr, (void *) addr, addrlen);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_connect);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	debug("proxied syscall connect ret: %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_getsockname(int sockfd, uintptr_t addr, uintptr_t addrlen)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_getsockname;
	sargs_SYS_getsockname *args = (sargs_SYS_getsockname *) proxy_syscall->data;

	args->sockfd = sockfd;
	
	copy_from_user(&args->addrlen, (void *) addrlen, sizeof(socklen_t));
	copy_from_user(&args->addr, (void *) addr, args->addrlen);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_getsockname);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	copy_to_user((void *) addr, &args->addr, args->addrlen > *(socklen_t*)addrlen ? *(socklen_t*)addrlen : args->addrlen); 
	copy_to_user((void *) addrlen, &args->addrlen, sizeof(socklen_t)); 
	debug("proxied getsockname: sockfd: %d, ret: %d\r\n", args->sockfd, ret);
	spin_unlock_proxy();
	return ret;
}
static uint64_t syscall_handler_getpeername(int sockfd, uintptr_t addr, uintptr_t addrlen)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_getpeername;
	sargs_SYS_getpeername *args = (sargs_SYS_getpeername *) proxy_syscall->data;

	args->sockfd = sockfd;
	// LOG(args->sockfd);

	copy_from_user(&args->addrlen, (void *) addrlen, sizeof(socklen_t));
	copy_from_user(&args->addr, (void *) addr, args->addrlen);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_getpeername);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	copy_to_user((void *) addr, &args->addr, args->addrlen > *(socklen_t*)addrlen ? *(socklen_t*)addrlen : args->addrlen); 
	copy_to_user((void *) addrlen, &args->addrlen, sizeof(socklen_t)); 
	info("proxied getpeername: sockfd: %d, ret: %d\r\n", args->sockfd, ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_sendto(
	int sockfd, uintptr_t buf, size_t len, int flags,
	uintptr_t dest_addr, int addrlen
) {
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_sendto;
	sargs_SYS_sendto *args = (sargs_SYS_sendto *) proxy_syscall->data;
	
	args->sockfd = sockfd; 
	args->len = len;
	args->flags = flags; 

	/* If dest_addr is NULL, then addrlen is not used */
	if (dest_addr != 0) {
		args->dest_addr_is_null = 0; 
		args->addrlen = addrlen;
		if(proxy_syscall_check_ptr_valid((uintptr_t)&args->dest_addr, args->addrlen) != 0){
			DEBUG("Ptr is invalid\n");
			goto done;
		}
		copy_from_user(&args->dest_addr, (void *) dest_addr, args->addrlen);

		if(args->addrlen > sizeof(struct sockaddr)) {
			goto done;
		}
	} else {
		args->dest_addr_is_null = 1; 
	}

	/* Copy message in buf to untrusted memory */
	if(proxy_syscall_check_ptr_valid((uintptr_t)args->buf, len) != 0){
    	DEBUG("Ptr is invalid\n");
		goto done;
  	}	
	copy_from_user(&args->buf, (void *) buf, len);
	info("proxied syscall sendto buf: %s \r\n", &args->buf);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_sendto) + len;
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

done:
	info("proxied syscall sendto ret: %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_recvfrom(
	int sockfd, uintptr_t buf, 
	size_t len, int flags,
	uintptr_t src_addr, uintptr_t addrlen
) {
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_recvfrom;
	sargs_SYS_recvfrom *args = (sargs_SYS_recvfrom *) proxy_syscall->data;
	
	args->sockfd = sockfd; 
	args->len = len;
	args->flags = flags; 

	/* If src_addr is NULL, then addrlen is not used */
	if (src_addr != 0) {
		args->src_addr_is_null = 0; 
		if(proxy_syscall_check_ptr_valid((uintptr_t)&args->addrlen, sizeof(socklen_t)) != 0){
			DEBUG("Ptr is invalid\n");
			goto done;
		}
		copy_from_user(&args->addrlen, (void *) addrlen, sizeof(socklen_t));
		if(proxy_syscall_check_ptr_valid((uintptr_t)&args->src_addr, args->addrlen) != 0){
			DEBUG("Ptr is invalid\n");
			goto done;
		}
		copy_from_user(&args->src_addr, (void *) src_addr, args->addrlen);

		if(args->addrlen > sizeof(struct sockaddr)) {
			goto done;
		}
	} else {
		args->src_addr_is_null = 1; 
	}

	if(proxy_syscall_check_ptr_valid((uintptr_t)args->buf, len) != 0){
    	DEBUG("Ptr is invalid\n");
		goto done;
  	}
	size_t totalsize = sizeof(struct proxy_info) + sizeof(sargs_SYS_recvfrom);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	if (ret > 0) {
		copy_to_user((void *) buf, &args->buf, ret > len ? len : ret);
	}
	info("proxied syscall recvfrom buf: %s \r\n", &args->buf);

done:
	info("proxied recvfrom ret: %d\r\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_setsockopt(
	int socket, int level, int option_name,
	const void *option_value, socklen_t option_len
) {
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_setsockopt;
	sargs_SYS_setsockopt *args = (sargs_SYS_setsockopt *) proxy_syscall->data;

	args->socket = socket; 
	args->level = level; 
	args->option_name = option_name; 
	args->option_len = option_len; 

	if(option_len > MAX_OPTION_LEN){
		return ret; 
	}

	if(proxy_syscall_check_ptr_valid((uintptr_t)&args->option_value, option_len) != 0){
		DEBUG("Ptr is invalid\n");
		goto done;
	}

	show(&args->option_value);
	show(option_value);
	show(option_len);
	
	copy_from_user(&args->option_value, option_value, option_len);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_setsockopt) + option_len;
  	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

done:
    info("proxied setsockopt: %d \r\n", ret);
    spin_unlock_proxy();
	return ret; 
}

static uint64_t syscall_handler_getsockopt()
{
	info("getsockopt\n");
	panic("getsockopt: Unimplemented syscall\n");
	return 0;
}
// static int syscall_handler_shutdown()
// {
// 	return 0;
// }
// static int syscall_handler_sendmsg()
// {
// 	return 0;
// }
// static int syscall_handler_recvmsg()
// {
// 	return 0;
// }
// static int syscall_handler_readahead()
// {
// 	return 0;
// }

static uint64_t syscall_handler_pipe2(int *fds)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_pipe2;
	int *args = (int *)proxy_syscall->data;

	size_t totalsize = sizeof(struct proxy_syscall);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	if (ret == 0) {
		copy_to_user(fds, args, 2 * sizeof(int));
	}
	info("proxied pipe2\n");	
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_epoll_create1(int size)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_epoll_create1;
	sargs_SYS_epoll_create1 *args = (sargs_SYS_epoll_create1 *) proxy_syscall->data;
	
	// Since Linux 2.6.8, the size argument is ignored, but must be greater than
  	// zero. See https://man7.org/linux/man-pages/man2/epoll_create.2.html
	args->size = 1024; 

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_epoll_create1);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	if (ret > 0) 
		fd_proxy_map[ret] = 1;

	info("proxied epoll_create1 ret (from host) = %d\n", ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_epoll_ctl(int epfd, int op, int fd, uintptr_t event)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_epoll_ctl;
	sargs_SYS_epoll_ctl *args = (sargs_SYS_epoll_ctl *)proxy_syscall->data;

	args->epfd = epfd; 
	args->op = op;
	args->fd = fd;

	copy_from_user(&args->event, (void *)event, sizeof(struct epoll_event));

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_epoll_ctl);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	debug("proxied epoll_ctl\n");
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_epoll_pwait(int epfd, uintptr_t events, int maxevents, int timeout)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();
	
	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_epoll_pwait;
	sargs_SYS_epoll_pwait *args = (sargs_SYS_epoll_pwait *)proxy_syscall->data;

	args->epfd = epfd;
	args->maxevents = maxevents;
	args->timeout = timeout; 

	if (proxy_syscall_check_ptr_valid((uintptr_t)&args->events, maxevents * sizeof(struct epoll_event)) != 0) {
		DEBUG("Ptr not valid\n");
		goto done;
	}

	copy_from_user(&args->events, (void *) events, maxevents * sizeof(struct epoll_event));

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_epoll_pwait) + maxevents * sizeof(struct epoll_event);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	copy_to_user((void *) events, &args->events, maxevents * sizeof(struct epoll_event));

	// info("proxied epoll_pwait epfd=%d, ret=%d\n", args->epfd, ret);
done:
	spin_unlock_proxy();
	return ret;
}

struct flock
{
  short int l_type;	/* Type of lock: F_RDLCK, F_WRLCK, or F_UNLCK.	*/
  short int l_whence;	/* Where `l_start' is relative to (like `lseek').  */
  int l_start;	/* Offset where the lock begins.  */
  int l_len;	/* Size of the locked area; zero means until EOF.  */
  int l_pid;	/* Process holding the lock.  */
};

#define F_GETLK	5	/* Get record locking info.  */
#define F_SETLK	6	/* Set record locking info (non-blocking).  */
#define F_SETLKW	7	/* Set record locking info (blocking).  */

static uint64_t syscall_handler_fcntl_proxy(int fd, int cmd, uintptr_t arg)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_fcntl;
	sargs_SYS_fcntl *args = (sargs_SYS_fcntl *)proxy_syscall->data;
	args->fd = fd;
	args->cmd = cmd;

	size_t totalsize;
	if (cmd == F_SETLK || cmd == F_SETLKW || cmd == F_GETLK) {
		debug("F_SETLK, F_SETLKW or F_GETLK: has_struct\n");
		if (proxy_syscall_check_ptr_valid((uintptr_t)args->arg, sizeof(struct flock)) != 0) {
			DEBUG("Ptr not valid");
			goto done;
		}
		copy_from_user((struct flock *)args->arg, (struct flock *)arg, sizeof(struct flock));
		args->has_struct = 1;
		totalsize = (sizeof(struct proxy_syscall) +
                      sizeof(sargs_SYS_fcntl) + 
                      sizeof(struct flock));
	} else {
		debug("no struct\n");
		args->arg[0] = arg;
    	args->has_struct = 0;
		totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_fcntl);
	}
	
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
done:
	debug("proxied fcntl\n");
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_read_proxy(int fd, void *buf, size_t len)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_read;
	sargs_SYS_read *args = (sargs_SYS_read *)proxy_syscall->data;

	args->fd = fd;
	args->len = len;

	if (proxy_syscall_check_ptr_valid((uintptr_t)args->buf, len) != 0) {
		DEBUG("Ptr not valid\n");
		goto done;
	}
	
	size_t totalsize = (sizeof(struct proxy_syscall) + 
						sizeof(sargs_SYS_read) +
						len);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);
	
	if ((int)ret < 0) {
		DEBUG("ret (from Host) < 0\n");
		goto done;
	}

	copy_from_user(buf, args->buf, ret > len? len: ret);

done:
	debug("proxied read from fd=%d (size = %u) ret = %d\n", fd, len, ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_write_proxy(int fd, void *buf, size_t len)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_write;
	sargs_SYS_write *args = (sargs_SYS_write *)proxy_syscall->data;

	args->fd = fd;
	args->len = len;

	if (proxy_syscall_check_ptr_valid((uintptr_t)args->buf, len) != 0) {
		DEBUG("Ptr not valid\n");
		goto done;
	}
	
	copy_from_user(args->buf, buf, len);

	size_t totalsize = (sizeof(struct proxy_syscall) + 
						sizeof(sargs_SYS_write) +
						len);
	
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

done:
	debug("proxied write to fd=%d (size=%u) ret = %d\n", fd, len, ret);
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_writev_proxy(int fd, const struct iovec *iov, int iovcnt){
	int i = 0;
	uintptr_t ret = 0;
	size_t total = 0;
	debug("writev: reuse write with fd = %d\n", fd);
	for (i = 0; i < iovcnt && ret >= 0; i++) {
		// struct iovec iov_local;
		ret = syscall_handler_write_proxy(fd, iov[i].iov_base, iov[i].iov_len);
		if (ret < 0) {
			return ret;
		}
		total += ret;
	}
	debug("proxied writev to fd=%d (size=%u) ret = %d\n", fd, total, ret);
	return ret;
}

static uint64_t syscall_handler_readv_proxy(int fd, const struct iovec *iov, int iovcnt){
	int i = 0;
	uintptr_t ret = 0;
	size_t total = 0;
	debug("readv: reuse read with fd = %d\n", fd);
	for (i = 0; i < iovcnt && ret >= 0; i++) {
		// struct iovec iov_local;
		ret = syscall_handler_read_proxy(fd, iov[i].iov_base, iov[i].iov_len);
		if (ret < 0) {
			return ret;
		}
		total += ret;
	}
	debug("proxied readv from fd=%d (size=%u) ret = %d\n", fd, total, ret);
	return ret;
}

static uint64_t syscall_handler_close_proxy(int fd)
{
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_close;
	sargs_SYS_close *args = (sargs_SYS_close *)proxy_syscall->data;

	args->fd = fd;

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_close);
	uint64_t ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	debug("proxied close\n");
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_fstat_proxy(int fd, struct stat * statbuf)
{
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_fstat;
	sargs_SYS_fstat *args = (sargs_SYS_fstat *)proxy_syscall->data;

	args->fd = fd;

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_fstat);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	if (ret == 0) {
		copy_to_user((void *)statbuf, (void *)&args->stat, sizeof(struct stat));
	}

	debug("proxied fstat\n");
	spin_unlock_proxy();
	return ret;
}

static uint64_t syscall_handler_fstatat_proxy(int dirfd, const char *pathname, struct stat *statbuf, int flags)
{
	debug("proxy fstatat\n");
	uint64_t ret = -1;
	struct proxy_syscall* proxy_syscall = (struct proxy_syscall*)proxy_syscall_data_ptr();

	spin_lock_proxy();
	proxy_syscall->syscall_num = SYS_fstatat;
	sargs_SYS_fstatat *args = (sargs_SYS_fstatat *)proxy_syscall->data;

	args->dirfd = dirfd;
	args->flags = flags;

	if (proxy_syscall_check_ptr_valid((uintptr_t)args->pathname, PATH_MAX) != 0) {
		DEBUG("Ptr not valid\n");
		goto done;
	}

	copy_from_user((void *)args->pathname, (void *)pathname, PATH_MAX);

	size_t totalsize = sizeof(struct proxy_syscall) + sizeof(sargs_SYS_fstatat);
	ret = proxy_syscall_to_host(proxy_syscall, totalsize);

	if (ret == 0) {
		copy_to_user((void *)statbuf, (void *)&args->stat, sizeof(struct stat));
	}

done:
	debug("proxied fstatat\n");
	spin_unlock_proxy();
	return ret;
}

#if defined __QEMU__
#define MTIME_PA_ALIGNED	0x101000UL
#define MTIME_PA_OFFSET		0x0
#define FREQ				1000000000UL
#elif defined __UNMATCHED__
#define MTIME_PA_ALIGNED	0x200B000UL
#define MTIME_PA_OFFSET		0xFF8
#define FREQ 				1000000UL
#elif defined __VISIONFIVE2__
#define MTIME_PA_ALIGNED	0x200B000UL
#define MTIME_PA_OFFSET		0xFF8
#define FREQ 				1000000UL
#else
#error "unsupported platform"
#endif

static u64 get_time()
{
	static int init = 0;

	vaddr_t va = 0x600000000; // todo: ioremap
	if (!init) {
		paddr_t pa = MTIME_PA_ALIGNED;
		map_page(va, pa, PTE_R, SV39_LEVEL_PAGE);
	}
	u64 offset = MTIME_PA_OFFSET;

	u64 time = *(volatile u64 *)(va + offset);	
	// LOG(time);
	return time;
}

static void syscall_handler_gettimeofday(
	struct timeval *tv,
	__unused char *_
)
{
	u64 time = get_time();

	tv->tv_sec 	= time / FREQ;
	tv->tv_usec = time % FREQ;  // * (FREQ/10e6)

	return;
}

static void syscall_handler_clock_gettime(
	__unused clockid_t clock_id,
	struct timespec *tp
)
{
	u64 time = get_time();

	#define NSEC_PER_SEC 1000000000
	const u32 ratio = NSEC_PER_SEC / FREQ;
	
	tp->tv_sec	= time / FREQ;
	// tv_nsec: nanosecond
	tp->tv_nsec	= (time % FREQ) * ratio;
	
	return;
}

// other syscall handlers

#define DEFINE_FS_SYSCALL_HANDLER_1(type, syscall_name, type1, var1)		\
static type syscall_handler_##syscall_name(type1 var1)						\
{																			\
	load_emod_vfs();														\
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1);		\
}
#define DEFINE_FS_SYSCALL_HANDLER_2(type, syscall_name, type1, var1, type2, var2)	\
static type syscall_handler_##syscall_name(type1 var1, type2 var2)					\
{																					\
	load_emod_vfs();																\
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1, var2);		\
}
#define DEFINE_FS_SYSCALL_HANDLER_3(type, syscall_name, type1, var1, type2, var2, type3, var3)	\
__unused static type syscall_handler_##syscall_name(type1 var1, type2 var2, type3 var3)					\
{																								\
	load_emod_vfs();																			\
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1, var2, var3);				\
}
#define DEFINE_FS_SYSCALL_HANDLER_4(type, syscall_name, type1, var1, type2, var2, type3, var3, type4, var4)	\
static type syscall_handler_##syscall_name(type1 var1, type2 var2, type3 var3, type4 var4)					\
{																											\
	load_emod_vfs();																						\
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1, var2, var3, var4);					\
}
#define DEFINE_FS_SYSCALL_HANDLER_5(type, syscall_name, type1, var1, type2, var2, type3, var3, type4, var4, type5, var5)	\
static type syscall_handler_##syscall_name(type1 var1, type2 var2, type3 var3, type4 var4, type5 var5)						\
{																															\
	load_emod_vfs();																										\
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1, var2, var3, var4, var5);								\
}
#define DEFINE_FS_SYSCALL_HANDLER_6(type, syscall_name, type1, var1, type2, var2, type3, var3, type4, var4, type5, var5, type6, var6)	\
static type syscall_handler_##syscall_name(type1 var1, type2 var2, type3 var3, type4 var4, type5 var5, type6 var6)						\
{																																		\
	load_emod_vfs();																													\
	info("syscall handler at 0x%lx\n", &emod_vfs.emod_vfs_api.syscall_handler_##syscall_name); \
	return emod_vfs.emod_vfs_api.syscall_handler_##syscall_name(var1, var2, var3, var4, var5, var6);									\
}




DEFINE_FS_SYSCALL_HANDLER_2(char *, getcwd, char *, path, size_t, size)

DEFINE_FS_SYSCALL_HANDLER_3(int, open, const char *, pathname,
	int, flags, mode_t, mode)

DEFINE_FS_SYSCALL_HANDLER_4(int, openat, int, dirfd, const char *, pathname,
	int, flags, int, mode)

DEFINE_FS_SYSCALL_HANDLER_1(int, close, int, fd)

DEFINE_FS_SYSCALL_HANDLER_3(int, lseek, int, fd, off_t, offset, int, whence)

__unused
DEFINE_FS_SYSCALL_HANDLER_4(int, preadv, int, fd,
	const struct iovec *, iov, int, iovcnt, off_t, offset)

DEFINE_FS_SYSCALL_HANDLER_4(int, pread64, int, fd, void *, buf,
	size_t, count, off_t, offset)

__unused
DEFINE_FS_SYSCALL_HANDLER_3(int, readv, int, fd,
	const struct iovec *, iov, int, iovcnt)

DEFINE_FS_SYSCALL_HANDLER_3(int, read, int, fd, void *, buf, size_t, count)

__unused
DEFINE_FS_SYSCALL_HANDLER_4(int, pwritev, int, fd,
	const struct iovec *, iov, int, iovcnt, off_t, offset)

DEFINE_FS_SYSCALL_HANDLER_4(int, pwrite64, int, fd, const void *, buf,
	size_t, count, off_t, offset)

DEFINE_FS_SYSCALL_HANDLER_3(int, writev, int, fd, const struct iovec *, iov,
	int, vlen)

DEFINE_FS_SYSCALL_HANDLER_3(int, write, int, fd, const void *, buf, size_t, count)

DEFINE_FS_SYSCALL_HANDLER_2(int, fstat, int, fd, struct stat *, st)

DEFINE_FS_SYSCALL_HANDLER_4(int, fstatat, int, dirfd, const char *, path,
	struct stat *, st, int, flags)

DEFINE_FS_SYSCALL_HANDLER_3(int, mkdirat, int, dirfd, const char *, pathname, mode_t, mode)

DEFINE_FS_SYSCALL_HANDLER_3(int, fcntl, int, fd, unsigned int, cmd, int, arg)

DEFINE_FS_SYSCALL_HANDLER_3(int, getdents, int, fd, struct dirent*, dirp,
	size_t, count)

DEFINE_FS_SYSCALL_HANDLER_1(int, fsync, int, fd)

DEFINE_FS_SYSCALL_HANDLER_2(int, unlinkat, int, dirfd, const char *, pathname)

DEFINE_FS_SYSCALL_HANDLER_2(int, ftruncate, int, fd, off_t, length)

DEFINE_FS_SYSCALL_HANDLER_4(int, faccessat, int, dirfd, const char *, pathname, int, mode, int, flags)

DEFINE_FS_SYSCALL_HANDLER_6(void *, mmap, void *, addr, size_t, len, int, prot,
	int, flags, int, fildes, off_t, off)

DEFINE_FS_SYSCALL_HANDLER_2(int, munmap, void *, addr, size_t, len)

static inline int is_stdio(u64 fd)
{
	return (
		fd == 0 ||	// stdin
		fd == 1 ||	// stdout
		fd == 2		// stderr
	);
}

// tmp: to be moved to emod_stdio
static int syscall_handler_fstat_stdio(int fd, struct stat *stat)
{
    stat->st_dev = 26;
    stat->st_ino = 6;
    stat->st_nlink = 1;
    stat->st_mode = S_IWUSR | S_IRUSR | S_IRGRP;
    stat->st_uid = 1000;
    stat->st_gid = 5;
    stat->st_rdev = (dev_t)34819;
    stat->st_size = 0;
    stat->st_blksize = 1024;
    stat->st_blocks = 0;
    return 0;
}

static int syscall_handler_write_stdio(int fd, const char *buf, size_t count)
{
	if (fd != 1)
		panic("unknown fd\n");

	for (int i = 0; i < count; i++)
		_putchar(buf[i]);

	return count;
}

static int syscall_handler_close_stdio(int fd)
{
	return 0;
}

void syscall_handler(
	u64 	*regs,
	u64		sepc,
	u64		scause,
	u64		stval
)
{
	START_TIMER(syscall);
	u64 syscall_num = regs[CTX_INDEX_a7];
    u64 tid;
    u32 *clear_child_tid;
	u64 ret = 0;
	int fd = -1;

	debug("---------------\n");

	show(regs);
	show(sepc);
	show(read_csr(sscratch));

	info("syscall %ld begins\n", syscall_num);
	show(syscall_num);

	switch (syscall_num)
	{
	case SYS_getcwd:
	 	info("syscall getcwd\n");
		ret = (u64)syscall_handler_getcwd(
			(char *)	regs[CTX_INDEX_a0],
			(size_t)	regs[CTX_INDEX_a1]
		);
	 	info("end of syscall getcwd\n");
		break;

	case SYS_fcntl:
		info("syscall fcntl\n");
		fd = (int) regs[CTX_INDEX_a0];
		// if proxy IO, then proxy fcntl
		if (fd >= 0 && fd_proxy_map[fd]) {
			ret = (u64)syscall_handler_fcntl_proxy(
				(int)			regs[CTX_INDEX_a0],
				(int)	        regs[CTX_INDEX_a1],
				(uintptr_t)		regs[CTX_INDEX_a2]
			);
		}
		// else handle fcntl in emod_vfs
		else {
			ret = (u64)syscall_handler_fcntl(
				(int)			regs[CTX_INDEX_a0],
				(unsigned int)	regs[CTX_INDEX_a1],
				(int)			regs[CTX_INDEX_a2]
			);
		}
		info("end of syscall fcntl\n");
		break;

	case SYS_unlinkat:
		info("syscall unlinkat\n");
		ret = (u64)syscall_handler_unlinkat(
			(int)			regs[CTX_INDEX_a0],
			(const char *)	regs[CTX_INDEX_a1]
		);
		info("end of syscall unlinkat\n");
		break;

	case SYS_faccessat:
		info("syscall faccessat\n");
		ret = (u64)syscall_handler_faccessat(
			(int)			regs[CTX_INDEX_a0],
			(const char *)	regs[CTX_INDEX_a1],
			(int) 			regs[CTX_INDEX_a2],
			(int) 			regs[CTX_INDEX_a3]
		);
		info("end of syscall faccessat\n");
		break;

	case SYS_open:
		info("syscall open\n");
		show(regs[CTX_INDEX_a0]);
		show(regs[CTX_INDEX_a1]);
		show(regs[CTX_INDEX_a2]);
		ret = (u64)syscall_handler_open(
			(const char *)	regs[CTX_INDEX_a0],
			(int)			regs[CTX_INDEX_a1],
			(mode_t)		regs[CTX_INDEX_a2]
		);
		info("end of syscall open\n");
		break;

	case SYS_openat:
		info("syscall openat\n");
		ret = (u64)syscall_handler_openat(
			(int)			regs[CTX_INDEX_a0],
			(const char *)	regs[CTX_INDEX_a1],
			(int)			regs[CTX_INDEX_a2],
			(int)			regs[CTX_INDEX_a3]
		);
		info("end of syscall openat\n");
		break;

	case SYS_close:
		info("syscall close\n");
		fd = (int)regs[CTX_INDEX_a0];
		if (fd >= 0 && fd_proxy_map[fd]) {
			ret = (u64)syscall_handler_close_proxy(
				(int)regs[CTX_INDEX_a0]
			);
			fd_proxy_map[fd] = 0;  // reset
		} else {
			if (is_stdio(regs[CTX_INDEX_a0])) {
				ret = (u64)syscall_handler_close_stdio(
					(int)regs[CTX_INDEX_a0]
				);
			} else {
				ret = (u64)syscall_handler_close(
					(int)regs[CTX_INDEX_a0]
				);
			}
		}
		info("end of syscall close\n");
		break;

	case SYS_getdents:
		info("syscall gendents\n");
		ret = (u64)syscall_handler_getdents(
			(int)				regs[CTX_INDEX_a0],
			(struct dirent *)	regs[CTX_INDEX_a1],
			(size_t)			regs[CTX_INDEX_a2]
		);
		info("end of syscall gendents\n");
		break;

	case SYS_lseek:
		info("syscall lseek\n");
		ret = (u64)syscall_handler_lseek(
			(int)		regs[CTX_INDEX_a0],
			(off_t)		regs[CTX_INDEX_a1],
			(int)		regs[CTX_INDEX_a2]
		);
		info("end of syscall lseek\n");
		break;

	case SYS_pread:
		info("syscall pread\n");
		ret = (u64)syscall_handler_pread64(
			(int)		regs[CTX_INDEX_a0],
			(void *)	regs[CTX_INDEX_a1],
			(size_t)	regs[CTX_INDEX_a2],
			(off_t)		regs[CTX_INDEX_a3]
		);
		info("end of syscall pread\n");
		break;

	case SYS_read:
		info("syscall read\n");
		fd = (int)regs[CTX_INDEX_a0];
		if (fd >= 0 && fd_proxy_map[fd]) {
			debug("proxy read (fd = %d)\n", fd);
			ret = (u64)syscall_handler_read_proxy(
				(int)		regs[CTX_INDEX_a0],
				(void *)	regs[CTX_INDEX_a1],
				(size_t)	regs[CTX_INDEX_a2]
			);
		} else {
			ret = (u64)syscall_handler_read(
				(int)		regs[CTX_INDEX_a0],
				(void *)	regs[CTX_INDEX_a1],
				(size_t)	regs[CTX_INDEX_a2]
			);
		}
		info("end of syscall read\n");
		break;
	
	case SYS_pwrite:
		info("syscall pwrite\n");
		ret = (u64)syscall_handler_pwrite64(
			(int)		regs[CTX_INDEX_a0],
			(void *)	regs[CTX_INDEX_a1],
			(size_t)	regs[CTX_INDEX_a2],
			(off_t)		regs[CTX_INDEX_a3]
		);
		info("end of syscall pwrite\n");
		break;

	case SYS_readv:
		info("syscall readv\n");
		fd = (int)regs[CTX_INDEX_a0];
		if (fd >= 0 && fd_proxy_map[fd]) {
			debug("proxy readv syscall fd = %d\n", fd);
			ret = (u64)syscall_handler_readv_proxy(
				(int)					regs[CTX_INDEX_a0],
				(const struct iovec *)	regs[CTX_INDEX_a1],
				(int)					regs[CTX_INDEX_a2]
			);
		} else {
			ret = (u64)syscall_handler_readv(
				(int)					regs[CTX_INDEX_a0],
				(const struct iovec *)	regs[CTX_INDEX_a1],
				(int)					regs[CTX_INDEX_a2]
			);
		}
		info("end of syscall readv\n");
		break;

	case SYS_writev:
		info("syscall writev\n");
		// time0 = read_csr(cycle);
		fd = (int)regs[CTX_INDEX_a0];
		if (fd >= 0 && fd_proxy_map[fd]) {
			debug("proxy writev syscall fd = %d\n", fd);
			ret = (u64)syscall_handler_writev_proxy(
				(int)					regs[CTX_INDEX_a0],
				(const struct iovec *)	regs[CTX_INDEX_a1],
				(int)					regs[CTX_INDEX_a2]
			);
		} else {
			ret = (u64)syscall_handler_writev(
				(int)					regs[CTX_INDEX_a0],
				(const struct iovec *)	regs[CTX_INDEX_a1],
				(int)					regs[CTX_INDEX_a2]
			);
		}
		// time1 = read_csr(cycle);
		// printf("syscall %ld cycles = %ld\n", syscall_num, time1 - time0);
		info("end of syscall writev\n");
		break;

	case SYS_write:
		info("syscall write\n");
		fd = (int)regs[CTX_INDEX_a0];
		if (fd >= 0 && fd_proxy_map[fd]) {
			debug("proxy write (fd = %d)\n", fd);
			ret = (u64)syscall_handler_write_proxy(
				(int)			regs[CTX_INDEX_a0],
				(void *)	    regs[CTX_INDEX_a1],
				(size_t)		regs[CTX_INDEX_a2]
			);
		} else {
			if (is_stdio(regs[CTX_INDEX_a0])) {
				ret = (u64)syscall_handler_write_stdio(
					(int)			regs[CTX_INDEX_a0],
					(const char *)	regs[CTX_INDEX_a1],
					(size_t)		regs[CTX_INDEX_a2]
				);
			} else {
				ret = (u64)syscall_handler_write(
					(int)			regs[CTX_INDEX_a0],
					(const void *)	regs[CTX_INDEX_a1],
					(size_t)		regs[CTX_INDEX_a2]
				);
			}
		}
		info("end of syscall write\n");
		break;

	case SYS_fstat:
		info("syscall fstat\n");
		if (is_stdio(regs[CTX_INDEX_a0])) {
			ret = syscall_handler_fstat_stdio(
				(int)			regs[CTX_INDEX_a0],
				(struct stat *)	regs[CTX_INDEX_a1]	
			);
		} else {
			ret = (u64)syscall_handler_fstat(
				(int)			regs[CTX_INDEX_a0],
				(struct stat *)	regs[CTX_INDEX_a1]
			);
			if (ret == -2) {  // 2 (ENOENT): No such file or directory
				// if file not found, then try to proxy
				ret = (u64)syscall_handler_fstat_proxy(
					(int)			regs[CTX_INDEX_a0],
					(struct stat *)	regs[CTX_INDEX_a1]
				);
			}
		}
		info("end of syscall fstat\n");
		break;

	case SYS_fstatat:
		info("syscall fstatat\n");
		ret = (u64)syscall_handler_fstatat(
			(int)			regs[CTX_INDEX_a0],
			(const char *)	regs[CTX_INDEX_a1],
			(struct stat *)	regs[CTX_INDEX_a2],
			(int)			regs[CTX_INDEX_a3]
		);
		// DEBUG("fstatat (emod.vfs) ret = %ld\n", ret);
		if (ret == -2) {  // 2 (ENOENT): No such file or directory
			// if file not found, then try to proxy
			ret = (u64)syscall_handler_fstatat_proxy(
				(int)			regs[CTX_INDEX_a0],
				(const char *)	regs[CTX_INDEX_a1],
				(struct stat *)	regs[CTX_INDEX_a2],
				(int)			regs[CTX_INDEX_a3]
			);
		}
		info("end of syscall fstatat\n");
		break;

	case SYS_mkdirat:
		info("syscall mkdirat\n");
		ret = (u64)syscall_handler_mkdirat(
			(int)			regs[CTX_INDEX_a0],
			(const char *)	regs[CTX_INDEX_a1],
			(mode_t)		regs[CTX_INDEX_a2]
		);
		info("end of syscall mkdirat\n");
		break;

	case SYS_fsync:
	 	info("syscall fsync\n");
		ret = (u64)syscall_handler_fsync(
			(int) regs[CTX_INDEX_a0]
		);
	 	info("end of syscall fsync\n");
		break;

	case SYS_ftruncate:
		info("syscall ftruncate\n");
		ret = (u64)syscall_handler_ftruncate(
			(int)	regs[CTX_INDEX_a0],
			(off_t)	regs[CTX_INDEX_a1]
		);
		info("end of syscall ftruncate\n");
		break;

	case SYS_getppid:
	case SYS_getpid:
		info("syscall getpid\n");
		ret = (u64)syscall_handler_getpid();
		info("end of syscall getpid\n");
		break;

	case SYS_geteuid:
	case SYS_getuid:
		info("syscall geteuid\n");
		ret = (u64)syscall_handler_geteuid();
		info("end of syscall geteuid\n");
		break;


	case SYS_exit:
	case SYS_exit_group:
		info("syscall exit/exit_group\n");
		tid = __ecall_ebi_get_tid();
		
		if (tid == 1UL) {
			set_s_timer();
			debug("exit enclave (main thread)\n");
			__ecall_ebi_exit(EXIT_ENCLAVE);
			__builtin_unreachable();
		} else {			
            clear_child_tid = (u32 *)__ecall_ebi_get_clear_child_tid();
			debug("exit thread %lu with clear_child_tid = 0x%lx\n", (u64)tid, clear_child_tid);
            // When a thread whose clear_child_tid is not NULL terminates,
			// then, if the thread is sharing memory with other threads, 
			// then 0 is written at the address specified in clear_child_tid
			// and the kernel performs the following operation:
			// futex(clear_child_tid, FUTEX_WAKE, 1, NULL, NULL, 0);
			if (clear_child_tid) {
                *(u32 *)clear_child_tid = (u32)0;
                load_emod_futex();
                emod_futex.emod_futex_api.sys_futex_handler(
                    (uint32_t *)clear_child_tid,
                    FUTEX_WAKE, 1, 0, 0, 0
                );
            }
            spin_unlock_grand();
		    __ecall_ebi_exit_thread(EXIT_ENCLAVE);
            __builtin_unreachable();
		}
		break;

    case SYS_futex:
        info("syscall futex\n");
        show(regs[CTX_INDEX_a0]);  // uaddr
		show(regs[CTX_INDEX_a1]);  // futex_op
		show(regs[CTX_INDEX_a2]);  // val
		show(regs[CTX_INDEX_a3]);  // timeout or val2
		show(regs[CTX_INDEX_a4]);  // uaddr2
		show(regs[CTX_INDEX_a5]);  // val3
        load_emod_futex();
        ret = (u64)emod_futex.emod_futex_api.sys_futex_handler(
            (uint32_t *) regs[CTX_INDEX_a0],
            (int)        regs[CTX_INDEX_a1],
            (uint32_t)   regs[CTX_INDEX_a2],
            (uintptr_t)  regs[CTX_INDEX_a3],
            (uint32_t *)   regs[CTX_INDEX_a4],
            (uint32_t)   regs[CTX_INDEX_a5]
        );
        info("end of syscall futex\n");
        break;

    case SYS_set_tid_address:
        info("syscall set_tid_address\n");
        show(regs[CTX_INDEX_a0]);	   // tidptr passed in
        tid = __ecall_ebi_get_tid();   // get current thread id
        show(tid);
        __ecall_ebi_set_clear_child_tid(
            (int *)regs[CTX_INDEX_a0]  // tidptr
        );
        ret = (int)tid;
        info("end of syscall set_tid_address\n");
        break;

	case SYS_uname:
		info("syscall uname\n");
		syscall_handler_uname(
			(struct utsname *)regs[CTX_INDEX_a0]
		);
		info("end of syscall uname\n");
		break;

	case SYS_brk:
		info("syscall brk\n");
		ret = sys_brk_handler(regs[CTX_INDEX_a0]);
		info("end of syscall brk\n");
		break;
	
	case SYS_mmap:
		info("syscall mmap\n");
		ret = (u64)syscall_handler_mmap(
			(void *)		regs[CTX_INDEX_a0],
			(size_t)		regs[CTX_INDEX_a1],
			(int)			regs[CTX_INDEX_a2],
			(int)			regs[CTX_INDEX_a3],
			(int)			regs[CTX_INDEX_a4],
			(off_t)			regs[CTX_INDEX_a5]
		);
		info("end of syscall mmap\n");
		break;

	case SYS_munmap:
		info("syscall munmap\n");
		ret = (u64)syscall_handler_munmap(
			(void *)	regs[CTX_INDEX_a0],
			(size_t)	regs[CTX_INDEX_a1]
		);
		info("end of syscall munmap\n");
		break;

	case SYS_clock_gettime:
		info("syscall clock_gettime\n");
		syscall_handler_clock_gettime(
			(clockid_t)			regs[CTX_INDEX_a0],
			(struct timespec *)	regs[CTX_INDEX_a1]
		);
		info("end of syscall clock_gettime\n");
		break;

	case SYS_gettimeofday:
		info("syscall gettimeofday\n");
		syscall_handler_gettimeofday(
			(struct timeval *)	regs[CTX_INDEX_a0],
			NULL
		);
		info("end of syscall gettimeofday\n");
		break;

	case SYS_getrusage:
		info("syscall getrusage\n");
		ret = (u64)syscall_handler_getrusage(
			(int)				regs[CTX_INDEX_a0],
			(struct rusage *)	regs[CTX_INDEX_a1]
		);
		info("end of syscall getrusage\n");
		break;
	
	case SYS_getcpu:
		info("syscall getcpu\n");
		ret = (u64)syscall_handler_getcpu(
			(unsigned int *)	regs[CTX_INDEX_a0],
			(unsigned int *)	regs[CTX_INDEX_a1]
		);
		info("end of syscall getcpu\n");
		break;

	case SYS_sysinfo:
		info("syscall sysinfo\n");
		ret = (u64)syscall_handler_sysinfo(
			(struct sysinfo *)	regs[CTX_INDEX_a0]
		);
		info("end of syscall sysinfo\n");
		break;

	case SYS_prlimit64:
		info("syscall prlimit64\n");
		ret = (u64)syscall_handler_prlimit64(
			(pid_t) 				regs[CTX_INDEX_a0],
			(int)					regs[CTX_INDEX_a1],
			(const struct rlimit *) regs[CTX_INDEX_a2],
			(struct rlimit *)		regs[CTX_INDEX_a3]
		);
		info("end of syscall prlimit64\n");
		break;

	case SYS_gettid:
		info("syscall gettid\n");
		ret = (u64)syscall_handler_gettid();
		info("end of syscall gettid\n");
		break;

	case SYS_sched_yield:
		info("syscall sched_yield\n");
		// ret = (u64)syscall_handler_sched_yield();
		info("end of syscall sched_yield\n");
		break;

	case SYS_socket:
		info("syscall socket\n");
		ret = (u64)syscall_handler_socket(
			(int)regs[CTX_INDEX_a0],
			(int)regs[CTX_INDEX_a1],
			(int)regs[CTX_INDEX_a2]
		);

		if (ret > 0)
			fd_proxy_map[ret] = 1;

		info("end of syscall socket\n");
		break;

	// case SYS_socketpair:
	// 	info("syscall socketpair\n");
	// 	ret = (u64)syscall_handler_socketpair();
	// 	info("end of syscall socketpair\n");
	// 	break;

	case SYS_bind:
		info("syscall bind\n");
		ret = (u64)syscall_handler_bind(
			(int)regs[CTX_INDEX_a0],
			(uintptr_t)regs[CTX_INDEX_a1],
			(socklen_t)regs[CTX_INDEX_a2]
		);
		info("end of syscall bind\n");
		break;

	case SYS_listen:
		info("syscall listen\n");
		ret = (u64)syscall_handler_listen(
			(int)regs[CTX_INDEX_a0],
			(int)regs[CTX_INDEX_a1]
		);
		info("end of syscall listen\n");
		break;

	case SYS_accept:
		info("syscall accept\n");
		// accept4(int sockfd, uintptr_t addr, uintptr_t addrlen, int flags)
		ret = (u64)syscall_handler_accept4(
			(int)regs[CTX_INDEX_a0],
			(struct sockaddr *)regs[CTX_INDEX_a1],
			(socklen_t *)regs[CTX_INDEX_a2],
			(int)	   0
		);

		if (ret > 0)
			fd_proxy_map[ret] = 1;
 
		info("end of syscall accept\n");
		break;

	case SYS_connect:
		info("syscall connect\n");
		ret = (u64)syscall_handler_connect(
			(int)regs[CTX_INDEX_a0],
			(uintptr_t)regs[CTX_INDEX_a1],
			(socklen_t)regs[CTX_INDEX_a2]
		);
		info("end of syscall connect\n");
		break;

	case SYS_getsockname:
		info("syscall getsockname\n");
		ret = (u64)syscall_handler_getsockname(
			(int)		regs[CTX_INDEX_a0],
			(uintptr_t)	regs[CTX_INDEX_a1],
			(uintptr_t) regs[CTX_INDEX_a2]
		);
		info("end of syscall getsockname\n");
		break;

	case SYS_getpeername:
		info("syscall getpeername\n");
		ret = (u64)syscall_handler_getpeername(
			(int)		regs[CTX_INDEX_a0],
			(uintptr_t)	regs[CTX_INDEX_a1],
			(uintptr_t) regs[CTX_INDEX_a2]
		);
		info("end of syscall getpeername\n");
		break;

	case SYS_sendto:
		info("syscall sendto\n");
		ret = (u64)syscall_handler_sendto(
			(int)		regs[CTX_INDEX_a0],
			(uintptr_t)	regs[CTX_INDEX_a1],
			(size_t)	regs[CTX_INDEX_a2],
			(int)		regs[CTX_INDEX_a3],
			(uintptr_t)	regs[CTX_INDEX_a4],
			(int)		regs[CTX_INDEX_a5]
		);
		info("end of syscall sendto\n");
		break;

	case SYS_recvfrom:
		info("syscall recvfrom\n");
		ret = (u64)syscall_handler_recvfrom(
			(int)		regs[CTX_INDEX_a0],
			(uintptr_t)	regs[CTX_INDEX_a1],
			(size_t)	regs[CTX_INDEX_a2],
			(int)		regs[CTX_INDEX_a3],
			(uintptr_t)	regs[CTX_INDEX_a4],
			(uintptr_t) regs[CTX_INDEX_a5]
		);
		info("end of syscall recvfrom\n");
		break;

	case SYS_setsockopt:
		info("syscall setsockopt\n");
		ret = (u64)syscall_handler_setsockopt(
			(int)		regs[CTX_INDEX_a0],
			(int)		regs[CTX_INDEX_a1],
			(int)		regs[CTX_INDEX_a2],
			(void *)	regs[CTX_INDEX_a3],
			(socklen_t)	regs[CTX_INDEX_a4]
		);
		info("end of syscall setsockopt\n");
		break;

	case SYS_getsockopt:
		info("syscall getsockopt\n");
		ret = (u64)syscall_handler_getsockopt();
		info("end of syscall getsockopt\n");
		break;

	// case SYS_shutdown:
	// 	info("syscall shutdown\n");
	// 	ret = (u64)syscall_handler_shutdown();
	// 	info("end of syscall shutdown\n");
	// 	break;

	// case SYS_sendmsg:
	// 	info("syscall sendmsg\n");
	// 	ret = (u64)syscall_handler_sendmsg();
	// 	info("end of syscall sendmsg\n");
	// 	break;

	// case SYS_recvmsg:
	// 	info("syscall recvmsg\n");
	// 	ret = (u64)syscall_handler_recvmsg();
	// 	info("end of syscall recvmsg\n");
	// 	break;

	// case SYS_readahead:
	// 	info("syscall readahead\n");
	// 	ret = (u64)syscall_handler_readahead();
	// 	info("end of syscall readahead\n");
	// 	break;

	case SYS_pipe2:
		info("syscall pipe2\n");
		show(regs[CTX_INDEX_a0]);
		show(regs[CTX_INDEX_a1]);
		show(regs[CTX_INDEX_a2]);

		// info("skip syscall pipe2");
		ret = (u64)syscall_handler_pipe2(
			(int *)		regs[CTX_INDEX_a0]
		);
		int *fds = (int *)regs[CTX_INDEX_a0];

		if (ret == 0) {
			fd_proxy_map[fds[0]] = 1;
			fd_proxy_map[fds[1]] = 1;
		}

		info("end of syscall pipe2\n");
		break;

	case SYS_epoll_create1:
		info("syscall epoll_create1\n");
		ret = (u64)syscall_handler_epoll_create1(
			(int)		regs[CTX_INDEX_a0]
		);
		info("end of syscall epoll_create1\n");
		break;

	case SYS_epoll_ctl:
		info("syscall epoll_ctl\n");
		ret = (u64)syscall_handler_epoll_ctl(
			(int)		regs[CTX_INDEX_a0],
			(int)		regs[CTX_INDEX_a1],
			(int)		regs[CTX_INDEX_a2],
			(uintptr_t)	regs[CTX_INDEX_a3]
		);
		info("end of syscall epoll_ctl\n");
		break;

	case SYS_epoll_pwait:
		info("syscall epoll_pwait\n");
		ret = (u64)syscall_handler_epoll_pwait(
			(int)		regs[CTX_INDEX_a0],
			(uintptr_t)		regs[CTX_INDEX_a1],
			(int)		regs[CTX_INDEX_a2],
			(int)	regs[CTX_INDEX_a3]
		);
		info("end of syscall epoll_pwait\n");
		break;

	case SYS_accept4:  // 242
		info("syscall accept4\n");
		// accept4(int sockfd, uintptr_t addr, uintptr_t addrlen, int flags)
		ret = (u64)syscall_handler_accept4(
			(int)		regs[CTX_INDEX_a0],
			(struct sockaddr *)regs[CTX_INDEX_a1],
			(socklen_t *)regs[CTX_INDEX_a2],
			(int)		regs[CTX_INDEX_a3]
		);

		if (ret > 0) {
			fd_proxy_map[ret] = 1;
		}

		info("end of syscall accept4\n");
		break;

// omitted syscalls
	case 29: // ioctl
	case 43: // statfs
	case 55: // fchown
	case 58: // vhangup
	case 101: // nanosleep
	case 103: // setitimer
	case 122: // setaffinity
	case 123: // getaffinity
	case 132: // signalstack
	case 134: // sigaction
	case 135: // sigprocmask
	case 154: // setpgid
	case 155: // getpgid
	case 157: // setsid
	case 166: // umask
	case 167: // prctl
	case 223: // fadvise64_64
	case 226: // mprotect
	case 227: // msync
	case 233: // madvise
	case 260: // wait4
		info("skipping syscall\n");
		break;
	
/* -------------------- Custom syscalls -------------------- */
	// case SYS_test:
	// 	info("syscall test\n");
	// 	load_emod_net();
	// 	emod_net.emod_net_api.test(123);
	// 	info("end of syscall test\n");
	// 	break;
	case SYS_test:
		info("syscall test\n");
		static vaddr_t shared_mem_top = 0x2000000000UL; // SHARED_MEM_VA
		// 1. alloc_and_map

		shared_mem_top = PARTITION_UP(shared_mem_top);
		info("expected return value: 0x%lx\n", shared_mem_top);
		// void *ret = (void *)shared_mem_top;  // return ret

		vaddr_t va = shared_mem_top;
		paddr_t pa;
		// usize left = 1;  // num: 1
		usize sug = 1, allocated;  // allocate
		do {
			allocated = 1;
			pa = __ecall_ebi_shared_mem_alloc(allocated, &sug);
		} while (pa == -1UL);

		debug("allocated: 0x%lx, sug = 0x%lx\n", 
					allocated, sug);

		for (int i = 0; i < allocated; i++) {  // mapping
            debug("mapping page: va = 0x%lx, pa = 0x%lx, size = 0x%lx\n",
						va + i * PARTITION_SIZE, 
						pa + i * PARTITION_SIZE, 
						PARTITION_SIZE);
    	    map_page(
    	    	va + i * PARTITION_SIZE,
    	        pa + i * PARTITION_SIZE,
    	    	PTE_R | PTE_W | PTE_X,
    	    	SV39_LEVEL_MEGA
    	    );
			// memset(va + i * PARTITION_SIZE, 0, PARTITION_SIZE);
        }

		// update shared_mem_top
		shared_mem_top += allocated * PARTITION_SIZE;
		// return va;
		
		// 2. write and read shared buffer
		for (int i = 0; i < allocated; i++) {
			memset((void *)(va + i * PARTITION_SIZE), 0, PARTITION_SIZE);
		}

		for (int i = 0; i < allocated; i++) {
			info("read 0x%lx\n", *(uint64_t *)va);
		}
		info("end of syscall test\n");
		__ebi_call(
			SBI_EXT_EBI,
			SBI_EXT_EBI_DEBUG_DUMP_REGION,
			0UL, 0UL, 0UL
		);
		break;

	case SYS_uart_getc:
		load_emod_uart();
		ret = emod_uart.emod_uart_api.getc();
		break;

	case SYS_uart_putc:
		load_emod_uart();
		emod_uart.emod_uart_api.putc((char) regs[CTX_INDEX_a0]);
		ret = 0;
		break;

	default:
		error("syscall %d\n", syscall_num);
		LOG(regs[CTX_INDEX_a0]);
		LOG(regs[CTX_INDEX_a1]);
		LOG(regs[CTX_INDEX_a2]);
		LOG(regs[CTX_INDEX_a3]);
		LOG(regs[CTX_INDEX_a4]);
		LOG(regs[CTX_INDEX_a5]);

		panic("Unimplemented syscall\n");
		break;
	}
	show(ret);
	debug("(int)ret = %d\n", ret);
	info("end of %ld syscall handler\n", syscall_num);

	show(sepc);
	show(sepc + 4);

	debug("---------------\n");

	write_csr(sepc, sepc + 4);
	regs[CTX_INDEX_a0] = ret;

	STOP_TIMER(syscall);
}