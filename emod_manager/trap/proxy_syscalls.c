#include <stdint.h>
#include <enclave/enclave_ops.h>

#include "enclave/proxy_syscalls.h"
#include "emodules/emod_net/emod_net.h"

#include "../debug/debug.h"
#include "emodules/debug.h"
#include "message/short_message.h"

#include "../include/enclave/host_ops.h"  // debug (ecall_dump_region)
// #include "emodules/emod_net/emod_net.h"


#define PARTITION_SIZE (1UL << 21) 
extern uint64_t shared_buffer_pa;
static uintptr_t shared_buffer = SHARED_BUFFER_START;
static size_t shared_buffer_size = PARTITION_SIZE;

uintptr_t
proxy_syscall_data_ptr() {
  return shared_buffer + sizeof(struct proxy_info);
}

int proxy_syscall_get_ptr_from_offset(
    proxy_data_offset offset,
    size_t data_len,
    uintptr_t* ptr
) {
  /* Validate that _shared_start+offset is sane */
  if (offset > UINTPTR_MAX - shared_buffer || offset >= shared_buffer_size) {
    return -1;
  }

  /* Validate that _shared_start+offset+data_len in range */
  if (data_len > UINTPTR_MAX - (shared_buffer + offset) ||
      data_len > shared_buffer - offset) {
    return -1;
  }

  /* ptr looks valid, create it */
  *ptr = shared_buffer + offset;
  return 0;
}

int proxy_syscall_check_ptr_valid(
    uintptr_t ptr,
    size_t data_len
) {
    /* Validate start in range */
    if (ptr > shared_buffer + shared_buffer_size || ptr < shared_buffer) {
        return 1;
    }

    // Validate length
    if (data_len > UINTPTR_MAX - ptr) {
        return 2;
    }

    /* Validate end in range */
    if (ptr + data_len > shared_buffer + shared_buffer_size) {
        return 3;
    }

    return 0;
}


int proxy_syscall_get_offset_from_ptr(
    uintptr_t ptr,
    size_t data_len,
    proxy_data_offset* offset
) {
    int valid = proxy_syscall_check_ptr_valid(ptr, data_len);
    
    if (valid != 0) return valid;
    
    /* ptr looks valid, create it */
    *offset = ptr - shared_buffer;

    return 0;
}

int proxy_syscall_args_ptr(
    struct proxy_info* proxy_info,
    uintptr_t* ptr,
    size_t* size
) {
    show(proxy_info);
    *size = proxy_info->call_arg_size;
    return proxy_syscall_get_ptr_from_offset(
        proxy_info->call_arg_offset, *size, ptr);
}

int proxy_syscall_ret_ptr(
    struct proxy_info* proxy_info,
    uintptr_t* ptr,
    size_t* size
) {
    *size = proxy_info->return_data.call_ret_size;
    return proxy_syscall_get_ptr_from_offset(
        proxy_info->return_data.call_ret_offset, *size, ptr);
}

int proxy_syscall_setup_call(
    struct proxy_info* proxy_info,
    void* ptr,
    size_t size
) {
    proxy_info->call_arg_size = size;
    return proxy_syscall_get_offset_from_ptr(
        (uintptr_t)ptr, size, &proxy_info->call_arg_offset);
}

int proxy_syscall_setup_ret(
    struct proxy_info* proxy_info,
    void* ptr,
    size_t size
) {
    proxy_info->return_data.call_ret_size = size;
    return proxy_syscall_get_offset_from_ptr(
        (uintptr_t)ptr, size, &proxy_info->return_data.call_ret_offset);
}

uintptr_t proxy_syscall_to_host(
    struct proxy_syscall* syscall_data_ptr,
    size_t data_len
){
    int ret;
    struct proxy_info* proxy_info = (struct proxy_info*)shared_buffer; // init at the boot stage
    
    // debug
    // info("enter proxy_syscall_to_host...\n");
    // __ecall_dump_region();
    // for (int counter = 0; counter < 64; counter++) {
    //     info("value = 0x%x\n", ((char *)shared_buffer)[counter]);
    // }
    proxy_info->return_data.call_status = CALL_STATUS_ONGOING;
    debug("set call status ONGOING\n");

    if(proxy_syscall_setup_call(proxy_info, (void*)syscall_data_ptr, data_len) != 0){
        return -1;
    }
    DEBUG("proxy syscall %lu\n", syscall_data_ptr->syscall_num);
    debug("set up syscall done, proxy to host...\n");
    
    // info("going to suspend enclave\n");
    ret = __ecall_ebi_suspend(PROXY_SYSCALL | shared_buffer_pa >> 12UL);  // short message to notify host

    if (ret != 0) {
        return -1;
    }
    
    // debug
    // for (int counter = 0; counter < 64; counter++) {
    //     info("value = 0x%x\n", ((char *)shared_buffer)[counter]);
    // }
    
    // host handle the proxied syscall and then return to enclave.
    if(proxy_info->return_data.call_status != CALL_STATUS_OK){
        info("return_data.call_status is not CALL_STATUS_OK\n");
        return -1;
    }

    // DEBUG: proxy syscall should be complete

    uintptr_t return_ptr;
    size_t return_len;
    
    if(proxy_syscall_ret_ptr(proxy_info, &return_ptr, &return_len) != 0){
        info("proxy_syscall to get return\n");
        return -1;
    }

    // // debug for layout
    // info("********* debug for layout **********\n");
    // show(&(proxy_info->call_arg_offset));
    // show(&(proxy_info->call_arg_size));
    
    // show(&(proxy_info->return_data.call_status));
    // show(&(proxy_info->return_data.call_ret_offset));
    // show(&(proxy_info->return_data.call_ret_size));

    // // debug for value
    // info("********* debug for value **********\n");
    // show(proxy_info->call_arg_offset);
    // show(proxy_info->call_arg_size);

    show(proxy_info->return_data.call_status);
    show(proxy_info->return_data.call_ret_offset);
    show(proxy_info->return_data.call_ret_size);

    // for (int counter = 0; counter < 64; counter++) {
    //     info("value = 0x%x\n", ((char *)shared_buffer)[counter]);
    // }
    show(return_ptr);
    show(return_len);
    info("return value = 0x%lx\n", *(uintptr_t*)return_ptr);

    if(return_len < sizeof(uintptr_t)){
        info("expecte return len < sizeof(uintptr_t) (8 Bytes)\n");
        return -1;
    }

    return *(uintptr_t*)return_ptr;
}
