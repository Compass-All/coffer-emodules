#pragma once
#include <stdint.h>
#include <types.h>

int futex_init(void);
int sys_futex_handler(uint32_t *uaddr, int futex_op, uint32_t val,
    uintptr_t _2, uint32_t *_3, uint32_t _4);