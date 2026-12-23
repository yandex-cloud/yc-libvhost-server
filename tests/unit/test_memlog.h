#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include <CUnit/Basic.h>

#include "memlog.h"

static constexpr size_t log_page_size = 0x1000;

struct test_memlog {
    struct vhd_memory_log *log = nullptr;
    uint8_t *view = nullptr;
    size_t size = 0;
    size_t view_size = 0;

    explicit test_memlog(size_t log_size, size_t backing_size = 4096)
        : size(log_size), view_size(backing_size >= log_size ? backing_size : log_size)
    {
        int fd = memfd_create("memlog_test", MFD_CLOEXEC);
        CU_ASSERT_FATAL(fd >= 0);
        CU_ASSERT_FATAL(ftruncate(fd, view_size) == 0);

        view = (uint8_t *)mmap(NULL, view_size, PROT_READ | PROT_WRITE,
                               MAP_SHARED, fd, 0);
        CU_ASSERT_FATAL(view != MAP_FAILED);

        log = vhd_memlog_new(log_size, fd, 0);
        CU_ASSERT_FATAL(log != nullptr);

        close(fd);
    }

    ~test_memlog()
    {
        if (log) {
            vhd_memlog_free(log);
        }
        if (view && view != MAP_FAILED) {
            munmap(view, view_size);
        }
    }

    void clear()
    {
        memset(view, 0, view_size);
    }

    bool bit_is_set(size_t bit) const
    {
        return (view[bit / 8] & (1u << (bit % 8))) != 0;
    }

    bool all_zero() const
    {
        for (size_t i = 0; i < view_size; ++i) {
            if (view[i] != 0) {
                return false;
            }
        }
        return true;
    }

    void assert_only_range_set(size_t start_bit, size_t end_bit) const
    {
        for (size_t bit = 0; bit < view_size * 8; ++bit) {
            bool expected = (bit >= start_bit && bit < end_bit);
            CU_ASSERT_EQUAL(bit_is_set(bit), expected);
        }
    }
};
