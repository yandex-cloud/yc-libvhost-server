#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include <string>

#include <CUnit/Basic.h>

#include "vhost/server.h"
#include "logging.h"
#include "memlog.h"
#include "memmap.h"
#include "virtio/virt_queue.h"
#include "virtio/qdata.h"
#include "test_utils.h"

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

static void mark_basic_ranges_test(void)
{
    /* 24 bytes = 192 bits (3 full 64-bit words) */
    test_memlog ml(24);

    /* Single byte inside page 0 */
    vhd_mark_gpa_range_dirty(ml.log, 0x123, 1);
    ml.assert_only_range_set(0, 1);

    /* Unaligned range spanning pages 2..4 */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 2 * log_page_size + 0xfff,
                             log_page_size + 2);
    ml.assert_only_range_set(2, 5);

    /* Range crossing a 64-bit word boundary (bits 62..66) */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 62 * log_page_size, 4 * log_page_size);
    ml.assert_only_range_set(62, 66);

    /* Partial first word + full middle word + partial last word (bits 60..132) */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 60 * log_page_size, 72 * log_page_size);
    ml.assert_only_range_set(60, 132);

    /* Exact full word (bits 64..128) */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 64 * log_page_size, 64 * log_page_size);
    ml.assert_only_range_set(64, 128);
}

static void mark_zero_len_test(void)
{
    test_memlog ml(16);

    /* gpa == 0, len == 0: previously asserted or underflowed to UINT64_MAX */
    vhd_mark_gpa_range_dirty(ml.log, 0, 0);
    CU_ASSERT_TRUE(ml.all_zero());

    /* Page-aligned non-zero gpa, len == 0: previously asserted or hit shift UB */
    vhd_mark_gpa_range_dirty(ml.log, log_page_size, 0);
    CU_ASSERT_TRUE(ml.all_zero());

    /* Unaligned non-zero gpa, len == 0: previously asserted or dirtied a page */
    vhd_mark_gpa_range_dirty(ml.log, log_page_size + 0x123, 0);
    CU_ASSERT_TRUE(ml.all_zero());

    /* Out-of-bounds gpa, len == 0 */
    vhd_mark_gpa_range_dirty(ml.log, 1024 * log_page_size, 0);
    CU_ASSERT_TRUE(ml.all_zero());
}

static void mark_oob_range_test(void)
{
    /*
     * Non-8-byte-aligned log size (4 bytes = 32 bits) exercises the partial
     * last word path in bitmap_set_atomic() when end is clamped to max_bits.
     */
    test_memlog ml(4);

    /* Partially beyond log size: should clamp to [30, 32) */
    vhd_mark_gpa_range_dirty(ml.log, 30 * log_page_size, 10 * log_page_size);
    ml.assert_only_range_set(30, 32);

    /* Starting exactly at max_bits (start == end == 32): previously shift-by-64 UB */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 32 * log_page_size, log_page_size);
    CU_ASSERT_TRUE(ml.all_zero());

    /* Starting just past max_bits (start == 33 > end == 32): previously underflow UB */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 33 * log_page_size, log_page_size);
    CU_ASSERT_TRUE(ml.all_zero());

    /*
     * Starting at word-aligned bit past max_bits (start == 64, end == 32):
     * previously set bits 0..31 in map[0] without even triggering shift UB.
     */
    ml.clear();
    vhd_mark_gpa_range_dirty(ml.log, 64 * log_page_size, log_page_size);
    CU_ASSERT_TRUE(ml.all_zero());

    /* Word-aligned log size (8 bytes = 64 bits) with OOB start */
    test_memlog ml_aligned(8);
    vhd_mark_gpa_range_dirty(ml_aligned.log, 64 * log_page_size, log_page_size);
    CU_ASSERT_TRUE(ml_aligned.all_zero());
    vhd_mark_gpa_range_dirty(ml_aligned.log, 100 * log_page_size, log_page_size);
    CU_ASSERT_TRUE(ml_aligned.all_zero());
}

static std::string g_captured_log;

static void capture_log_fn(enum LogLevel level, const char *format, ...)
{
    char buf[256];
    va_list args;

    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);

    g_captured_log += buf;
    g_captured_log += '\n';
}

struct log_capture_guard {
    log_function prev;

    log_capture_guard() : prev(g_log_fn)
    {
        g_captured_log.clear();
        g_log_fn = capture_log_fn;
    }

    ~log_capture_guard()
    {
        g_log_fn = prev;
    }

    void clear()
    {
        g_captured_log.clear();
    }
};

static void mark_overflow_range_test(void)
{
    test_memlog ml(8); /* 64 bits */
    log_capture_guard log_guard;

    /* Exact end of 64-bit address space starting past the log */
    vhd_mark_gpa_range_dirty(ml.log, UINT64_MAX - log_page_size + 1,
                             log_page_size);
    CU_ASSERT_TRUE(ml.all_zero());
    CU_ASSERT_TRUE(g_captured_log.find("beyond log size") != std::string::npos);

    /* True overflow starting past the log */
    log_guard.clear();
    vhd_mark_gpa_range_dirty(ml.log, UINT64_MAX - 0x10, 0x100);
    CU_ASSERT_TRUE(ml.all_zero());
    CU_ASSERT_TRUE(g_captured_log.find("beyond log size") != std::string::npos);

    /*
     * In-range start whose inclusive last byte is exactly UINT64_MAX
     * (gpa + len wraps to 0, but range does not overflow uint64).
     */
    constexpr uint64_t in_range_gpa = 2 * log_page_size;
    constexpr size_t exact_max_len = UINT64_MAX - in_range_gpa + 1;
    log_guard.clear();
    vhd_mark_gpa_range_dirty(ml.log, in_range_gpa, exact_max_len);
    ml.assert_only_range_set(2, 64);
    CU_ASSERT_TRUE(g_captured_log.find("beyond log size") != std::string::npos);
    CU_ASSERT_TRUE(g_captured_log.find("overflows uint64") == std::string::npos);

    /* One byte past exact_max_len: true overflow starting inside the log */
    ml.clear();
    log_guard.clear();
    vhd_mark_gpa_range_dirty(ml.log, in_range_gpa, exact_max_len + 1);
    ml.assert_only_range_set(2, 64);
    CU_ASSERT_TRUE(g_captured_log.find("overflows uint64") != std::string::npos);

    /* Larger overflowing lengths starting inside the log */
    ml.clear();
    log_guard.clear();
    vhd_mark_gpa_range_dirty(ml.log, in_range_gpa, SIZE_MAX);
    ml.assert_only_range_set(2, 64);
    CU_ASSERT_TRUE(g_captured_log.find("overflows uint64") != std::string::npos);

    ml.clear();
    log_guard.clear();
    vhd_mark_gpa_range_dirty(ml.log, in_range_gpa, SIZE_MAX - log_page_size);
    ml.assert_only_range_set(2, 64);
    CU_ASSERT_TRUE(g_captured_log.find("overflows uint64") != std::string::npos);
}

static void virtq_zero_len_write_log_test(void)
{
    using namespace virtio_test;

    CU_ASSERT_FATAL(vhd_start_vhost_server(vhd_log_stderr) == 0);

    constexpr size_t guest_pages = 8;
    constexpr size_t guest_size = guest_pages * log_page_size;

    int guest_fd = memfd_create("memlog_test_guest", MFD_CLOEXEC);
    CU_ASSERT_FATAL(guest_fd >= 0);
    CU_ASSERT_FATAL(ftruncate(guest_fd, guest_size) == 0);

    struct vhd_memory_map *mm = vhd_memmap_new(NULL, NULL);
    CU_ASSERT_FATAL(mm != nullptr);
    CU_ASSERT_FATAL(vhd_memmap_add_slot(mm, 0, 0x10000000ull, guest_size,
                                        guest_fd, 0, false) == 0);
    close(guest_fd);

    test_memlog ml(8);
    queue_data qdata(16);
    struct virtio_virtq vq = {};
    qdata.attach_virtq(&vq);
    vq.mm = mm;
    vq.log = ml.log;
    vq.notify_fd = -1;

    /* Chain with zero-length write descriptor at GPA 0 + valid write at page 3 */
    desc_chain chain = desc_chain::with_buffers({
        {(uintptr_t)0x0, 0, iodir::device_write},
        {3 * log_page_size, log_page_size, iodir::device_write},
    });
    uint16_t head = qdata.build_descriptor_chain(chain.buffers);
    qdata.publish_avail(head);

    int res = qdata.kick_virtq(&vq, [&](virtio_iov *iov) {
        qdata.commit_buffers(&vq, iov, log_page_size);
    });
    CU_ASSERT_EQUAL(res, 0);
    ml.assert_only_range_set(3, 4);

    /* Aborted request containing only a zero-length write descriptor at GPA 0 */
    ml.clear();
    desc_chain zero_only = desc_chain::with_buffers({
        {(uintptr_t)0x0, 0, iodir::device_write},
    });
    head = qdata.build_descriptor_chain(zero_only.buffers);
    qdata.publish_avail(head);

    res = qdata.kick_virtq(&vq, [&](virtio_iov *iov) {
        abort_request(&vq, iov);
    });
    CU_ASSERT_EQUAL(res, 0);
    CU_ASSERT_TRUE(ml.all_zero());

    virtio_virtq_release(&vq);
    vhd_memmap_unref(mm);
    vhd_stop_vhost_server();
}

int main(void)
{
    int res = 0;
    CU_pSuite suite = NULL;

    g_log_fn = vhd_log_stderr;

    if (CUE_SUCCESS != CU_initialize_registry()) {
        return CU_get_error();
    }

    suite = CU_add_suite("memlog_test", NULL, NULL);
    if (NULL == suite) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    CU_ADD_TEST(suite, mark_basic_ranges_test);
    CU_ADD_TEST(suite, mark_zero_len_test);
    CU_ADD_TEST(suite, mark_oob_range_test);
    CU_ADD_TEST(suite, mark_overflow_range_test);
    CU_ADD_TEST(suite, virtq_zero_len_write_log_test);

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();

    res = CU_get_error() || CU_get_number_of_tests_failed();
    CU_cleanup_registry();

    return res;
}
