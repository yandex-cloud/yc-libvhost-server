#include <errno.h>
#include <semaphore.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>

#include <atomic>
#include <string>
#include <thread>

#include <CUnit/Basic.h>

#include "vhost/blockdev.h"
#include "vhost/server.h"

#include "bio.h"
#include "catomic.h"
#include "event.h"
#include "server_internal.h"
#include "vdev.h"
#include "vhost_spec.h"
#include "virtio/virtio_blk.h"
#include "virtio/virtio_blk_spec.h"
#include "virtio/virtio_spec.h"

#include "test_utils.h"

static constexpr uint16_t num_queues = 2;
static constexpr uint16_t queue_size = 8;
static constexpr size_t page_size = 4096;

/* desc, avail and used rings take a zero-filled page each */
static constexpr size_t vring_mem_size = 3 * page_size;
/* a page for the header and status of a request, followed by its data */
static constexpr size_t req_mem_offset = num_queues * vring_mem_size;
static constexpr size_t req_data_size = page_size;
static constexpr size_t guest_mem_size = req_mem_offset + page_size +
                                         req_data_size;
/* the library maps the memory on its own and only uses this as a lookup key */
static constexpr uint64_t guest_mem_uva = 0x100000000ull;

/*
 * Minimal vhost-user client
 */

static int client_connect(const char *path)
{
    struct sockaddr_un addr = {};
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    CU_ASSERT_FATAL(sock >= 0);

    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    CU_ASSERT_FATAL(connect(sock, (struct sockaddr *)&addr,
                            sizeof(addr)) == 0);
    return sock;
}

static void client_send(int sock, uint32_t req, const void *payload,
                        uint32_t size, int fd = -1, bool need_reply = false)
{
    struct vhost_user_msg_hdr hdr = {};
    struct iovec iov[2];
    struct msghdr msgh = {};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr cmsg_align;
    } control;

    hdr.req = req;
    hdr.flags = VHOST_USER_MSG_VERSION |
                (need_reply ? VHOST_USER_MSG_FLAGS_REPLY_ACK : 0);
    hdr.size = size;

    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = size;

    msgh.msg_iov = iov;
    msgh.msg_iovlen = 2;

    if (fd >= 0) {
        struct cmsghdr *cmsgh;

        memset(&control, 0, sizeof(control));
        msgh.msg_control = &control;
        msgh.msg_controllen = sizeof(control.buf);
        cmsgh = CMSG_FIRSTHDR(&msgh);
        cmsgh->cmsg_len = CMSG_LEN(sizeof(fd));
        cmsgh->cmsg_level = SOL_SOCKET;
        cmsgh->cmsg_type = SCM_RIGHTS;
        memcpy(CMSG_DATA(cmsgh), &fd, sizeof(fd));
    }

    CU_ASSERT_FATAL(sendmsg(sock, &msgh, 0) == (ssize_t)(sizeof(hdr) + size));
}

static uint64_t client_recv_u64(int sock, uint32_t req)
{
    struct {
        struct vhost_user_msg_hdr hdr;
        uint64_t u64;
    } __attribute__((packed)) reply;

    CU_ASSERT_FATAL(recv(sock, &reply, sizeof(reply), MSG_WAITALL) ==
                    sizeof(reply));
    CU_ASSERT_FATAL(reply.hdr.req == req);
    CU_ASSERT_FATAL(reply.hdr.size == sizeof(reply.u64));
    return reply.u64;
}

/* Send a request and wait until the server acknowledges handling it */
template <typename T>
static void client_request(int sock, uint32_t req, const T &payload,
                           int fd = -1)
{
    client_send(sock, req, &payload, sizeof(payload), fd, true);
    CU_ASSERT_FATAL(client_recv_u64(sock, req) == 0);
}

static void client_set_vring_enable(int sock, uint32_t index, bool enable,
                                    bool wait)
{
    struct vhost_user_vring_state state = { index, enable };

    client_send(sock, VHOST_USER_SET_VRING_ENABLE, &state, sizeof(state), -1,
                true);
    if (wait) {
        CU_ASSERT_FATAL(client_recv_u64(sock,
                                        VHOST_USER_SET_VRING_ENABLE) == 0);
    }
}

static struct vhost_user_inflight_desc client_get_inflight_fd(
    int sock, uint16_t nqueues, uint16_t qsize)
{
    struct vhost_user_inflight_desc req = {};
    struct {
        struct vhost_user_msg_hdr hdr;
        struct vhost_user_inflight_desc desc;
    } __attribute__((packed)) reply = {};
    struct iovec iov = {
        .iov_base = &reply,
        .iov_len = sizeof(reply),
    };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr cmsg_align;
    } control = {};
    struct msghdr msgh = {};
    struct cmsghdr *cmsg;
    int fd = -1;

    req.num_queues = nqueues;
    req.queue_size = qsize;
    client_send(sock, VHOST_USER_GET_INFLIGHT_FD, &req, sizeof(req));

    msgh.msg_iov = &iov;
    msgh.msg_iovlen = 1;
    msgh.msg_control = &control;
    msgh.msg_controllen = sizeof(control.buf);

    CU_ASSERT_FATAL(recvmsg(sock, &msgh, MSG_WAITALL) ==
                    (ssize_t)sizeof(reply));
    CU_ASSERT_FATAL(reply.hdr.req == VHOST_USER_GET_INFLIGHT_FD);
    CU_ASSERT_FATAL(reply.hdr.size == sizeof(reply.desc));

    for (cmsg = CMSG_FIRSTHDR(&msgh); cmsg; cmsg = CMSG_NXTHDR(&msgh, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
            break;
        }
    }
    CU_ASSERT_FATAL(fd >= 0);
    close(fd);

    return reply.desc;
}

/*
 * Negotiate the features and set up the guest memory. If @memfd_out is given,
 * the guest memory fd is returned there for the caller to fill in and close.
 */
static void client_setup_device(int sock, int *memfd_out = NULL,
                                uint64_t extra_features = 0)
{
    uint64_t features;
    struct vhost_user_mem_desc mem = {};
    int memfd;

    client_send(sock, VHOST_USER_GET_FEATURES, NULL, 0);
    features = client_recv_u64(sock, VHOST_USER_GET_FEATURES);
    CU_ASSERT_FATAL(features & (1ull << VHOST_USER_F_PROTOCOL_FEATURES));
    CU_ASSERT_FATAL((features & extra_features) == extra_features);

    client_send(sock, VHOST_USER_GET_PROTOCOL_FEATURES, NULL, 0);
    features = client_recv_u64(sock, VHOST_USER_GET_PROTOCOL_FEATURES);
    CU_ASSERT_FATAL(features & (1ull << VHOST_USER_PROTOCOL_F_REPLY_ACK));

    /* this is the last request that can't be acknowledged */
    features = 1ull << VHOST_USER_PROTOCOL_F_REPLY_ACK;
    client_send(sock, VHOST_USER_SET_PROTOCOL_FEATURES, &features,
                sizeof(features));

    features = (1ull << VHOST_USER_F_PROTOCOL_FEATURES) | extra_features;
    client_request(sock, VHOST_USER_SET_FEATURES, features);

    memfd = memfd_create("vdev_test_guest_mem", MFD_CLOEXEC);
    CU_ASSERT_FATAL(memfd >= 0);
    CU_ASSERT_FATAL(ftruncate(memfd, guest_mem_size) == 0);

    mem.nregions = 1;
    mem.regions[0].size = guest_mem_size;
    mem.regions[0].user_addr = guest_mem_uva;
    client_request(sock, VHOST_USER_SET_MEM_TABLE, mem, memfd);

    if (memfd_out) {
        *memfd_out = memfd;
    } else {
        close(memfd);
    }
}

/* Configure a vring up to the point where SET_VRING_KICK starts it */
static void client_setup_vring(int sock, uint32_t i)
{
    uint64_t base = guest_mem_uva + i * vring_mem_size;
    struct vhost_user_vring_state num = { i, queue_size };
    struct vhost_user_vring_state last_avail = { i, 0 };
    struct vhost_user_vring_addr addr = {};
    uint64_t vring_idx = i;
    int callfd = eventfd(0, EFD_CLOEXEC);
    CU_ASSERT_FATAL(callfd >= 0);

    addr.index = i;
    addr.desc_addr = base;
    addr.avail_addr = base + page_size;
    addr.used_addr = base + 2 * page_size;

    client_request(sock, VHOST_USER_SET_VRING_NUM, num);
    client_request(sock, VHOST_USER_SET_VRING_ADDR, addr);
    client_request(sock, VHOST_USER_SET_VRING_BASE, last_avail);
    client_request(sock, VHOST_USER_SET_VRING_CALL, vring_idx, callfd);

    /* the server keeps its own duplicate */
    close(callfd);
}

/*
 * Send SET_VRING_KICK. With @wait == false the reply is left unread. If
 * @kickfd_out is given, the kick eventfd is returned there for the caller to
 * signal and close.
 */
static void client_kick_vring(int sock, uint32_t i, bool wait,
                              int *kickfd_out = NULL)
{
    uint64_t vring_idx = i;
    int kickfd = eventfd(0, EFD_CLOEXEC);
    CU_ASSERT_FATAL(kickfd >= 0);

    client_send(sock, VHOST_USER_SET_VRING_KICK, &vring_idx, sizeof(vring_idx),
                kickfd, true);
    if (wait) {
        CU_ASSERT_FATAL(client_recv_u64(sock, VHOST_USER_SET_VRING_KICK) == 0);
    }

    if (kickfd_out) {
        *kickfd_out = kickfd;
    } else {
        /* the server keeps its own duplicate */
        close(kickfd);
    }
}

/* Bring all the vrings of the device into the started and enabled state */
static void client_start_vrings(int sock)
{
    client_setup_device(sock);

    for (uint32_t i = 0; i < num_queues; i++) {
        client_setup_vring(sock, i);
        client_kick_vring(sock, i, true);
        client_set_vring_enable(sock, i, true, true);
    }
}

/* Wait until a reply arrives on @sock, return false on timeout */
static bool client_wait_reply(int sock, int timeout_ms)
{
    struct pollfd pfd = { sock, POLLIN, 0 };
    int ret;

    do {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);

    CU_ASSERT_FATAL(ret >= 0);
    return ret > 0;
}

/*
 * Minimal guest driver
 *
 * The guest memory is accessed via the memfd rather than mapped, so that any
 * mapping of it in the process belongs to the library.
 */

static void guest_write(int memfd, uint64_t gpa, const void *buf, size_t size)
{
    CU_ASSERT_FATAL(pwrite(memfd, buf, size, gpa) == (ssize_t)size);
}

/* Make a single read request available on vring @i */
static void guest_add_read_req(int memfd, uint32_t i)
{
    uint64_t base = i * vring_mem_size;
    struct virtio_blk_req_hdr hdr = {};
    struct virtq_desc desc[] = {
        { req_mem_offset, sizeof(hdr), VIRTQ_DESC_F_NEXT, 1 },
        { req_mem_offset + page_size, req_data_size,
          VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2 },
        /* status */
        { req_mem_offset + sizeof(hdr), 1, VIRTQ_DESC_F_WRITE, 0 },
    };
    /* flags, idx, ring[0] */
    uint16_t avail[] = { 0, 1, 0 };

    hdr.type = VIRTIO_BLK_T_IN;

    guest_write(memfd, req_mem_offset, &hdr, sizeof(hdr));
    guest_write(memfd, base, desc, sizeof(desc));
    guest_write(memfd, base + page_size, avail, sizeof(avail));
}

/* Check if the guest memory is still mapped by the library */
static bool guest_mem_is_mapped(int memfd)
{
    struct stat st;
    FILE *maps;
    char *line = NULL;
    size_t len = 0;
    bool mapped = false;

    CU_ASSERT_FATAL(fstat(memfd, &st) == 0);
    maps = fopen("/proc/self/maps", "r");
    CU_ASSERT_FATAL(maps != NULL);

    while (!mapped && getline(&line, &len, maps) > 0) {
        unsigned int maj, min;
        unsigned long ino;

        /* address perms offset dev inode pathname */
        if (sscanf(line, "%*s %*s %*s %x:%x %lu", &maj, &min, &ino) != 3) {
            continue;
        }

        mapped = maj == major(st.st_dev) && min == minor(st.st_dev) &&
                 ino == st.st_ino;
    }

    free(line);
    fclose(maps);
    return mapped;
}

/*
 * Helpers to control the order of events in the library
 */

struct ctl_query {
    struct vhd_vdev *vdev;
    bool (*pred)(struct vhd_vdev *);
};

static void ctl_query_fn(struct vhd_work *work, void *opaque)
{
    struct ctl_query *query = (struct ctl_query *)opaque;
    vhd_complete_work(work, query->pred(query->vdev));
}

/*
 * Wait until @pred holds for @vdev.  The vdev state belongs to the control
 * event loop, so that's where it's evaluated.
 */
static void wait_in_ctl(struct vhd_vdev *vdev, bool (*pred)(struct vhd_vdev *))
{
    struct ctl_query query = { vdev, pred };

    while (!vhd_submit_ctl_work_and_wait(ctl_query_fn, &query)) {
        usleep(1000);
    }
}

struct rq_stall {
    sem_t entered;
    sem_t release;
};

/* Keep the request queue from making progress, as a busy backend would */
static void rq_stall_bh(void *opaque)
{
    struct rq_stall *stall = (struct rq_stall *)opaque;

    sem_post(&stall->entered);
    sem_wait(&stall->release);
}

static void wait_vrings_drained_bh(void *opaque)
{
    wait_in_ctl((struct vhd_vdev *)opaque, [](struct vhd_vdev *vdev) {
        return !vdev->num_vrings_started && !vdev->num_vrings_in_flight;
    });
}

static void unregister_complete(void *opaque)
{
    sem_post((sem_t *)opaque);
}

static bool sem_wait_timeout(sem_t *sem, int seconds)
{
    struct timespec ts;
    int ret;

    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += seconds;

    do {
        ret = sem_timedwait(sem, &ts);
    } while (ret < 0 && errno == EINTR);

    return ret == 0;
}

/*
 * Unregister the device while a message that has to be synced to the dataplane
 * is still being handled, such that the message is the last thing to complete:
 * after all vrings have acknowledged the stop and have been drained.  The
 * device must still be released.
 */
static void unregister_during_vring_msg_test(void)
{
    char tmpdir[] = "/tmp/vhost_vdev_test_XXXXXX";
    CU_ASSERT_FATAL(mkdtemp(tmpdir) != NULL);
    std::string socket_path = std::string(tmpdir) + "/vhost.sock";

    struct vhd_bdev_info bdev_info = {};
    bdev_info.serial = "vdev_test";
    bdev_info.socket_path = socket_path.c_str();
    bdev_info.block_size = 4096;
    bdev_info.num_queues = num_queues;
    bdev_info.total_blocks = 256;

    struct rq_stall stall;
    sem_t unregistered;
    sem_init(&stall.entered, 0, 0);
    sem_init(&stall.release, 0, 0);
    sem_init(&unregistered, 0, 0);

    CU_ASSERT_FATAL(vhd_start_vhost_server(vhd_log_stderr) == 0);

    struct vhd_request_queue *rq = vhd_create_request_queue();
    CU_ASSERT_FATAL(rq != NULL);

    std::thread rq_thread([&]() {
        while (vhd_run_queue(rq) == -EAGAIN) {
            ;
        }
    });

    struct vhd_vdev *vdev = vhd_register_blockdev(&bdev_info, &rq, 1, NULL);
    CU_ASSERT_FATAL(vdev != NULL);

    int sock = client_connect(socket_path.c_str());
    client_start_vrings(sock);

    vhd_run_in_rq(rq, rq_stall_bh, &stall);
    sem_wait(&stall.entered);

    /* this can't complete until the request queue gets to run */
    client_set_vring_enable(sock, 0, false, false);
    wait_in_ctl(vdev, [](struct vhd_vdev *vdev) {
        return vdev->num_vrings_handling_msg == 1;
    });

    /*
     * BHs scheduled while the request queue is stalled are run in LIFO order,
     * so this one goes after the vrings are stopped by the unregister below
     * but before the message above is handled, and holds off the latter until
     * the control event loop is done with the former.
     */
    vhd_run_in_rq(rq, wait_vrings_drained_bh, vdev);

    std::thread unregister_thread([&]() {
        vhd_unregister_blockdev(vdev, unregister_complete, &unregistered);
    });
    wait_in_ctl(vdev, [](struct vhd_vdev *vdev) {
        return vdev->conn_handler == NULL;
    });

    sem_post(&stall.release);
    unregister_thread.join();

    bool released = sem_wait_timeout(&unregistered, 5);
    CU_ASSERT(released);

    vhd_stop_queue(rq);
    rq_thread.join();

    /* a device that failed to go away still uses these, leave them alone */
    if (released) {
        vhd_release_request_queue(rq);
        vhd_stop_vhost_server();
    }

    close(sock);
    unlink(socket_path.c_str());
    rmdir(tmpdir);
    sem_destroy(&stall.entered);
    sem_destroy(&stall.release);
    sem_destroy(&unregistered);
}

/*
 * Common environment for the vring stop tests: a blockdev on one request queue
 * with a connected client that has set up the device but started no vrings.
 * The request queue thread acts as a backend which holds on to the dequeued
 * request until the test completes it.
 */
struct stop_test_env {
    char tmpdir[sizeof("/tmp/vhost_vdev_test_XXXXXX")];
    std::string socket_path;
    struct vhd_request_queue *rq;
    std::thread rq_thread;
    struct vhd_vdev *vdev;
    int sock;
    int memfd;
    sem_t unregistered;
    sem_t submitted;
    struct vhd_io *submitted_io;
};

static void stop_test_env_init(struct stop_test_env *env)
{
    struct vhd_bdev_info bdev_info = {};

    strcpy(env->tmpdir, "/tmp/vhost_vdev_test_XXXXXX");
    CU_ASSERT_FATAL(mkdtemp(env->tmpdir) != NULL);
    env->socket_path = std::string(env->tmpdir) + "/vhost.sock";
    sem_init(&env->unregistered, 0, 0);
    sem_init(&env->submitted, 0, 0);
    env->submitted_io = NULL;

    bdev_info.serial = "vdev_test";
    bdev_info.socket_path = env->socket_path.c_str();
    bdev_info.block_size = 4096;
    bdev_info.num_queues = num_queues;
    bdev_info.total_blocks = 256;

    CU_ASSERT_FATAL(vhd_start_vhost_server(vhd_log_stderr) == 0);

    env->rq = vhd_create_request_queue();
    CU_ASSERT_FATAL(env->rq != NULL);

    env->rq_thread = std::thread([env]() {
        struct vhd_request req;

        while (vhd_run_queue(env->rq) == -EAGAIN) {
            while (vhd_dequeue_request(env->rq, &req)) {
                env->submitted_io = req.io;
                sem_post(&env->submitted);
            }
        }
    });

    env->vdev = vhd_register_blockdev(&bdev_info, &env->rq, 1, NULL);
    CU_ASSERT_FATAL(env->vdev != NULL);

    env->sock = client_connect(env->socket_path.c_str());
    client_setup_device(env->sock, &env->memfd);
}

static void stop_test_env_fini(struct stop_test_env *env, bool released)
{
    vhd_stop_queue(env->rq);
    env->rq_thread.join();

    /* a device that failed to go away still uses these, leave them alone */
    if (released) {
        vhd_release_request_queue(env->rq);
        vhd_stop_vhost_server();
    }

    close(env->sock);
    close(env->memfd);
    unlink(env->socket_path.c_str());
    rmdir(env->tmpdir);
    sem_destroy(&env->unregistered);
    sem_destroy(&env->submitted);
}

/*
 * Runs in the request queue between the vring stop callbacks.  Checks whether
 * the device gets released while a stop callback for one of its vrings is
 * still pending: that callback would then access freed memory.
 */
struct release_probe {
    sem_t *unregistered;
    bool released_early;
    sem_t done;
};

/*
 * With the fix the device is pinned until the pending stop callback runs, so
 * the wait always times out; a release within the timeout means the device was
 * freed under the pending callback.
 */
static constexpr int release_probe_timeout_sec = 1;

static void release_probe_bh(void *opaque)
{
    struct release_probe *probe = (struct release_probe *)opaque;

    probe->released_early = sem_wait_timeout(probe->unregistered,
                                             release_probe_timeout_sec);
    if (probe->released_early) {
        /* keep the final check in the test working */
        sem_post(probe->unregistered);
    }
    sem_post(&probe->done);
}

/* Wait for the probe to finish and check its result */
static void release_probe_check(struct release_probe *probe)
{
    sem_wait(&probe->done);
    CU_ASSERT(!probe->released_early);
    sem_destroy(&probe->done);
}

static bool vdev_has_get_vring_base_pending(struct vhd_vdev *vdev)
{
    return vdev->req == VHOST_USER_GET_VRING_BASE;
}

static bool vdev_has_msg_pending(struct vhd_vdev *vdev)
{
    return vdev->num_vrings_handling_msg == 1;
}

static bool vdev_is_disconnected(struct vhd_vdev *vdev)
{
    return vdev->conn_handler == NULL;
}

/*
 * GET_VRING_BASE and the disconnect on unregister both schedule a stop of the
 * same vring.  The second stop callback must not run on a released device.
 *
 * BHs scheduled while the request queue is stalled run in LIFO order, so the
 * request queue sees: the disconnect stop, the release probe, the
 * GET_VRING_BASE stop.
 */
static void get_vring_base_vs_disconnect_test(void)
{
    struct stop_test_env env;
    struct rq_stall stall;
    struct release_probe probe = { &env.unregistered, false, {} };
    struct vhost_user_vring_state state = { 0, 0 };

    stop_test_env_init(&env);
    sem_init(&probe.done, 0, 0);
    sem_init(&stall.entered, 0, 0);
    sem_init(&stall.release, 0, 0);

    client_setup_vring(env.sock, 0);
    client_kick_vring(env.sock, 0, true);

    vhd_run_in_rq(env.rq, rq_stall_bh, &stall);
    sem_wait(&stall.entered);

    /* schedules the first stop; the reply only comes once drained */
    client_send(env.sock, VHOST_USER_GET_VRING_BASE, &state, sizeof(state));
    wait_in_ctl(env.vdev, vdev_has_get_vring_base_pending);

    vhd_run_in_rq(env.rq, release_probe_bh, &probe);

    /* schedules the second stop (before the fix) */
    std::thread unregister_thread([&]() {
        vhd_unregister_blockdev(env.vdev, unregister_complete,
                                &env.unregistered);
    });
    wait_in_ctl(env.vdev, vdev_is_disconnected);

    sem_post(&stall.release);
    unregister_thread.join();

    release_probe_check(&probe);

    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
    sem_destroy(&stall.entered);
    sem_destroy(&stall.release);
}

/*
 * The disconnect on unregister schedules a stop of a vring whose start is
 * still pending.  The start then fails as the device is going down and the
 * vring is marked stopped and drained by the control plane.  The pending stop
 * callback must not run on a released device.
 *
 * Two stalls are needed to make the start run before the stop:
 *   batch 1 (LIFO): stall #2, start  -- the disconnect happens during stall #2
 *   batch 2 (LIFO): release probe, disconnect stop
 */
static void failed_start_vs_disconnect_test(void)
{
    struct stop_test_env env;
    struct rq_stall stall1, stall2;
    struct release_probe probe = { &env.unregistered, false, {} };

    stop_test_env_init(&env);
    sem_init(&probe.done, 0, 0);
    sem_init(&stall1.entered, 0, 0);
    sem_init(&stall1.release, 0, 0);
    sem_init(&stall2.entered, 0, 0);
    sem_init(&stall2.release, 0, 0);

    client_setup_vring(env.sock, 0);

    vhd_run_in_rq(env.rq, rq_stall_bh, &stall1);
    sem_wait(&stall1.entered);

    /* the start is queued to the stalled request queue */
    client_kick_vring(env.sock, 0, false);
    wait_in_ctl(env.vdev, vdev_has_msg_pending);

    /* runs before the start within the next batch */
    vhd_run_in_rq(env.rq, rq_stall_bh, &stall2);
    sem_post(&stall1.release);
    sem_wait(&stall2.entered);

    /* sets ->disconnecting and schedules the stop into the next batch */
    std::thread unregister_thread([&]() {
        vhd_unregister_blockdev(env.vdev, unregister_complete,
                                &env.unregistered);
    });
    wait_in_ctl(env.vdev, vdev_is_disconnected);

    vhd_run_in_rq(env.rq, release_probe_bh, &probe);

    /* the start fails now, and the control plane may release the device */
    sem_post(&stall2.release);
    unregister_thread.join();

    release_probe_check(&probe);

    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
    sem_destroy(&stall1.entered);
    sem_destroy(&stall1.release);
    sem_destroy(&stall2.entered);
    sem_destroy(&stall2.release);
}

static bool vdev_vrings_stopped(struct vhd_vdev *vdev)
{
    return !vdev->num_vrings_started;
}

/*
 * A new client on the socket may belong to a different VM that reuses the
 * memory backing of the previous one. So once the client goes away with a
 * request still in the backend, the device must not accept a new connection
 * until the request is completed and the old guest memory is unmapped.
 */
static void reconnect_after_drain_test(void)
{
    struct stop_test_env env;
    int kickfd;
    uint64_t kick = 1;

    stop_test_env_init(&env);

    guest_add_read_req(env.memfd, 0);
    client_setup_vring(env.sock, 0);
    client_kick_vring(env.sock, 0, true, &kickfd);
    client_set_vring_enable(env.sock, 0, true, true);

    CU_ASSERT_FATAL(write(kickfd, &kick, sizeof(kick)) == sizeof(kick));
    close(kickfd);
    CU_ASSERT_FATAL(sem_wait_timeout(&env.submitted, 5));

    close(env.sock);
    wait_in_ctl(env.vdev, vdev_vrings_stopped);

    /* sits in the listen backlog until the device accepts it */
    env.sock = client_connect(env.socket_path.c_str());
    client_send(env.sock, VHOST_USER_GET_FEATURES, NULL, 0);

    CU_ASSERT(!client_wait_reply(env.sock, 1000));
    CU_ASSERT(guest_mem_is_mapped(env.memfd));

    vhd_complete_bio(env.submitted_io, VHD_BDEV_SUCCESS);

    CU_ASSERT_FATAL(client_wait_reply(env.sock, 5000));
    client_recv_u64(env.sock, VHOST_USER_GET_FEATURES);
    CU_ASSERT(!guest_mem_is_mapped(env.memfd));

    vhd_unregister_blockdev(env.vdev, unregister_complete, &env.unregistered);

    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
}

struct blk_reschedule_ctx {
    struct virtq_avail *avail;
    uint16_t second_head;
    unsigned seen;
    sem_t second_seen;
};

static struct blk_reschedule_ctx *g_reschedule_ctx;

extern "C" int virtio_blk_handle_request(struct virtio_virtq *vq,
                                         struct vhd_io *io)
{
    struct blk_reschedule_ctx *ctx = g_reschedule_ctx;
    if (ctx) {
        if (ctx->seen == 0) {
            /*
             * Publish a second request during the first batch without sending
             * another client kick.  vring_kick() must self-reschedule on
             * dispatch_requests() > 0.
             */
            ctx->avail->ring[1] = ctx->second_head;
            smp_wmb();
            catomic_set(&ctx->avail->idx, 2);
        } else if (ctx->seen == 1) {
            sem_post(&ctx->second_seen);
        }
        ctx->seen++;
    }

    io->vring = VHD_VRING_FROM_VQ(vq);
    return vhd_enqueue_request(vhd_get_rq_for_vring(io->vring), io);
}

/*
 * Verify that when a guest publishes a new request while vring_kick() is
 * processing the first batch with VIRTIO_F_RING_EVENT_IDX negotiated,
 * vring_kick() re-triggers itself via kickfd and completes the second request
 * without another client kick.
 */
static void vring_kick_reschedule_test(void)
{
    char tmpdir[] = "/tmp/vhost_vdev_test_XXXXXX";
    CU_ASSERT_FATAL(mkdtemp(tmpdir) != NULL);
    std::string socket_path = std::string(tmpdir) + "/vhost.sock";

    struct vhd_bdev_info bdev_info = {};
    bdev_info.serial = "vdev_test";
    bdev_info.socket_path = socket_path.c_str();
    bdev_info.block_size = 4096;
    bdev_info.num_queues = num_queues;
    bdev_info.total_blocks = 256;

    sem_t unregistered;
    sem_init(&unregistered, 0, 0);

    CU_ASSERT_FATAL(vhd_start_vhost_server(vhd_log_stderr) == 0);

    struct vhd_request_queue *rq = vhd_create_request_queue();
    CU_ASSERT_FATAL(rq != NULL);

    std::thread rq_thread([rq]() {
        while (vhd_run_queue(rq) == -EAGAIN) {
            struct vhd_request req;
            while (vhd_dequeue_request(rq, &req)) {
                vhd_complete_bio(req.io, VHD_BDEV_SUCCESS);
            }
        }
    });

    struct vhd_vdev *vdev = vhd_register_blockdev(&bdev_info, &rq, 1, NULL);
    CU_ASSERT_FATAL(vdev != NULL);

    int memfd;
    int kickfd = -1;
    int sock = client_connect(socket_path.c_str());
    client_setup_device(sock, &memfd, 1ull << VIRTIO_F_RING_EVENT_IDX);
    void *guest_mem = mmap(NULL, guest_mem_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED, memfd, 0);
    close(memfd);
    CU_ASSERT_FATAL(guest_mem != MAP_FAILED);
    client_setup_vring(sock, 0);
    client_kick_vring(sock, 0, true, &kickfd);

    uint8_t *mem = (uint8_t *)guest_mem;
    struct virtq_desc *desc = (struct virtq_desc *)(mem + 0 * page_size);
    struct virtq_avail *avail = (struct virtq_avail *)(mem + 1 * page_size);
    struct virtq_used *used = (struct virtq_used *)(mem + 2 * page_size);
    le16 *avail_event = (le16 *)&used->ring[queue_size];

    /*
     * Enabling a vring triggers a synthetic kick in vring_sync_to_virtq().
     * Wait for that empty kick to arm avail_event before publishing request 0,
     * so our single client kick below cannot race with it.
     */
    catomic_set(avail_event, 0xffff);
    client_set_vring_enable(sock, 0, true, true);
    for (int i = 0; i < 5000 && catomic_read(avail_event) != 0; i++) {
        usleep(1000);
    }
    CU_ASSERT_FATAL(catomic_read(avail_event) == 0);

    /* Use pages 3..5 (vring 1 is not started) for request headers/data/status */
    struct virtio_blk_req_hdr *hdr0 = (struct virtio_blk_req_hdr *)(mem + 0x3000);
    struct virtio_blk_req_hdr *hdr1 = (struct virtio_blk_req_hdr *)(mem + 0x3200);
    uint8_t *status0 = mem + 0x3100;
    uint8_t *status1 = mem + 0x3300;

    hdr0->type = VIRTIO_BLK_T_OUT;
    hdr0->sector = 0;
    *status0 = 0xff;
    desc[0] = { 0x3000, sizeof(*hdr0), VIRTQ_DESC_F_NEXT, 1 };
    desc[1] = { 0x4000, 4096, VIRTQ_DESC_F_NEXT, 2 };
    desc[2] = { 0x3100, 1, VIRTQ_DESC_F_WRITE, 0 };

    hdr1->type = VIRTIO_BLK_T_OUT;
    hdr1->sector = 8;
    *status1 = 0xff;
    desc[3] = { 0x3200, sizeof(*hdr1), VIRTQ_DESC_F_NEXT, 4 };
    desc[4] = { 0x5000, 4096, VIRTQ_DESC_F_NEXT, 5 };
    desc[5] = { 0x3300, 1, VIRTQ_DESC_F_WRITE, 0 };

    struct blk_reschedule_ctx ctx = {};
    ctx.avail = avail;
    ctx.second_head = 3;
    sem_init(&ctx.second_seen, 0, 0);
    g_reschedule_ctx = &ctx;

    /* Publish only request 0 and send a single kick */
    avail->ring[0] = 0;
    smp_wmb();
    catomic_set(&avail->idx, 1);
    CU_ASSERT_FATAL(eventfd_write(kickfd, 1) == 0);

    bool saw_second = sem_wait_timeout(&ctx.second_seen, 5);
    CU_ASSERT(saw_second);

    /* Wait for both completions to land in the used ring */
    for (int i = 0; i < 5000 && catomic_read(&used->idx) < 2; i++) {
        usleep(1000);
    }
    CU_ASSERT(catomic_read(&used->idx) == 2);
    CU_ASSERT(*status0 == VIRTIO_BLK_S_OK);
    CU_ASSERT(*status1 == VIRTIO_BLK_S_OK);
    CU_ASSERT(catomic_read((le16 *)&used->ring[queue_size]) == 2);

    g_reschedule_ctx = NULL;
    sem_destroy(&ctx.second_seen);

    vhd_unregister_blockdev(vdev, unregister_complete, &unregistered);
    bool released = sem_wait_timeout(&unregistered, 5);
    CU_ASSERT(released);

    vhd_stop_queue(rq);
    rq_thread.join();

    if (released) {
        vhd_release_request_queue(rq);
        vhd_stop_vhost_server();
    }

    munmap(guest_mem, guest_mem_size);
    close(kickfd);
    close(sock);
    unlink(socket_path.c_str());
    rmdir(tmpdir);
    sem_destroy(&unregistered);
}

static std::atomic<bool> saw_set_features_log;

__attribute__((format(printf, 2, 3)))
static void capture_set_features_log(enum LogLevel level, const char *fmt, ...)
{
    char buf[512];
    va_list args;

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    if (strstr(buf, "SET_FEATURES: features") != NULL) {
        saw_set_features_log.store(true);
    }

    vhd_log_stderr(level, "%s", buf);
}

/*
 * Truncated SET_FEATURES, GET_INFLIGHT_FD, and SET_INFLIGHT_FD payloads must
 * be rejected before reading any payload fields (avoiding uninitialized stack
 * reads and logging garbage feature bits).
 */
static void truncated_payload_test(void)
{
    char tmpdir[] = "/tmp/vhost_vdev_test_XXXXXX";
    CU_ASSERT_FATAL(mkdtemp(tmpdir) != NULL);
    std::string socket_path = std::string(tmpdir) + "/vhost.sock";

    struct vhd_bdev_info bdev_info = {};
    bdev_info.serial = "vdev_test";
    bdev_info.socket_path = socket_path.c_str();
    bdev_info.block_size = 4096;
    bdev_info.num_queues = num_queues;
    bdev_info.total_blocks = 256;

    sem_t unregistered;
    sem_init(&unregistered, 0, 0);
    saw_set_features_log.store(false);

    CU_ASSERT_FATAL(vhd_start_vhost_server(capture_set_features_log) == 0);

    struct vhd_request_queue *rq = vhd_create_request_queue();
    CU_ASSERT_FATAL(rq != NULL);

    std::thread rq_thread([rq]() {
        while (vhd_run_queue(rq) == -EAGAIN) {
            ;
        }
    });

    struct vhd_vdev *vdev = vhd_register_blockdev(&bdev_info, &rq, 1, NULL);
    CU_ASSERT_FATAL(vdev != NULL);

    /* 1. Truncated SET_FEATURES */
    char byte;
    int sock = client_connect(socket_path.c_str());
    client_send(sock, VHOST_USER_SET_FEATURES, NULL, 0);
    CU_ASSERT(recv(sock, &byte, 1, 0) == 0);
    close(sock);
    CU_ASSERT(!saw_set_features_log.load());

    /* 2. Truncated GET_INFLIGHT_FD */
    sock = client_connect(socket_path.c_str());
    client_send(sock, VHOST_USER_GET_INFLIGHT_FD, NULL, 0);
    CU_ASSERT(recv(sock, &byte, 1, 0) == 0);
    close(sock);

    /* 3. Truncated SET_INFLIGHT_FD (with expected 1 fd) */
    int fd = memfd_create("vdev_test_inflight", MFD_CLOEXEC);
    CU_ASSERT_FATAL(fd >= 0);
    sock = client_connect(socket_path.c_str());
    client_send(sock, VHOST_USER_SET_INFLIGHT_FD, NULL, 0, fd);
    close(fd);
    CU_ASSERT(recv(sock, &byte, 1, 0) == 0);
    close(sock);

    vhd_unregister_blockdev(vdev, unregister_complete, &unregistered);
    bool released = sem_wait_timeout(&unregistered, 5);
    CU_ASSERT(released);

    vhd_stop_queue(rq);
    rq_thread.join();

    if (released) {
        vhd_release_request_queue(rq);
        vhd_stop_vhost_server();
    }

    unlink(socket_path.c_str());
    rmdir(tmpdir);
    sem_destroy(&unregistered);
}

/*
 * A second GET_INFLIGHT_FD with fewer queues unmaps the old inflight region
 * and only populates the first num_queues vrings.  The remaining vrings must
 * not keep dangling inflight_region pointers to the unmapped memory.
 */
static void inflight_shrink_num_queues_test(void)
{
    struct stop_test_env env;

    stop_test_env_init(&env);

    /*
     * Use queue_size = 256 so each queue region exceeds one page (4112 bytes),
     * ensuring the second mapping for 1 queue is smaller than the first for 2.
     */
    client_get_inflight_fd(env.sock, 2, 256);
    client_get_inflight_fd(env.sock, 1, 256);

    struct ctl_query query = {
        env.vdev,
        [](struct vhd_vdev *vdev) {
            return vdev->vrings[0].vq.inflight_region != NULL &&
                   vdev->vrings[0].vq.inflight_desc_num == 256 &&
                   vdev->vrings[1].vq.inflight_region == NULL &&
                   vdev->vrings[1].vq.inflight_desc_num == 0;
        },
    };
    CU_ASSERT(vhd_submit_ctl_work_and_wait(ctl_query_fn, &query));

    /* Starting vring 1 must not dereference unmapped inflight memory. */
    client_setup_vring(env.sock, 1);
    client_kick_vring(env.sock, 1, true);

    vhd_unregister_blockdev(env.vdev, unregister_complete, &env.unregistered);
    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
}

/*
 * Disconnecting after GET_INFLIGHT_FD before starting any vrings unmaps the
 * inflight region in vdev_cleanup().  A subsequent client connecting without
 * inflight support must not dereference dangling inflight_region pointers.
 */
static void inflight_cleanup_on_disconnect_test(void)
{
    struct stop_test_env env;

    stop_test_env_init(&env);

    client_get_inflight_fd(env.sock, num_queues, queue_size);

    /* Disconnect before starting any vrings so virtio_virtq_release isn't run. */
    close(env.sock);
    env.sock = -1;

    wait_in_ctl(env.vdev, [](struct vhd_vdev *vdev) {
        return vdev->connfd < 0 && vdev->inflight_mem == NULL;
    });

    struct ctl_query query = {
        env.vdev,
        [](struct vhd_vdev *vdev) {
            return vdev->vrings[0].vq.inflight_region == NULL &&
                   vdev->vrings[0].vq.inflight_desc_num == 0 &&
                   vdev->vrings[1].vq.inflight_region == NULL &&
                   vdev->vrings[1].vq.inflight_desc_num == 0;
        },
    };
    CU_ASSERT(vhd_submit_ctl_work_and_wait(ctl_query_fn, &query));

    /* Reconnect without inflight and start vring 0. */
    env.sock = client_connect(env.socket_path.c_str());
    client_setup_device(env.sock);
    client_setup_vring(env.sock, 0);
    client_kick_vring(env.sock, 0, true);

    vhd_unregister_blockdev(env.vdev, unregister_complete, &env.unregistered);
    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
}

/*
 * SET_INFLIGHT_FD with a header whose desc_num exceeds the mapped per-queue
 * capacity must mark the virtqueue broken on start rather than scanning past
 * the mapped slice.
 */
static void inflight_set_fd_oversized_desc_num_test(void)
{
    struct stop_test_env env;
    const uint16_t mapped_qsz = queue_size;
    const size_t region_size = sizeof(struct inflight_split_region) +
        mapped_qsz * sizeof(struct inflight_split_desc);
    struct vhost_user_inflight_desc idesc = {};

    stop_test_env_init(&env);

    int fd = memfd_create("vdev_test_bad_inflight", MFD_CLOEXEC);
    CU_ASSERT_FATAL(fd >= 0);
    CU_ASSERT_FATAL(ftruncate(fd, region_size) == 0);

    void *buf = mmap(NULL, region_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                     fd, 0);
    CU_ASSERT_FATAL(buf != MAP_FAILED);
    memset(buf, 0, region_size);
    struct inflight_split_region *region =
        (struct inflight_split_region *)buf;
    region->version = 1;
    region->desc_num = mapped_qsz * 2;
    munmap(buf, region_size);

    idesc.mmap_size = region_size;
    idesc.mmap_offset = 0;
    idesc.num_queues = 1;
    idesc.queue_size = mapped_qsz;
    client_request(env.sock, VHOST_USER_SET_INFLIGHT_FD, idesc, fd);
    close(fd);

    client_setup_vring(env.sock, 0);
    client_kick_vring(env.sock, 0, true);

    struct ctl_query query = {
        env.vdev,
        [](struct vhd_vdev *vdev) {
            return vdev->vrings[0].vq.broken;
        },
    };
    CU_ASSERT(vhd_submit_ctl_work_and_wait(ctl_query_fn, &query));

    vhd_unregister_blockdev(env.vdev, unregister_complete, &env.unregistered);
    bool released = sem_wait_timeout(&env.unregistered, 5);
    CU_ASSERT(released);

    stop_test_env_fini(&env, released);
}

int main(void)
{
    int res = 0;
    CU_pSuite suite = NULL;

    if (CUE_SUCCESS != CU_initialize_registry()) {
        return CU_get_error();
    }

    suite = CU_add_suite("vdev_test", NULL, NULL);
    if (NULL == suite) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    CU_ADD_TEST(suite, unregister_during_vring_msg_test);
    CU_ADD_TEST(suite, get_vring_base_vs_disconnect_test);
    CU_ADD_TEST(suite, failed_start_vs_disconnect_test);
    CU_ADD_TEST(suite, reconnect_after_drain_test);
    CU_ADD_TEST(suite, vring_kick_reschedule_test);
    CU_ADD_TEST(suite, truncated_payload_test);
    CU_ADD_TEST(suite, inflight_shrink_num_queues_test);
    CU_ADD_TEST(suite, inflight_cleanup_on_disconnect_test);
    CU_ADD_TEST(suite, inflight_set_fd_oversized_desc_num_test);

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();

    res = CU_get_error() || CU_get_number_of_tests_failed();
    CU_cleanup_registry();

    return res;
}
