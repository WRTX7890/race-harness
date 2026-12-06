/*
 * IOSurfaceRoot setNotifyRequest/clientClose research harness.
 *
 * Device profile: kernelcache.release.ipad13, iPadOS 27.0.1.
 *
 * Verified dispatch forms:
 *   sel13: struct40 output
 *   sel14: two scalar inputs
 *   sel15: two scalar inputs
 *   sel16: one scalar input -> one scalar output
 *   sel17: async reference + struct24 input, no outputs
 *   sel18: struct24 input, no outputs
 *   sel19: variable-size NUL-terminated input
 *
 * RACE_STUB builds a deterministic userspace model for CI.
 */

#include "race_harness.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "rh_barrier.h"

#if defined(RACE_STUB)
#define RH_KERNEL_MODEL 1
#else
#define RH_KERNEL_MODEL 0
#endif

#if !RH_KERNEL_MODEL

#include <mach/mach.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#ifndef kIOMainPortDefault
#define kIOMainPortDefault MACH_PORT_NULL
#endif

#if __has_include(<IOSurface/IOSurface.h>)
#include <IOSurface/IOSurface.h>
#elif __has_include(<IOSurface/IOSurfaceAPI.h>)
#include <IOSurface/IOSurfaceAPI.h>
#else
typedef struct __IOSurface *IOSurfaceRef;

extern IOSurfaceRef IOSurfaceCreate(CFDictionaryRef properties);

extern kern_return_t IOSurfaceLock(
    IOSurfaceRef surface,
    uint32_t options,
    uint32_t *seed
);

extern kern_return_t IOSurfaceUnlock(
    IOSurfaceRef surface,
    uint32_t options,
    uint32_t *seed
);

extern CFStringRef kIOSurfaceWidth;
extern CFStringRef kIOSurfaceHeight;
extern CFStringRef kIOSurfaceBytesPerRow;
extern CFStringRef kIOSurfacePixelFormat;
#endif

/* Declaration is absent from some iOS SDK header variants. */
extern uint32_t IOSurfaceGetID(IOSurfaceRef surface);

#endif

#define RH_STATE_FILE "race_state.txt"
#define RH_LOG_FILE   "race_log.txt"

#define RH_KERN_SUCCESS   0
#define RH_KERN_OPEN_FAIL (-1)
#define RH_KERN_UC_FREED  (-1002)

#define RH_MAX_LOCK_THREADS 8

/* ---------------------------------------------------------------------- */
/* Time and logging                                                       */
/* ---------------------------------------------------------------------- */

static FILE *g_log;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;

static uint64_t g_iter_cur;
static uint64_t g_delay_cur;

/*
 * Protected by g_control_mtx. A plain volatile int is not sufficient
 * synchronization between the UI thread and worker threads.
 */
static pthread_mutex_t g_control_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_stop_flag;

static char g_state_path[512];
static char g_log_path[512];

static int stop_requested(void)
{
    int value;

    pthread_mutex_lock(&g_control_mtx);
    value = g_stop_flag;
    pthread_mutex_unlock(&g_control_mtx);

    return value;
}

static void clear_stop_flag(void)
{
    pthread_mutex_lock(&g_control_mtx);
    g_stop_flag = 0;
    pthread_mutex_unlock(&g_control_mtx);
}

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (uint64_t)ts.tv_sec * 1000000000ull +
           (uint64_t)ts.tv_nsec;
}

static void sleep_us(uint64_t us)
{
    struct timespec ts;

    ts.tv_sec = (time_t)(us / 1000000ull);
    ts.tv_nsec = (long)((us % 1000000ull) * 1000ull);

    nanosleep(&ts, NULL);
}

static void rlog(const char *fmt, ...)
{
    va_list ap;
    struct timespec ts;
    struct tm tm;
    time_t t;

    clock_gettime(CLOCK_REALTIME, &ts);
    t = ts.tv_sec;
    gmtime_r(&t, &tm);

    pthread_mutex_lock(&g_log_mtx);

    if (g_log) {
        fprintf(
            g_log,
            "[%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ]"
            "[iter=%" PRIu64 " d=%" PRIu64 "us] ",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            ts.tv_nsec / 1000000,
            g_iter_cur,
            g_delay_cur
        );

        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);

        fputc('\n', g_log);
        fflush(g_log);
    }

    pthread_mutex_unlock(&g_log_mtx);
}

/* ---------------------------------------------------------------------- */
/* Persistent sweep state                                                 */
/* ---------------------------------------------------------------------- */

typedef struct {
    int version;
    int phase;

    uint64_t delay_us;
    uint64_t delay_min_us;
    uint64_t delay_max_us;
    uint64_t delay_step_us;

    uint64_t iters_done;
    uint64_t iters_total;

    uint64_t wins_p1;
    uint64_t wins_p2;
    uint64_t uaf_hits;

    uint64_t last_win_iter;
    uint64_t last_win_delay_us;
} rh_state_t;

static int state_save(const rh_state_t *st)
{
    char tmp[560];
    FILE *f;

    snprintf(tmp, sizeof(tmp), "%s.tmp", g_state_path);

    f = fopen(tmp, "w");
    if (!f)
        return -1;

    fprintf(f, "version=%d\n", st->version);
    fprintf(f, "phase=%d\n", st->phase);
    fprintf(f, "delay_us=%" PRIu64 "\n", st->delay_us);
    fprintf(f, "delay_min_us=%" PRIu64 "\n", st->delay_min_us);
    fprintf(f, "delay_max_us=%" PRIu64 "\n", st->delay_max_us);
    fprintf(f, "delay_step_us=%" PRIu64 "\n", st->delay_step_us);
    fprintf(f, "iters_done=%" PRIu64 "\n", st->iters_done);
    fprintf(f, "iters_total=%" PRIu64 "\n", st->iters_total);
    fprintf(f, "wins_p1=%" PRIu64 "\n", st->wins_p1);
    fprintf(f, "wins_p2=%" PRIu64 "\n", st->wins_p2);
    fprintf(f, "uaf_hits=%" PRIu64 "\n", st->uaf_hits);
    fprintf(f, "last_win_iter=%" PRIu64 "\n", st->last_win_iter);
    fprintf(
        f,
        "last_win_delay_us=%" PRIu64 "\n",
        st->last_win_delay_us
    );

    if (fflush(f) != 0) {
        fclose(f);
        return -1;
    }

    if (fclose(f) != 0)
        return -1;

    return rename(tmp, g_state_path);
}

static int state_load(rh_state_t *st)
{
    FILE *f;
    char line[128];

    f = fopen(g_state_path, "r");
    if (!f)
        return -1;

    memset(st, 0, sizeof(*st));
    st->version = -1;

    while (fgets(line, sizeof(line), f)) {
        char *nl;
        char *eq;
        const char *key;
        const char *value;

        nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';

        eq = strchr(line, '=');
        if (!eq)
            continue;

        *eq = '\0';
        key = line;
        value = eq + 1;

        if (!strcmp(key, "version"))
            st->version = atoi(value);
        else if (!strcmp(key, "phase"))
            st->phase = atoi(value);
        else if (!strcmp(key, "delay_us"))
            st->delay_us = strtoull(value, NULL, 10);
        else if (!strcmp(key, "delay_min_us"))
            st->delay_min_us = strtoull(value, NULL, 10);
        else if (!strcmp(key, "delay_max_us"))
            st->delay_max_us = strtoull(value, NULL, 10);
        else if (!strcmp(key, "delay_step_us"))
            st->delay_step_us = strtoull(value, NULL, 10);
        else if (!strcmp(key, "iters_done"))
            st->iters_done = strtoull(value, NULL, 10);
        else if (!strcmp(key, "iters_total"))
            st->iters_total = strtoull(value, NULL, 10);
        else if (!strcmp(key, "wins_p1"))
            st->wins_p1 = strtoull(value, NULL, 10);
        else if (!strcmp(key, "wins_p2"))
            st->wins_p2 = strtoull(value, NULL, 10);
        else if (!strcmp(key, "uaf_hits"))
            st->uaf_hits = strtoull(value, NULL, 10);
        else if (!strcmp(key, "last_win_iter"))
            st->last_win_iter = strtoull(value, NULL, 10);
        else if (!strcmp(key, "last_win_delay_us"))
            st->last_win_delay_us = strtoull(value, NULL, 10);
    }

    fclose(f);

    return st->version == 1 ? 0 : -1;
}

int rh_reset_state(void)
{
    if (unlink(g_state_path) != 0 && errno != ENOENT)
        return -1;

    return 0;
}

/* ---------------------------------------------------------------------- */
/* Deterministic model                                                    */
/* ---------------------------------------------------------------------- */

#if RH_KERNEL_MODEL

typedef struct node_s {
    struct node_s *prev;
    struct node_s *next;
    int client_id;
} node_t;

#define MODEL_MAX_CLIENTS 64
#define MODEL_MAX_NODES   256

typedef struct {
    int used;
    int closed;
    int close_started;
    int freed;
    int async_refs;

    node_t *nodes[MODEL_MAX_NODES];
} model_client_t;

typedef struct {
    node_t nodes[MODEL_MAX_NODES];
    int node_used[MODEL_MAX_NODES];

    model_client_t clients[MODEL_MAX_CLIENTS];

    int close_done;
    int queue_at_close;
    int dangling_nodes;
    int uaf_hit;

    uint64_t close_window_us;

    pthread_mutex_t mutex;
} model_t;

static model_t M = {
    .mutex = PTHREAD_MUTEX_INITIALIZER
};

typedef model_client_t *rh_conn_t;

static void model_reset(void)
{
    pthread_mutex_lock(&M.mutex);

    memset(M.nodes, 0, sizeof(M.nodes));
    memset(M.node_used, 0, sizeof(M.node_used));
    memset(M.clients, 0, sizeof(M.clients));

    M.close_done = 0;
    M.queue_at_close = 0;
    M.dangling_nodes = 0;
    M.uaf_hit = 0;
    M.close_window_us = 800;

    pthread_mutex_unlock(&M.mutex);
}

static model_client_t *model_new_client(void)
{
    model_client_t *result;
    int i;

    result = NULL;

    pthread_mutex_lock(&M.mutex);

    for (i = 0; i < MODEL_MAX_CLIENTS; i++) {
        if (!M.clients[i].used) {
            memset(
                &M.clients[i],
                0,
                sizeof(M.clients[i])
            );

            M.clients[i].used = 1;
            result = &M.clients[i];
            break;
        }
    }

    pthread_mutex_unlock(&M.mutex);

    return result;
}

static node_t *model_alloc_node(int client_id)
{
    int i;

    for (i = 0; i < MODEL_MAX_NODES; i++) {
        if (!M.node_used[i]) {
            M.node_used[i] = 1;
            M.nodes[i].client_id = client_id;
            return &M.nodes[i];
        }
    }

    return NULL;
}

static int model_set_notify(
    model_client_t *client,
    int hold_alive
)
{
    node_t *node;
    int i;

    pthread_mutex_lock(&M.mutex);

    if (client->freed) {
        pthread_mutex_unlock(&M.mutex);
        return RH_KERN_UC_FREED;
    }

    if (client->close_started && !M.close_done) {
        M.queue_at_close = 1;
        pthread_mutex_unlock(&M.mutex);
        return RH_KERN_SUCCESS;
    }

    node = model_alloc_node(
        (int)(client - M.clients)
    );

    if (!node) {
        pthread_mutex_unlock(&M.mutex);
        return -1;
    }

    if (client->closed)
        M.dangling_nodes++;

    for (i = 0; i < MODEL_MAX_NODES; i++) {
        if (!client->nodes[i]) {
            client->nodes[i] = node;
            break;
        }
    }

    if (hold_alive)
        client->async_refs++;

    pthread_mutex_unlock(&M.mutex);

    return RH_KERN_SUCCESS;
}

static void model_flush_close_queue(
    model_client_t *client
)
{
    pthread_mutex_lock(&M.mutex);

    if (M.queue_at_close && !client->freed) {
        if (model_alloc_node(
                (int)(client - M.clients)
            )) {
            M.dangling_nodes++;
        }

        client->async_refs++;
        M.queue_at_close = 0;
    }

    pthread_mutex_unlock(&M.mutex);
}

static int model_service_close(
    model_client_t *client
)
{
    int i;

    pthread_mutex_lock(&M.mutex);

    if (!client->used || client->closed) {
        pthread_mutex_unlock(&M.mutex);
        return RH_KERN_SUCCESS;
    }

    client->close_started = 1;
    M.close_done = 0;

    pthread_mutex_unlock(&M.mutex);

    sleep_us(M.close_window_us);

    pthread_mutex_lock(&M.mutex);

    for (i = 0; i < MODEL_MAX_NODES; i++) {
        if (client->nodes[i]) {
            int index;

            index =
                (int)(client->nodes[i] - M.nodes);

            M.node_used[index] = 0;
            client->nodes[i] = NULL;
        }
    }

    M.close_done = 1;

    pthread_mutex_unlock(&M.mutex);

    sleep_us(M.close_window_us / 2 + 1);

    model_flush_close_queue(client);
    client->closed = 1;

    return RH_KERN_SUCCESS;
}

static void model_release_wake(
    model_client_t *client
)
{
    pthread_mutex_lock(&M.mutex);

    client->async_refs = 0;

    if (client->closed &&
        client->used &&
        !client->freed) {
        client->freed = 1;
    }

    pthread_mutex_unlock(&M.mutex);
}

static int model_signal_walk(void)
{
    int i;

    pthread_mutex_lock(&M.mutex);

    for (i = 0; i < MODEL_MAX_NODES; i++) {
        int client_id;

        if (!M.node_used[i])
            continue;

        client_id = M.nodes[i].client_id;

        if (M.clients[client_id].freed) {
            M.uaf_hit = 1;
            pthread_mutex_unlock(&M.mutex);
            return -1;
        }
    }

    pthread_mutex_unlock(&M.mutex);

    return 0;
}

static void kern_iter_begin(void)
{
    model_reset();
}

static rh_conn_t kern_open(void)
{
    return model_new_client();
}

static int kern_set_notify(rh_conn_t conn)
{
    return model_set_notify(conn, 1);
}

static int kern_set_notify_raw(rh_conn_t conn)
{
    return model_set_notify(conn, 1);
}

static int kern_close(rh_conn_t conn)
{
    return model_service_close(conn);
}

static void kern_release_wake(rh_conn_t conn)
{
    model_release_wake(conn);
}

static void kern_iter_cleanup(rh_conn_t conn)
{
    (void)conn;
}

static int kern_signal_walk(void)
{
    return model_signal_walk();
}

static int kern_p1_pending(void)
{
    return M.queue_at_close;
}

static int kern_dangling(void)
{
    return M.dangling_nodes;
}

static int kern_lock_storm_start(int count)
{
    (void)count;
    return 0;
}

static void kern_lock_storm_stop(void)
{
}

#else

/* ---------------------------------------------------------------------- */
/* Real IOKit backend                                                     */
/* ---------------------------------------------------------------------- */

typedef struct {
    io_connect_t conn;
    mach_port_t wake;
    int wake_valid;

    /*
     * Retained until the complete iteration has finished.
     * This avoids introducing an unrelated surface-lifetime failure.
     */
    IOSurfaceRef notify_surface;
    uint32_t notify_surface_id;
    uint64_t notify_event_key;
} rh_conn_rec;

static rh_conn_rec g_conn;
typedef rh_conn_rec *rh_conn_t;

static IOSurfaceRef rh_make_surface(void)
{
    CFStringRef keys[4];
    int32_t values[4];
    CFNumberRef numbers[4];

    const void *dict_keys[4];
    const void *dict_values[4];

    CFDictionaryRef properties;
    IOSurfaceRef surface;

    int i;

    keys[0] = kIOSurfaceWidth;
    keys[1] = kIOSurfaceHeight;
    keys[2] = kIOSurfaceBytesPerRow;
    keys[3] = kIOSurfacePixelFormat;

    values[0] = 64;
    values[1] = 64;
    values[2] = 256;
    values[3] = (int32_t)'BGRA';

    for (i = 0; i < 4; i++) {
        numbers[i] = CFNumberCreate(
            NULL,
            kCFNumberSInt32Type,
            &values[i]
        );

        dict_keys[i] = keys[i];
        dict_values[i] = numbers[i];
    }

    properties = CFDictionaryCreate(
        NULL,
        dict_keys,
        dict_values,
        4,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );

    surface = properties
        ? IOSurfaceCreate(properties)
        : NULL;

    for (i = 0; i < 4; i++) {
        if (numbers[i])
            CFRelease(numbers[i]);
    }

    if (properties)
        CFRelease(properties);

    return surface;
}

static void kern_iter_begin(void)
{
    memset(&g_conn, 0, sizeof(g_conn));
}

static rh_conn_t kern_open(void)
{
    io_service_t service;
    kern_return_t kr;

    service = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOSurfaceRoot")
    );

    if (!service) {
        rlog("open: IOSurfaceRoot not found");
        return NULL;
    }

    kr = IOServiceOpen(
        service,
        mach_task_self(),
        0,
        &g_conn.conn
    );

    IOObjectRelease(service);

    if (kr != KERN_SUCCESS) {
        rlog("open: IOServiceOpen rc=0x%x", kr);
        return NULL;
    }

    kr = mach_port_allocate(
        mach_task_self(),
        MACH_PORT_RIGHT_RECEIVE,
        &g_conn.wake
    );

    if (kr == KERN_SUCCESS) {
        kr = mach_port_insert_right(
            mach_task_self(),
            g_conn.wake,
            g_conn.wake,
            MACH_MSG_TYPE_MAKE_SEND
        );
    }

    g_conn.wake_valid = kr == KERN_SUCCESS;

    if (kr != KERN_SUCCESS) {
        rlog("open: wake-port setup rc=0x%x", kr);
        IOServiceClose(g_conn.conn);
        g_conn.conn = MACH_PORT_NULL;
        return NULL;
    }

    return &g_conn;
}

/*
 * sel16:
 *   one scalar input, one scalar output,
 *   no structure input or output.
 */
static int rh_get_event_key(
    io_connect_t conn,
    uint32_t surface_id,
    uint64_t *key_out
)
{
    uint64_t input[1];
    uint64_t output[1];
    uint32_t output_count;

    kern_return_t kr;

    input[0] = surface_id;
    output[0] = 0;
    output_count = 1;

    if (key_out)
        *key_out = 0;

    kr = IOConnectCallMethod(
        conn,
        16,
        input,
        1,
        NULL,
        0,
        output,
        &output_count,
        NULL,
        NULL
    );

    if (kr == KERN_SUCCESS &&
        output_count >= 1 &&
        key_out) {
        *key_out = output[0];
    }

    return kr == KERN_SUCCESS
        ? RH_KERN_SUCCESS
        : -(int)kr;
}

/*
 * sel17:
 *   zero scalar inputs,
 *   24-byte structure input,
 *   one async reference,
 *   zero scalar/structure outputs.
 */
static int rh_call_set_notify_raw(
    io_connect_t conn,
    mach_port_t wake,
    uint32_t selector,
    uint64_t event_key,
    uint64_t refcon,
    int with_wake
)
{
    uint64_t references[1];
    uint64_t input24[3];

    kern_return_t kr;

    references[0] = refcon;

    input24[0] = 0;
    input24[1] = event_key;
    input24[2] = refcon;

    if (with_wake) {
        kr = IOConnectCallAsyncMethod(
            conn,
            selector,
            wake,
            references,
            1,
            NULL,
            0,
            input24,
            sizeof(input24),
            NULL,
            NULL,
            NULL,
            NULL
        );
    } else {
        kr = IOConnectCallMethod(
            conn,
            selector,
            NULL,
            0,
            input24,
            sizeof(input24),
            NULL,
            NULL,
            NULL,
            NULL
        );
    }

    return kr == KERN_SUCCESS
        ? RH_KERN_SUCCESS
        : -(int)kr;
}

int rh_user_set_notify_override(
    unsigned conn,
    unsigned selector,
    uint64_t event_key,
    uint64_t refcon
)
{
    return rh_call_set_notify_raw(
        (io_connect_t)(uintptr_t)conn,
        g_conn.wake,
        selector ? selector : 17,
        event_key,
        refcon,
        1
    );
}

/* Tight registration path used by spam mode. */
static int kern_set_notify_raw(rh_conn_t conn)
{
    return rh_user_set_notify_override(
        (unsigned)(uintptr_t)conn->conn,
        17,
        g_conn.notify_event_key,
        0x41414141ull
    );
}

/*
 * Full preparation path:
 * create surface -> query key -> async registration.
 *
 * A failed sel16 lookup does not prevent sel17 according to the
 * currently verified register implementation; key zero is retained.
 */
static int kern_set_notify(rh_conn_t conn)
{
    uint64_t key;
    int rc;

    (void)conn;

    if (!g_conn.notify_surface) {
        g_conn.notify_surface = rh_make_surface();

        if (!g_conn.notify_surface) {
            rlog("set_notify: IOSurfaceCreate failed");
            return -1;
        }

        g_conn.notify_surface_id =
            IOSurfaceGetID(g_conn.notify_surface);

        if (!g_conn.notify_surface_id) {
            rlog("set_notify: IOSurfaceGetID returned zero");
            return -1;
        }

        key = 0;

        rc = rh_get_event_key(
            g_conn.conn,
            g_conn.notify_surface_id,
            &key
        );

        if (rc != RH_KERN_SUCCESS) {
            rlog(
                "set_notify: sel16 surface=0x%x "
                "raw=0x%x; continuing with key=0",
                g_conn.notify_surface_id,
                (unsigned int)(-rc)
            );

            key = 0;
        }

        g_conn.notify_event_key = key;

        rlog(
            "set_notify: surface=0x%x event_key=0x%llx",
            g_conn.notify_surface_id,
            (unsigned long long)key
        );
    }

    return kern_set_notify_raw(&g_conn);
}

static int kern_close(rh_conn_t conn)
{
    kern_return_t kr;

    (void)conn;

    kr = IOServiceClose(g_conn.conn);

    /*
     * Keep the port name for the deliberate post-close test.
     * It is deallocated later in kern_release_wake().
     */
    return kr == KERN_SUCCESS
        ? RH_KERN_SUCCESS
        : -(int)kr;
}

static void kern_release_wake(rh_conn_t conn)
{
    (void)conn;

    if (g_conn.wake_valid) {
        mach_port_mod_refs(
            mach_task_self(),
            g_conn.wake,
            MACH_PORT_RIGHT_SEND,
            -1
        );

        mach_port_mod_refs(
            mach_task_self(),
            g_conn.wake,
            MACH_PORT_RIGHT_RECEIVE,
            -1
        );

        g_conn.wake_valid = 0;
        g_conn.wake = MACH_PORT_NULL;
    }

    if (g_conn.conn != MACH_PORT_NULL) {
        mach_port_deallocate(
            mach_task_self(),
            g_conn.conn
        );

        g_conn.conn = MACH_PORT_NULL;
    }
}

static void kern_iter_cleanup(rh_conn_t conn)
{
    (void)conn;

    if (g_conn.notify_surface) {
        CFRelease(g_conn.notify_surface);
        g_conn.notify_surface = NULL;
    }

    g_conn.notify_surface_id = 0;
    g_conn.notify_event_key = 0;
}

static int kern_signal_walk_once(void)
{
    IOSurfaceRef surface;
    int i;

    surface = rh_make_surface();
    if (!surface)
        return 0;

    for (i = 0; i < 64; i++) {
        IOSurfaceLock(surface, 0, NULL);
        IOSurfaceUnlock(surface, 0, NULL);
    }

    CFRelease(surface);

    return 0;
}

static int kern_signal_walk(void)
{
    return kern_signal_walk_once();
}

static int kern_p1_pending(void)
{
    return 0;
}

static int kern_dangling(void)
{
    return 0;
}

/* ---------------------------------------------------------------------- */
/* Real parallel Lock/Unlock storm                                        */
/* ---------------------------------------------------------------------- */

typedef struct {
    pthread_mutex_t mutex;

    int run;
    int active_threads;

    IOSurfaceRef surface;

    uint64_t pairs[RH_MAX_LOCK_THREADS];

    pthread_t threads[RH_MAX_LOCK_THREADS];
    int thread_used[RH_MAX_LOCK_THREADS];
} lockstorm_ctx_t;

static lockstorm_ctx_t g_lockstorm;

static void *thread_lockstorm(void *opaque)
{
    int index;
    int running;
    uint32_t seed;

    index = (int)(intptr_t)opaque;
    seed = 0;

    for (;;) {
        pthread_mutex_lock(&g_lockstorm.mutex);

        running =
            g_lockstorm.run &&
            !stop_requested();

        pthread_mutex_unlock(&g_lockstorm.mutex);

        if (!running)
            break;

        IOSurfaceLock(
            g_lockstorm.surface,
            0,
            &seed
        );

        IOSurfaceUnlock(
            g_lockstorm.surface,
            0,
            &seed
        );

        /*
         * Only this worker writes pairs[index].
         * The main thread reads it after pthread_join().
         */
        g_lockstorm.pairs[index]++;
    }

    return NULL;
}

static int kern_lock_storm_start(int count)
{
    int i;
    uint64_t total;

    if (count < 1 || count > RH_MAX_LOCK_THREADS)
        return -1;

    memset(&g_lockstorm, 0, sizeof(g_lockstorm));

    pthread_mutex_init(&g_lockstorm.mutex, NULL);

    g_lockstorm.surface = rh_make_surface();
    if (!g_lockstorm.surface) {
        pthread_mutex_destroy(&g_lockstorm.mutex);
        return -1;
    }

    pthread_mutex_lock(&g_lockstorm.mutex);
    g_lockstorm.run = 1;
    pthread_mutex_unlock(&g_lockstorm.mutex);

    for (i = 0; i < count; i++) {
        if (pthread_create(
                &g_lockstorm.threads[i],
                NULL,
                thread_lockstorm,
                (void *)(intptr_t)i
            ) == 0) {
            g_lockstorm.thread_used[i] = 1;
            g_lockstorm.active_threads++;
        }
    }

    if (!g_lockstorm.active_threads) {
        pthread_mutex_lock(&g_lockstorm.mutex);
        g_lockstorm.run = 0;
        pthread_mutex_unlock(&g_lockstorm.mutex);

        CFRelease(g_lockstorm.surface);
        g_lockstorm.surface = NULL;

        pthread_mutex_destroy(&g_lockstorm.mutex);
        return -1;
    }

    rlog(
        "lock-storm started: %d real threads",
        g_lockstorm.active_threads
    );

    total = 0;
    (void)total;

    return 0;
}

static void kern_lock_storm_stop(void)
{
    int i;
    uint64_t total;

    pthread_mutex_lock(&g_lockstorm.mutex);
    g_lockstorm.run = 0;
    pthread_mutex_unlock(&g_lockstorm.mutex);

    for (i = 0; i < RH_MAX_LOCK_THREADS; i++) {
        if (g_lockstorm.thread_used[i]) {
            pthread_join(
                g_lockstorm.threads[i],
                NULL
            );

            g_lockstorm.thread_used[i] = 0;
        }
    }

    total = 0;

    for (i = 0; i < RH_MAX_LOCK_THREADS; i++)
        total += g_lockstorm.pairs[i];

    if (g_lockstorm.surface) {
        CFRelease(g_lockstorm.surface);
        g_lockstorm.surface = NULL;
    }

    pthread_mutex_destroy(&g_lockstorm.mutex);

    rlog(
        "lock-storm stopped: %" PRIu64
        " Lock/Unlock pairs",
        total
    );
}

#endif

/* ---------------------------------------------------------------------- */
/* Race engine                                                            */
/* ---------------------------------------------------------------------- */

enum {
    OUT_NONE       = 1 << 0,
    OUT_WIN_P1     = 1 << 1,
    OUT_WIN_P2_RC0 = 1 << 2,
    OUT_PORT_DEAD  = 1 << 3,
    OUT_UAF_HIT    = 1 << 4
};

static void outcome_names(
    int mask,
    char *buffer,
    size_t size
)
{
    size_t length;

    if (!size)
        return;

    buffer[0] = '\0';

    if (mask & OUT_NONE)
        strncat(
            buffer,
            "none ",
            size - strlen(buffer) - 1
        );

    if (mask & OUT_WIN_P1)
        strncat(
            buffer,
            "WIN_P1_INSERT_AFTER_CLOSE ",
            size - strlen(buffer) - 1
        );

    if (mask & OUT_WIN_P2_RC0)
        strncat(
            buffer,
            "WIN_P2_RC0_DANGLING ",
            size - strlen(buffer) - 1
        );

    if (mask & OUT_PORT_DEAD)
        strncat(
            buffer,
            "P2_CALL_FAILED ",
            size - strlen(buffer) - 1
        );

    if (mask & OUT_UAF_HIT)
        strncat(
            buffer,
            "UAF_HIT_SIGNAL_PATH ",
            size - strlen(buffer) - 1
        );

    length = strlen(buffer);

    while (length > 0 &&
           buffer[length - 1] == ' ') {
        buffer[--length] = '\0';
    }
}

typedef struct {
    pthread_barrier_t barrier;
    pthread_mutex_t mutex;

    rh_conn_t conn;

    uint64_t delay_us;
    int jitter_inserter;

    int close_ret;
    int set1_ret;
    int set2_ret;

    int spam_run;
    int close_done;

    uint64_t spam_max;
    uint64_t post_close_us;

    uint64_t spam_count;
    uint64_t spam_ok;
    uint64_t spam_dedup;
    uint64_t spam_other;
} iter_ctx_t;

static void ctx_set_close_done(iter_ctx_t *ctx)
{
    pthread_mutex_lock(&ctx->mutex);
    ctx->close_done = 1;
    pthread_mutex_unlock(&ctx->mutex);
}

static int ctx_get_close_done(iter_ctx_t *ctx)
{
    int value;

    pthread_mutex_lock(&ctx->mutex);
    value = ctx->close_done;
    pthread_mutex_unlock(&ctx->mutex);

    return value;
}

static void ctx_set_spam_run(
    iter_ctx_t *ctx,
    int value
)
{
    pthread_mutex_lock(&ctx->mutex);
    ctx->spam_run = value;
    pthread_mutex_unlock(&ctx->mutex);
}

static int ctx_get_spam_run(iter_ctx_t *ctx)
{
    int value;

    pthread_mutex_lock(&ctx->mutex);
    value = ctx->spam_run;
    pthread_mutex_unlock(&ctx->mutex);

    return value;
}

static void *thread_closer(void *opaque)
{
    iter_ctx_t *ctx;
    uint64_t started;

    ctx = (iter_ctx_t *)opaque;

    pthread_barrier_wait(&ctx->barrier);

    if (!ctx->jitter_inserter)
        sleep_us(ctx->delay_us);

    started = now_ns();
    ctx->close_ret = kern_close(ctx->conn);

    ctx_set_close_done(ctx);

    rlog(
        "close done rc=%d in %llu ns",
        ctx->close_ret,
        (unsigned long long)(now_ns() - started)
    );

    return NULL;
}

static void *thread_inserter(void *opaque)
{
    iter_ctx_t *ctx;

    ctx = (iter_ctx_t *)opaque;

    pthread_barrier_wait(&ctx->barrier);

    if (ctx->jitter_inserter)
        sleep_us(ctx->delay_us);

    ctx->set1_ret = kern_set_notify(ctx->conn);
    ctx->spam_count = 1;

    if (ctx->spam_max != 1) {
        while (ctx_get_spam_run(ctx) &&
               !stop_requested() &&
               (ctx->spam_max == 0 ||
                ctx->spam_count < ctx->spam_max)) {
            int rc;

            rc = kern_set_notify_raw(ctx->conn);

            if (rc == RH_KERN_SUCCESS) {
                ctx->spam_ok++;
            } else if (
                rc == -(int)0xE00002C9
            ) {
                ctx->spam_dedup++;
            } else {
                ctx->spam_other++;
            }

            ctx->spam_count++;
        }
    }

    rlog(
        "P1 set_notify rc=%d "
        "calls=%" PRIu64
        " ok=%" PRIu64
        " dedup=%" PRIu64
        " other=%" PRIu64,
        ctx->set1_ret,
        ctx->spam_count,
        ctx->spam_ok,
        ctx->spam_dedup,
        ctx->spam_other
    );

    return NULL;
}

static int run_one_iteration(
    const rh_cfg_t *cfg,
    uint64_t delay_us,
    int *out_mask
)
{
    iter_ctx_t ctx;

    pthread_t inserter_thread;
    pthread_t closer_thread;

    int have_inserter;
    int have_closer;
    int want_p1;
    int want_p2;
    int lockstorm;

    memset(&ctx, 0, sizeof(ctx));

    inserter_thread = 0;
    closer_thread = 0;

    have_inserter = 0;
    have_closer = 0;
    lockstorm = 0;

    pthread_mutex_init(&ctx.mutex, NULL);

    ctx.delay_us = delay_us;
    ctx.jitter_inserter =
        cfg->phase == RH_PHASE_INFLIGHT;

    ctx.spam_max = cfg->reg_spam;
    ctx.post_close_us = cfg->post_close_us;

#if RH_KERNEL_MODEL
    if (ctx.spam_max != 1) {
        rlog(
            "model: spam disabled; "
            "using one registration"
        );

        ctx.spam_max = 1;
    }
#endif

    want_p1 =
        cfg->phase == RH_PHASE_INFLIGHT ||
        cfg->phase == RH_PHASE_BOTH;

    want_p2 =
        cfg->phase == RH_PHASE_POSTCLOSE ||
        cfg->phase == RH_PHASE_BOTH;

    kern_iter_begin();

    ctx.conn = kern_open();
    if (!ctx.conn) {
        rlog("iteration: open failed");
        pthread_mutex_destroy(&ctx.mutex);
        return -1;
    }

    /*
     * For a meaningful post-close test, establish an async
     * registration before closing. In inflight mode the inserter
     * performs this registration as part of the race.
     */
    if (!want_p1 && want_p2) {
        ctx.set1_ret = kern_set_notify(ctx.conn);

        rlog(
            "pre-close async registration rc=%d",
            ctx.set1_ret
        );

        if (ctx.set1_ret != RH_KERN_SUCCESS) {
            kern_release_wake(ctx.conn);
            kern_iter_cleanup(ctx.conn);
            pthread_mutex_destroy(&ctx.mutex);

            *out_mask = OUT_PORT_DEAD;
            return -1;
        }
    }

    if (pthread_barrier_init(
            &ctx.barrier,
            NULL,
            1 + (want_p1 ? 1 : 0)
        ) != 0) {
        kern_release_wake(ctx.conn);
        kern_iter_cleanup(ctx.conn);
        pthread_mutex_destroy(&ctx.mutex);
        return -1;
    }

    if (cfg->lock_during > 0) {
        lockstorm =
            kern_lock_storm_start(
                cfg->lock_during
            ) == 0;

        if (!lockstorm)
            rlog("lock-storm failed to start");
    }

    ctx_set_spam_run(
        &ctx,
        want_p1 && ctx.spam_max != 1
    );

    *out_mask = 0;

    if (want_p1 &&
        pthread_create(
            &inserter_thread,
            NULL,
            thread_inserter,
            &ctx
        ) == 0) {
        have_inserter = 1;
    }

    if (pthread_create(
            &closer_thread,
            NULL,
            thread_closer,
            &ctx
        ) == 0) {
        have_closer = 1;
    }

    /*
     * Spam continues through close and for the configured
     * post-close interval.
     */
    if (have_inserter && ctx.spam_max != 1) {
        while (!ctx_get_close_done(&ctx) &&
               !stop_requested()) {
            sleep_us(20);
        }

        if (ctx.post_close_us > 0 &&
            !stop_requested()) {
            sleep_us(ctx.post_close_us);
        }

        ctx_set_spam_run(&ctx, 0);
    }

    if (have_inserter)
        pthread_join(inserter_thread, NULL);

    if (have_closer) {
        pthread_join(closer_thread, NULL);
    } else if (!have_inserter) {
        kern_close(ctx.conn);
        ctx_set_close_done(&ctx);
    }

    pthread_barrier_destroy(&ctx.barrier);

    if (want_p1 &&
        !kern_p1_pending() &&
        kern_dangling() > 0) {
        *out_mask |= OUT_WIN_P1;
    }

    /*
     * Explicit P2 call. Spam mode may already have exercised the
     * same window; this call records a separate observable result.
     */
    if (want_p2) {
        ctx.set2_ret = kern_set_notify(ctx.conn);

        rlog(
            "P2 set_notify post-close rc=%d",
            ctx.set2_ret
        );

        if (ctx.set2_ret == RH_KERN_SUCCESS)
            *out_mask |= OUT_WIN_P2_RC0;
        else
            *out_mask |= OUT_PORT_DEAD;
    }

    if (cfg->hold_ms > 0) {
        sleep_us(
            (uint64_t)cfg->hold_ms * 1000ull
        );
    }

    /*
     * Drop wake/port references before the final signal-path walk.
     */
    kern_release_wake(ctx.conn);

    if (lockstorm) {
        uint64_t deadline;
        uint64_t duration_ms;

        duration_ms =
            cfg->storm_ms > 0
                ? (uint64_t)cfg->storm_ms
                : 200;

        deadline =
            now_ns() +
            duration_ms * 1000000ull;

        while (now_ns() < deadline &&
               !stop_requested()) {
            sleep_us(1000);
        }

        kern_lock_storm_stop();
    }

    if (cfg->storm_threads > 0) {
        uint64_t deadline;
        int i;

        deadline =
            now_ns() +
            (uint64_t)(
                cfg->storm_ms > 0
                    ? cfg->storm_ms
                    : 200
            ) * 1000000ull;

        for (i = 0;
             i < cfg->storm_threads &&
             !stop_requested();
             i++) {
            if (kern_signal_walk() != 0) {
                *out_mask |= OUT_UAF_HIT;

                rlog(
                    "*** UAF HIT in model signal path "
                    "(worker %d) ***",
                    i
                );

                break;
            }

            if (now_ns() > deadline)
                break;
        }
    }

    /*
     * Release the retained source surface only after close,
     * post-close calls, reference teardown and signal walks.
     */
    kern_iter_cleanup(ctx.conn);

    pthread_mutex_destroy(&ctx.mutex);

    if (*out_mask == 0)
        *out_mask = OUT_NONE;

    return 0;
}

static uint64_t sweep_next(
    uint64_t current,
    const rh_cfg_t *cfg
)
{
    uint64_t next;

    if (cfg->delay_step_us == 0)
        return current;

    next = current + cfg->delay_step_us;

    return next > cfg->delay_max_us
        ? cfg->delay_min_us
        : next;
}

int rh_run(const rh_cfg_t *cfg)
{
    rh_state_t state;

    uint64_t delay;
    uint64_t done;
    uint64_t i;

    int resumed;

    if (!cfg)
        return -1;

    clear_stop_flag();

    resumed = state_load(&state) == 0;
    done = 0;

    if (!resumed) {
        memset(&state, 0, sizeof(state));

        delay = cfg->delay_min_us;

        state.delay_us = delay;
        state.iters_done = 0;
    } else {
        delay = state.delay_us;
        done = state.iters_done;

        if (done >= cfg->iters) {
            rlog(
                "=== COMPLETE: iters_done=%" PRIu64
                " >= iters=%" PRIu64
                "; reset state for a new run ===",
                done,
                cfg->iters
            );

            return 0;
        }

        rlog(
            "=== RESUME: iter=%" PRIu64
            " delay=%" PRIu64
            "us wins_p1=%" PRIu64
            " wins_p2=%" PRIu64
            " uaf=%" PRIu64 " ===",
            done,
            delay,
            state.wins_p1,
            state.wins_p2,
            state.uaf_hits
        );
    }

    state.version = 1;
    state.phase = (int)cfg->phase;

    state.delay_min_us = cfg->delay_min_us;
    state.delay_max_us = cfg->delay_max_us;
    state.delay_step_us = cfg->delay_step_us;
    state.iters_total = cfg->iters;

    if (!resumed) {
        rlog(
            "=== START phase=%d "
            "iters=%" PRIu64
            " sweep=[%" PRIu64
            "..%" PRIu64
            "] step=%" PRIu64
            " reg_spam=%" PRIu64
            " post_close_us=%" PRIu64
            " lock_during=%d ===",
            state.phase,
            cfg->iters,
            cfg->delay_min_us,
            cfg->delay_max_us,
            cfg->delay_step_us,
            cfg->reg_spam,
            cfg->post_close_us,
            cfg->lock_during
        );
    }

    for (i = done;
         i < cfg->iters && !stop_requested();
         i++) {
        int mask;
        int rc;

        uint64_t started;
        uint64_t duration;

        char names[160];

        mask = 0;

        g_iter_cur = i;
        g_delay_cur = delay;

        started = now_ns();

        rc = run_one_iteration(
            cfg,
            delay,
            &mask
        );

        duration = now_ns() - started;

        if (rc == 0) {
            if (mask & OUT_WIN_P1)
                state.wins_p1++;

            if (mask & OUT_WIN_P2_RC0)
                state.wins_p2++;

            if (mask & OUT_UAF_HIT)
                state.uaf_hits++;

            if (mask &
                (OUT_WIN_P1 |
                 OUT_WIN_P2_RC0 |
                 OUT_UAF_HIT)) {
                state.last_win_iter = i;
                state.last_win_delay_us = delay;
            }
        }

        state.delay_us = delay;
        state.iters_done = i + 1;

        state_save(&state);

        outcome_names(
            mask,
            names,
            sizeof(names)
        );

        rlog(
            "iter %" PRIu64
            "/%" PRIu64
            " delay=%" PRIu64
            "us outcome=%s "
            "dur=%" PRIu64 "ns",
            i + 1,
            cfg->iters,
            delay,
            names,
            duration
        );

        delay = sweep_next(delay, cfg);
    }

    rlog(
        "=== FINISH: iters=%" PRIu64
        " wins_p1=%" PRIu64
        " wins_p2=%" PRIu64
        " uaf=%" PRIu64 " ===",
        state.iters_done,
        state.wins_p1,
        state.wins_p2,
        state.uaf_hits
    );

    return 0;
}

void rh_stop(void)
{
    pthread_mutex_lock(&g_control_mtx);
    g_stop_flag = 1;
    pthread_mutex_unlock(&g_control_mtx);
}

uint64_t rh_current_iter(void)
{
    return g_iter_cur;
}

uint64_t rh_current_delay_us(void)
{
    return g_delay_cur;
}

int rh_init(const char *state_dir)
{
    static char directory[480];
    size_t length;

    if (!state_dir)
        return -1;

    snprintf(
        directory,
        sizeof(directory),
        "%s",
        state_dir
    );

    length = strlen(directory);

    while (length > 1 &&
           directory[length - 1] == '/') {
        directory[--length] = '\0';
    }

    snprintf(
        g_state_path,
        sizeof(g_state_path),
        "%s/%s",
        directory,
        RH_STATE_FILE
    );

    snprintf(
        g_log_path,
        sizeof(g_log_path),
        "%s/%s",
        directory,
        RH_LOG_FILE
    );

    pthread_mutex_lock(&g_log_mtx);

    if (!g_log)
        g_log = fopen(g_log_path, "a");

    pthread_mutex_unlock(&g_log_mtx);

    return g_log ? 0 : -1;
}

void rh_deinit(void)
{
    pthread_mutex_lock(&g_log_mtx);

    if (g_log) {
        fclose(g_log);
        g_log = NULL;
    }

    pthread_mutex_unlock(&g_log_mtx);
}

/* ---------------------------------------------------------------------- */
/* Correct selector-form probe                                            */
/* ---------------------------------------------------------------------- */

int rh_probe_selectors(void)
{
    rlog(
        "=== PROBE: verified dispatch forms; "
        "outputs NULL where c2/c3 are zero ==="
    );

#if !RH_KERNEL_MODEL
    {
        io_service_t service;
        io_connect_t conn;
        mach_port_t wake;

        kern_return_t kr;

        IOSurfaceRef surface;
        uint32_t surface_id;
        uint64_t event_key;

        surface = NULL;
        surface_id = 0;
        event_key = 0;

        wake = MACH_PORT_NULL;
        conn = MACH_PORT_NULL;

        service = IOServiceGetMatchingService(
            kIOMainPortDefault,
            IOServiceMatching("IOSurfaceRoot")
        );

        if (!service) {
            rlog("probe: IOSurfaceRoot not found");
            return -1;
        }

        kr = IOServiceOpen(
            service,
            mach_task_self(),
            0,
            &conn
        );

        IOObjectRelease(service);

        if (kr != KERN_SUCCESS) {
            rlog(
                "probe: IOServiceOpen rc=0x%x",
                kr
            );

            return -1;
        }

        kr = mach_port_allocate(
            mach_task_self(),
            MACH_PORT_RIGHT_RECEIVE,
            &wake
        );

        if (kr == KERN_SUCCESS) {
            kr = mach_port_insert_right(
                mach_task_self(),
                wake,
                wake,
                MACH_MSG_TYPE_MAKE_SEND
            );
        }

        if (kr != KERN_SUCCESS) {
            rlog(
                "probe: wake setup rc=0x%x",
                kr
            );

            IOServiceClose(conn);
            return -1;
        }

        surface = rh_make_surface();

        if (surface)
            surface_id = IOSurfaceGetID(surface);

        rlog(
            "probe: surface id=0x%x",
            surface_id
        );

        /* sel16: scalar input -> scalar output. */
        {
            uint64_t input[1];
            uint64_t output[1];
            uint32_t output_count;

            kern_return_t result;

            input[0] = surface_id;
            output[0] = 0;
            output_count = 1;

            result = IOConnectCallMethod(
                conn,
                16,
                input,
                1,
                NULL,
                0,
                output,
                &output_count,
                NULL,
                NULL
            );

            if (result == KERN_SUCCESS &&
                output_count >= 1) {
                event_key = output[0];
            }

            rlog(
                "probe sel=16 "
                "scal1in+scal1out "
                "rc=0x%x key=0x%llx",
                result,
                (unsigned long long)event_key
            );
        }

        /* sel13: struct40 output. */
        {
            uint8_t output_buffer[40];
            size_t output_size;

            kern_return_t result;

            memset(
                output_buffer,
                0,
                sizeof(output_buffer)
            );

            output_size =
                sizeof(output_buffer);

            result = IOConnectCallMethod(
                conn,
                13,
                NULL,
                0,
                NULL,
                0,
                NULL,
                NULL,
                output_buffer,
                &output_size
            );

            rlog(
                "probe sel=13 struct40out "
                "rc=0x%x size=%zu",
                result,
                output_size
            );
        }

        /* sel14/15: two scalar inputs, no outputs. */
        {
            uint64_t input[2];
            kern_return_t result;

            input[0] = surface_id;
            input[1] = 0;

            result = IOConnectCallMethod(
                conn,
                14,
                input,
                2,
                NULL,
                0,
                NULL,
                NULL,
                NULL,
                NULL
            );

            rlog(
                "probe sel=14 scalars2 rc=0x%x",
                result
            );

            result = IOConnectCallMethod(
                conn,
                15,
                input,
                2,
                NULL,
                0,
                NULL,
                NULL,
                NULL,
                NULL
            );

            rlog(
                "probe sel=15 scalars2 rc=0x%x",
                result
            );
        }

        /* sel17: async + struct24, no outputs. */
        {
            uint64_t references[1];
            uint64_t input24[3];

            uint64_t bad_output[2];
            uint32_t bad_output_count;

            kern_return_t result;
            kern_return_t control_result;

            references[0] =
                0x41414141ull;

            input24[0] = 0;
            input24[1] = event_key;
            input24[2] =
                0x41414141ull;

            result = IOConnectCallAsyncMethod(
                conn,
                17,
                wake,
                references,
                1,
                NULL,
                0,
                input24,
                sizeof(input24),
                NULL,
                NULL,
                NULL,
                NULL
            );

            rlog(
                "probe sel=17 async struct24 "
                "rc=0x%x%s",
                result,
                result == KERN_SUCCESS
                    ? " <- INSERT RETURNED SUCCESS"
                    : ""
            );

            bad_output[0] = 0;
            bad_output[1] = 0;
            bad_output_count = 2;

            control_result =
                IOConnectCallAsyncMethod(
                    conn,
                    17,
                    wake,
                    references,
                    1,
                    NULL,
                    0,
                    input24,
                    sizeof(input24),
                    bad_output,
                    &bad_output_count,
                    NULL,
                    NULL
                );

            rlog(
                "probe sel=17 +2 scalar outputs "
                "control rc=0x%x "
                "expected=0xe00002c2",
                control_result
            );
        }

        /* sel18: struct24 removal, no outputs. */
        {
            uint64_t input24[3];
            kern_return_t result;

            input24[0] = 0;
            input24[1] = event_key;
            input24[2] = 0;

            result = IOConnectCallMethod(
                conn,
                18,
                NULL,
                0,
                input24,
                sizeof(input24),
                NULL,
                NULL,
                NULL,
                NULL
            );

            rlog(
                "probe sel=18 struct24 remove "
                "rc=0x%x",
                result
            );
        }

        /* sel19: variable-size string input. */
        {
            uint8_t input[8];
            kern_return_t result;

            memset(input, 0, sizeof(input));
            memcpy(input, "probe", 5);

            result = IOConnectCallMethod(
                conn,
                19,
                NULL,
                0,
                input,
                sizeof(input),
                NULL,
                NULL,
                NULL,
                NULL
            );

            rlog(
                "probe sel=19 varsize string "
                "rc=0x%x",
                result
            );
        }

        IOServiceClose(conn);

        mach_port_mod_refs(
            mach_task_self(),
            wake,
            MACH_PORT_RIGHT_SEND,
            -1
        );

        mach_port_mod_refs(
            mach_task_self(),
            wake,
            MACH_PORT_RIGHT_RECEIVE,
            -1
        );

        if (surface)
            CFRelease(surface);
    }
#endif

    rlog("=== PROBE done ===");

    return 0;
}

/* ---------------------------------------------------------------------- */
/* CLI                                                                    */
/* ---------------------------------------------------------------------- */

#ifndef RH_NO_MAIN

int main(int argc, char **argv)
{
    rh_cfg_t cfg;

    const char *directory;

    int do_probe;
    int do_reset;
    int i;
    int rc;

    directory = ".";
    do_probe = 0;
    do_reset = 0;

    memset(&cfg, 0, sizeof(cfg));

    cfg.phase = RH_PHASE_BOTH;
    cfg.iters = 100;

    cfg.delay_min_us = 0;
    cfg.delay_max_us = 500;
    cfg.delay_step_us = 25;

    cfg.storm_threads = 1;
    cfg.storm_ms = 200;
    cfg.hold_ms = 50;

    cfg.reg_spam = 1;
    cfg.post_close_us = 700;
    cfg.lock_during = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--iters") &&
            i + 1 < argc) {
            cfg.iters =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--delay-min") &&
            i + 1 < argc
        ) {
            cfg.delay_min_us =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--delay-max") &&
            i + 1 < argc
        ) {
            cfg.delay_max_us =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--delay-step") &&
            i + 1 < argc
        ) {
            cfg.delay_step_us =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--phase") &&
            i + 1 < argc
        ) {
            const char *phase;

            phase = argv[++i];

            if (!strcmp(phase, "inflight"))
                cfg.phase = RH_PHASE_INFLIGHT;
            else if (!strcmp(phase, "postclose"))
                cfg.phase = RH_PHASE_POSTCLOSE;
            else
                cfg.phase = RH_PHASE_BOTH;
        } else if (
            !strcmp(argv[i], "--hold-ms") &&
            i + 1 < argc
        ) {
            cfg.hold_ms =
                atoi(argv[++i]);
        } else if (
            !strcmp(argv[i], "--storm") &&
            i + 1 < argc
        ) {
            cfg.storm_threads =
                atoi(argv[++i]);
        } else if (
            !strcmp(argv[i], "--storm-ms") &&
            i + 1 < argc
        ) {
            cfg.storm_ms =
                atoi(argv[++i]);
        } else if (
            !strcmp(argv[i], "--reg-spam") &&
            i + 1 < argc
        ) {
            cfg.reg_spam =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--post-close-us") &&
            i + 1 < argc
        ) {
            cfg.post_close_us =
                strtoull(argv[++i], NULL, 10);
        } else if (
            !strcmp(argv[i], "--lock-during") &&
            i + 1 < argc
        ) {
            cfg.lock_during =
                atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--probe")) {
            do_probe = 1;
        } else if (!strcmp(argv[i], "--reset")) {
            do_reset = 1;
        } else if (
            !strcmp(argv[i], "--dir") &&
            i + 1 < argc
        ) {
            directory = argv[++i];
        } else {
            fprintf(
                stderr,
                "usage: %s "
                "[--iters N] "
                "[--phase inflight|postclose|both] "
                "[--delay-min US] "
                "[--delay-max US] "
                "[--delay-step US] "
                "[--hold-ms MS] "
                "[--storm N] "
                "[--storm-ms MS] "
                "[--reg-spam N] "
                "[--post-close-us US] "
                "[--lock-during N] "
                "[--probe] [--reset] "
                "[--dir PATH]\n",
                argv[0]
            );

            return 2;
        }
    }

    if (cfg.lock_during < 0)
        cfg.lock_during = 0;

    if (cfg.lock_during > RH_MAX_LOCK_THREADS)
        cfg.lock_during = RH_MAX_LOCK_THREADS;

    if (rh_init(directory) != 0) {
        fprintf(
            stderr,
            "rh_init failed for %s\n",
            directory
        );

        return 1;
    }

    if (do_reset) {
        rh_reset_state();
        rh_deinit();
        return 0;
    }

    rc = do_probe
        ? rh_probe_selectors()
        : rh_run(&cfg);

    rh_deinit();

    return rc;
}

#endif
