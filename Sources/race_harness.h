#ifndef RACE_HARNESS_H
#define RACE_HARNESS_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RH_PHASE_INFLIGHT = 1,
    RH_PHASE_POSTCLOSE = 2,
    RH_PHASE_BOTH = 3
} rh_phase_t;

typedef struct {
    rh_phase_t phase;

    uint64_t iters;
    uint64_t delay_min_us;
    uint64_t delay_max_us;
    uint64_t delay_step_us;

    int storm_threads;
    int storm_ms;
    int hold_ms;

    /*
     * 1 = одна регистрация;
     * 0 = неограниченный spam до close + post_close_us;
     * N > 1 = максимум N вызовов.
     */
    uint64_t reg_spam;
    uint64_t post_close_us;

    /* Настоящие параллельные Lock/Unlock-потоки, 0..8. */
    int lock_during;

    int probe;
} rh_cfg_t;

typedef struct {
    uint64_t iter;
    uint64_t delay_us;

    int rc_set1;
    int rc_close;
    int rc_set2;
    int port2_alive;
    int storm_rc;

    uint64_t dur_ns;
} rh_iter_result_t;

int rh_init(const char *state_dir);
void rh_deinit(void);

int rh_run(const rh_cfg_t *cfg);
void rh_stop(void);
int rh_reset_state(void);

int rh_probe_selectors(void);

int rh_user_set_notify_override(
    unsigned conn,
    unsigned selector,
    uint64_t event_key,
    uint64_t refcon
);

uint64_t rh_current_iter(void);
uint64_t rh_current_delay_us(void);

#ifdef __cplusplus
}
#endif

#endif

