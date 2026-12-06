#ifndef RH_BARRIER_H
#define RH_BARRIER_H

#include <pthread.h>

#if defined(__APPLE__)

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int count;
    int waiting;
    unsigned generation;
} rh_barrier_impl_t;

static inline int rh_barrier_impl_init(
    rh_barrier_impl_t *barrier,
    int count
)
{
    int rc1;
    int rc2;

    rc1 = pthread_mutex_init(&barrier->mutex, NULL);
    rc2 = pthread_cond_init(&barrier->cond, NULL);

    barrier->count = count;
    barrier->waiting = 0;
    barrier->generation = 0;

    return rc1 != 0 ? rc1 : rc2;
}

static inline void rh_barrier_impl_wait(
    rh_barrier_impl_t *barrier
)
{
    unsigned generation;

    pthread_mutex_lock(&barrier->mutex);

    generation = barrier->generation;
    barrier->waiting++;

    if (barrier->waiting == barrier->count) {
        barrier->waiting = 0;
        barrier->generation++;
        pthread_cond_broadcast(&barrier->cond);
    } else {
        while (generation == barrier->generation) {
            pthread_cond_wait(
                &barrier->cond,
                &barrier->mutex
            );
        }
    }

    pthread_mutex_unlock(&barrier->mutex);
}

static inline void rh_barrier_impl_destroy(
    rh_barrier_impl_t *barrier
)
{
    pthread_mutex_destroy(&barrier->mutex);
    pthread_cond_destroy(&barrier->cond);
}

#define pthread_barrier_t rh_barrier_impl_t

#define pthread_barrier_init(barrier, attr, count) \
    rh_barrier_impl_init((barrier), (count))

#define pthread_barrier_wait(barrier) \
    rh_barrier_impl_wait(barrier)

#define pthread_barrier_destroy(barrier) \
    rh_barrier_impl_destroy(barrier)

#endif

#endif
