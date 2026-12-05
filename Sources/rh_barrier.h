#ifndef RH_BARRIER_H
#define RH_BARRIER_H
#include <pthread.h>
#if defined(__APPLE__)
typedef struct { pthread_mutex_t m; pthread_cond_t c; int n, cnt; unsigned gen; } rh_barrier_t;
static inline int  _rh_binit(rh_barrier_t*b,int n){pthread_mutex_init(&b->m,0);pthread_cond_init(&b->c,0);b->n=n;b->cnt=0;b->gen=0;return 0;}
static inline void _rh_bwait(rh_barrier_t*b){pthread_mutex_lock(&b->m);unsigned g=b->gen;
  if(++b->cnt==b->n){b->cnt=0;b->gen++;pthread_cond_broadcast(&b->c);}else while(g==b->gen)pthread_cond_wait(&b->c,&b->m);
  pthread_mutex_unlock(&b->m);}
static inline void _rh_bdest(rh_barrier_t*b){pthread_mutex_destroy(&b->m);pthread_cond_destroy(&b->c);}
#define rh_barrier_t rh_barrier_t
#define rh_barrier_init(b,attr,n) _rh_binit(b,n)
#define rh_barrier_wait(b) _rh_bwait(b)
#define rh_barrier_destroy(b) _rh_bdest(b)
#else
#define rh_barrier_t pthread_barrier_t
#define rh_barrier_init(b,attr,n) pthread_barrier_init(b,attr,n)
#define rh_barrier_wait(b) pthread_barrier_wait(b)
#define rh_barrier_destroy(b) pthread_barrier_destroy(b)
#endif
#endif
