/*
 * race_harness.h — стенд гонки setNotifyRequest vs clientClose (IOSurfaceRoot)
 * iPadOS 27.0.1, kernelcache.release.ipad13 (анализ см. README.md).
 *
 * Публичный API для интеграции (iOS-приложение) и для CLI-режима.
 */
#ifndef RACE_HARNESS_H
#define RACE_HARNESS_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- конфигурация прогона -------------------------------------------- */

typedef enum {
    RH_PHASE_INFLIGHT = 1,   /* P1: async setNotify уходит ровно перед IOServiceClose,
                                 DefaultLocking ставит его в очередь ЗА clientClose */
    RH_PHASE_POSTCLOSE = 2,  /* P2: setNotify ПОСЛЕ возврата IOServiceClose на ещё
                                 живом коннекте (uc удержан async references) */
    RH_PHASE_BOTH = 3        /* обе фазы в одной итерации */
} rh_phase_t;

typedef struct {
    rh_phase_t phase;
    uint64_t  iters;          /* всего итераций */
    uint64_t  delay_min_us;   /* старт sweep-задержки B-потока (мкс) */
    uint64_t  delay_max_us;   /* конец sweep */
    uint64_t  delay_step_us;  /* шаг sweep */
    int       storm_threads;  /* шторм IOSurfaceLock/Unlock (сигнальный путь) */
    int       storm_ms;       /* длительность шторма на цикл, мс */
    int       hold_ms;        /* сколько держать wake port после close (окно t1..t3) */
    int       probe;          /* 1 = только калибровка селекторов/маршаллинга */
} rh_cfg_t;

/* результат одной итерации (для лога и статистики) */
typedef struct {
    uint64_t iter;
    uint64_t delay_us;    /* текущий sweep-параметр */
    int      rc_set1;     /* rc setNotify (P1) */
    int      rc_close;    /* rc IOServiceClose */
    int      rc_set2;     /* rc setNotify (P2, post-close) */
    int      port2_alive; /* коннект-порт жив после close? */
    int      storm_rc;    /* rc последнего Lock/Unlock в шторме */
    uint64_t dur_ns;
} rh_iter_result_t;

/* ---- API --------------------------------------------------------------- */

/* Инициализация: paths — каталог для state-файла и лога (Documents приложения). */
int  rh_init(const char *state_dir);
void rh_deinit(void);

/* Основной прогон. Возвращает 0, если отработал до конца; <0 — ошибка запуска.
 * Останавливается по rh_stop() (флаг), по iters или по исчерпании sweep. */
int  rh_run(const rh_cfg_t *cfg);

/* Аварийный стоп из другого потока / UI. */
void rh_stop(void);

/* Сброс персистенного состояния (новый прогон с нуля). */
int  rh_reset_state(void);

/* Калибровка: перебор селекторов 13..19 с базовым марлаллингом, печать rc. */
int  rh_probe_selectors(void);

/* Точка, куда владелец приложения вписывает свой УЖЕ РАБОЧИЙ вызов
 * (из существующего harness). Возврат: kern_return_t. По умолчанию —
 * реализация по ABI из дизассемблирования (см. README, раздел «Маршаллинг»). */
int  rh_user_set_notify_override(unsigned conn, unsigned sel,
                                 uint64_t event_handle, uint64_t refcon);

/* Последнее состояние — для UI. */
uint64_t rh_current_iter(void);
uint64_t rh_current_delay_us(void);

#ifdef __cplusplus
}
#endif
#endif /* RACE_HARNESS_H */
