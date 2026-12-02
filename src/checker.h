#ifndef CHECKER_H
#define CHECKER_H

#include <stddef.h>
#include <stdint.h>

typedef int password_check(
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length
);

int check_early_exit(
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length
);

int check_fixed_work(
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length
);

struct cycle_reading {
    uint64_t cycles;
    uint64_t enabled_ns;
    uint64_t running_ns;
};

int open_cycle_counter(void);

int measure_batch(
    int counter,
    int fixed_work,
    unsigned int batch_size,
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length,
    struct cycle_reading *reading
);

#endif
