
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "checker.h"

typedef struct {
    unsigned long long ticks;
    unsigned int aux;
} TSCReading;

// Read timestamp counter using RDTSCP
TSCReading read_tsc_ordered(void) {
    unsigned int low, high, aux;

    __asm__ volatile (
        "lfence\n\t"
        "rdtscp\n\t"
        "lfence"
        : "=a"(low), "=d"(high), "=c"(aux)
        :
        : "memory"
    );

    TSCReading reading;
    reading.ticks = ((unsigned long long)high << 32) | low;
    reading.aux = aux;

    return reading;
}

void run_batch(const char *guess, const char *secret, int iterations) {
    volatile int result = 0;
    size_t gl = strlen(guess);
    size_t sl = strlen(secret);

    for (int i = 0; i < iterations; i++)
        result += check_early_exit(guess, gl, secret, sl);
}

void run_fixed_batch(const char *guess, const char *secret, int iterations) {
    volatile int result = 0;
    size_t gl = strlen(guess);
    size_t sl = strlen(secret);

    for (int i = 0; i < iterations; i++)
        result += check_fixed_work(guess, gl, secret, sl);
}

long long get_time_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

long long calculate_median(long long times[], int count) {
    for (int i = 0; i < count - 1; i++) {
        for (int j = 0; j < count - i - 1; j++) {
            if (times[j] > times[j + 1]) {
                long long temp = times[j];
                times[j] = times[j + 1];
                times[j + 1] = temp;
            }
        }
    }
    return times[count / 2];
}

long long measure_tsc_vulnerable(
    const char *guess, const char *secret, int iterations
) {
    volatile int result = 0;
    size_t gl = strlen(guess);
    size_t sl = strlen(secret);

    TSCReading start = read_tsc_ordered();

    for (int i = 0; i < iterations; i++)
        result += check_early_exit(guess, gl, secret, sl);

    TSCReading end = read_tsc_ordered();

    if (start.aux != end.aux)
        return -1;

    return end.ticks - start.ticks;
}

long long measure_tsc_fixed(
    const char *guess, const char *secret, int iterations
) {
    volatile int result = 0;
    size_t gl = strlen(guess);
    size_t sl = strlen(secret);

    TSCReading start = read_tsc_ordered();

    for (int i = 0; i < iterations; i++)
        result += check_fixed_work(guess, gl, secret, sl);

    TSCReading end = read_tsc_ordered();

    if (start.aux != end.aux)
        return -1;

    return end.ticks - start.ticks;
}

int main(int argc, char *argv[]) {
    const char *secret = getenv("PASSWORD_SECRET");

    if (secret == NULL || secret[0] == '\0')
        secret = "a7b2";  // Demonstration password only
   // Password verification mode
    if (argc == 3 && strcmp(argv[1], "verify") == 0) {
        const char *guess = argv[2];

        if (check_early_exit(
           guess, strlen(guess), secret, strlen(secret)
        )) {
        printf("Correct password!\n");
           return 0;
    } else {
        printf("Incorrect password!\n");
        return 1;
    }
}

    // Individual measurement modes
    if (argc == 3) {
        const char *mode = argv[1];
        const char *guess = argv[2];

        if (strcmp(mode, "measure-vulnerable") == 0 ||
            strcmp(mode, "measure-fixed") == 0) {

            long long times[11];
            int r = 0;

            while (r < 11) {
                long long measurement;

                if (strcmp(mode, "measure-vulnerable") == 0)
                    measurement = measure_tsc_vulnerable(
                        guess, secret, 100000
                    );
                else
                    measurement = measure_tsc_fixed(
                        guess, secret, 100000
                    );

                if (measurement >= 0)
                    times[r++] = measurement;
            }

            printf("%lld\n", calculate_median(times, 11));
            return 0;
        }

        // Existing Perf stat modes
        int iterations = 100000;
        volatile int result = 0;

        size_t gl = strlen(guess);
        size_t sl = strlen(secret);

        if (strcmp(mode, "vulnerable") == 0) {
            for (int i = 0; i < iterations; i++)
                result += check_early_exit(guess, gl, secret, sl);
        }
        else if (strcmp(mode, "fixed") == 0) {
            for (int i = 0; i < iterations; i++)
                result += check_fixed_work(guess, gl, secret, sl);
        }
        else {
            fprintf(stderr, "Invalid mode.\n");
            return 1;
        }

        return 0;
    }

    // Full experiment mode
    const char *guesses[] = {"x7b2", "a7c2", "a7b3", "a7b2"};
    int num_guesses = 4;
    int iterations = 100000;
    int repetitions = 11;

    long long vulnerable_times[11];
    long long fixed_times[11];

    printf("===== CLOCK_GETTIME MEASUREMENTS =====\n");

    for (int g = 0; g < num_guesses; g++) {
        printf("\nGuess: %s\n", guesses[g]);

        for (int r = 0; r < repetitions; r++) {
            long long start = get_time_ns();
            run_batch(guesses[g], secret, iterations);
            long long end = get_time_ns();
            vulnerable_times[r] = end - start;
        }

        for (int r = 0; r < repetitions; r++) {
            long long start = get_time_ns();
            run_fixed_batch(guesses[g], secret, iterations);
            long long end = get_time_ns();
            fixed_times[r] = end - start;
        }

        printf("Vulnerable median: %lld ns\n",
            calculate_median(vulnerable_times, repetitions));

        printf("Fixed-work median: %lld ns\n",
            calculate_median(fixed_times, repetitions));
    }

    printf("\n===== RDTSCP MEASUREMENTS =====\n");

    long long vulnerable_tsc_times[11];
    long long fixed_tsc_times[11];

    for (int g = 0; g < num_guesses; g++) {
        printf("\nGuess: %s\n", guesses[g]);

        int r = 0;

        while (r < repetitions) {
            long long m = measure_tsc_vulnerable(
                guesses[g], secret, iterations
            );
            if (m >= 0)
                vulnerable_tsc_times[r++] = m;
        }

        r = 0;

        while (r < repetitions) {
            long long m = measure_tsc_fixed(
                guesses[g], secret, iterations
            );
            if (m >= 0)
                fixed_tsc_times[r++] = m;
        }

        printf("Vulnerable TSC median: %lld ticks\n",
            calculate_median(vulnerable_tsc_times, repetitions));

        printf("Fixed-work TSC median: %lld ticks\n",
            calculate_median(fixed_tsc_times, repetitions));
    }

    return 0;
}
