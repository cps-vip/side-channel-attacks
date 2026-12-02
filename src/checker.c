#include "checker.h"

#include <string.h>

// Vulnerable checker: stops at the first mismatch
int check_early_exit(
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length
) {
    if (guess_length != secret_length)
        return 0;

    for (size_t i = 0; i < secret_length; i++) {
        if (guess[i] != secret[i])
            return 0;
    }

    return 1;
}

// Fixed-work checker: checks every character
int check_fixed_work(
    const char *guess,
    size_t guess_length,
    const char *secret,
    size_t secret_length
) {
    unsigned int difference = 0;

    if (guess_length != secret_length)
        return 0;

    for (size_t i = 0; i < secret_length; i++) {
        difference |=
            (unsigned char)guess[i] ^
            (unsigned char)secret[i];
    }

    return difference == 0;
}
