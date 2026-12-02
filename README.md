# Linux Timing Side-Channel Attack

## Overview

This project explores how execution time can reveal information about a password, even when the program does not directly expose the password itself.

We implemented a password checker in C and studied how its execution time changes depending on how many characters of a guess match the actual password. We also compared two approaches:

- **Vulnerable implementation:** Stops checking as soon as it encounters an incorrect character.
- **Fixed-work implementation:** Checks every character before deciding whether the password is correct.

The main goal was to understand how early-exit comparisons create timing differences and how changing the comparison logic can reduce this type of leakage.

## Requirements

The project was developed and tested on a Linux machine.

You'll need:

- GCC
- Python 3
- Linux `perf` utility
- `taskset` (part of util-linux)
- Matplotlib (for generating the graphs)

## Building the Project

Clone the repository and navigate into its directory.

Compile the C program from the repository root:

```bash
gcc -O2 -Wall -Wextra -o password_checker_new \
    src/password_checker.c src/checker.c
```

## Running the Password Checker

The default demonstration password is `a7b2`.

You can check whether a guess is correct using:

```bash
./password_checker_new verify a7b2
```

Try an incorrect password as well:

```bash
./password_checker_new verify x7b2
```

The program also supports setting a different demonstration password through the `PASSWORD_SECRET` environment variable.

## Measuring Execution Time

We added two measurement modes to the C program so that we could compare the vulnerable and fixed-work implementations independently.

To measure the vulnerable implementation:

```bash
./password_checker_new measure-vulnerable x7b2
```

To measure the fixed-work implementation:

```bash
./password_checker_new measure-fixed x7b2
```

These modes use RDTSCP to collect timing measurements and report their median. The measurements help us observe how the comparison behavior affects execution time.

## Running the Python Scripts

We used Python to automate measurements and make it easier to compare guesses.

**1. Comparing different matching prefixes**

Run:

```bash
python3 attack/side_channel.py
```

This script tests several guesses with different matching prefixes. It helps demonstrate how the vulnerable implementation takes longer when more initial characters match.

**2. Automated character testing**

Run:

```bash
python3 attack/recover_password.py
```

This script tests lowercase letters and digits as possible characters. It works through the password one position at a time, using repeated timing measurements and median values to rank candidates.

Because timing measurements can be noisy, the highest-ranked candidate is not guaranteed to be correct. Recovered passwords should always be verified separately.

## Performance Experiments

We also used Linux `perf stat` to collect additional performance information, including:

- CPU cycles
- Instructions executed
- Branches
- Branch mispredictions

For example:

```bash
taskset -c 0 perf stat -r 11 \
    -e cycles,instructions,branches,branch-misses \
    ./password_checker_new vulnerable x7b2
```

We ran the experiments with guesses containing different numbers of matching initial characters and repeated the measurements to compare the results.

The graphs in the `results/` directory show the results from both experiment runs, along with comparisons between the runs.

## What We Observed

In the vulnerable implementation, guesses with more matching initial characters generally took longer to execute. This happens because the checker continues comparing characters until it reaches the first mismatch.

The fixed-work implementation compares all characters instead of stopping at the first mismatch. Its timing results showed less consistent dependence on the matching prefix, although measurements still varied due to system noise.

Overall, these experiments demonstrated how seemingly small implementation choices can expose information through execution time.

## Limitations

Timing measurements are affected by several factors, including CPU scheduling, frequency scaling, and other processes running on the system.

The fixed-work implementation reduces the specific early-exit timing leakage studied in this project, but this experiment does not establish that it is completely constant-time.

The automated recovery script also relies on timing rankings, so noisy measurements can lead to incorrect candidate selections.

The password used in this project is only a demonstration secret for controlled testing.

## Future Work

One of the next goals is to apply the same ideas to an actual software implementation of AES written in C.

This would provide an opportunity to study timing behavior in a cryptographic algorithm and build a foundation for eventually porting the implementation to ChipWhisperer for power-analysis experiments.
