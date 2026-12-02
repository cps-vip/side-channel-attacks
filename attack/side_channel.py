import subprocess
import statistics
from pathlib import Path

BINARY = str(Path(__file__).resolve().parent.parent / "password_checker_new")
CPU = "0"

def measure(mode, guess):
    result = subprocess.run(
        ["taskset", "-c", CPU, BINARY, mode, guess],
        capture_output=True,
        text=True,
        check=True
    )
    return int(result.stdout.strip())


if __name__ == "__main__":
    guesses = ["a000", "b000", "a700", "a800"]

    for guess in guesses:
        samples = [
            measure("measure-vulnerable", guess)
            for _ in range(51)
        ]

        print(f"{guess}: {statistics.median(samples)} ticks")
