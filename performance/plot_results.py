import matplotlib.pyplot as plt

matches = [0, 1, 3, 4]

# Run 1: First experiment
run1 = {
    "Vulnerable": {
        "cycles": [1341855, 2047572, 2401917, 2488495],
        "instructions": [4829637, 7642124, 9034777, 9346921]
    },
    "Fixed-work": {
        "cycles": [2582080, 2599972, 2610551, 2577580],
        "instructions": [10444003, 10444013, 10431774, 10429844]
    }
}

# Run 2: Second experiment
run2 = {
    "Vulnerable": {
        "cycles": [1295386, 2018769, 2417121, 2530175],
        "instructions": [4828442, 7625688, 9043910, 9345262]
    },
    "Fixed-work": {
        "cycles": [2579263, 2617247, 2592227, 2625625],
        "instructions": [10434482, 10431571, 10430417, 10445087]
    }
}


def plot_run(data, run_name, metric, filename):
    plt.figure(figsize=(9, 5))

    for checker, values in data.items():
        plt.plot(matches, values[metric],
                 marker="o", linewidth=2, label=checker)

    plt.xlabel("Matching prefix characters")
    plt.ylabel(metric.capitalize())
    plt.title(f"{run_name}: {metric.capitalize()}")
    plt.xticks(matches)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(filename, dpi=300)
    plt.close()


def compare_runs(metric, filename):
    plt.figure(figsize=(10, 6))

    # Run 1: solid lines
    plt.plot(matches, run1["Vulnerable"][metric],
             color="blue", marker="o", linestyle="-",
             linewidth=2, label="Vulnerable - Run 1")

    plt.plot(matches, run1["Fixed-work"][metric],
             color="orange", marker="s", linestyle="-",
             linewidth=2, label="Fixed-work - Run 1")

    # Run 2: dashed lines
    plt.plot(matches, run2["Vulnerable"][metric],
             color="green", marker="^", linestyle="--",
             linewidth=2, label="Vulnerable - Run 2")

    plt.plot(matches, run2["Fixed-work"][metric],
             color="red", marker="D", linestyle="--",
             linewidth=2, label="Fixed-work - Run 2")

    plt.xlabel("Matching prefix characters")
    plt.ylabel(metric.capitalize())
    plt.title(f"Run 1 vs Run 2: {metric.capitalize()}")
    plt.xticks(matches)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(filename, dpi=300)
    plt.close()

# Generate four individual graphs
plot_run(run1, "Run 1", "cycles", "run1_cycles.png")
plot_run(run1, "Run 1", "instructions", "run1_instructions.png")

plot_run(run2, "Run 2", "cycles", "run2_cycles.png")
plot_run(run2, "Run 2", "instructions", "run2_instructions.png")

# Generate two comparison graphs
compare_runs("cycles", "compare_cycles.png")
compare_runs("instructions", "compare_instructions.png")

print("Successfully generated all 6 graphs!")
