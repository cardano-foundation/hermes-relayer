"""Select one integration job's tests from cargo nextest list --message-format json."""

import json
import sys


# Approximate seconds from recent CI runs, allowing for faster chain startup.
# These only affect scheduling. New tests get the typical runtime by default.
def estimated_seconds(name):
    if name.startswith("tests::python::"):
        return 360
    if name.startswith("tests::ternary_transfer::"):
        return 240
    if name.startswith("tests::channel_upgrade::timeout::"):
        return 170
    if name.startswith("tests::channel_upgrade::"):
        return 125
    if name.startswith(("tests::client_settings::", "tests::client_upgrade::")):
        return 40
    return 100


def split_tests(suites, count):
    # --exact matches the same name across binaries. Keep those tests together.
    names = {
        name
        for suite in suites.values()
        for name, case in suite["testcases"].items()
        if case["filter-match"]["status"] == "matches"
    }
    groups = [[] for _ in range(count)]
    # Assign long tests first and break ties by name so every runner agrees.
    for name in sorted(names, key=lambda name: (-estimated_seconds(name), name)):
        group = min(groups, key=lambda tests: sum(map(estimated_seconds, tests)))
        group.append(name)
    return groups


if __name__ == "__main__":
    index, count = map(int, sys.argv[1].split("/"))
    if not 1 <= index <= count:
        sys.exit("Expected a group number between 1 and the number of groups")
    groups = split_tests(json.load(sys.stdin)["rust-suites"], count)
    if not all(groups):
        sys.exit("Too few integration tests for the requested groups")
    print(*groups[index - 1], sep="\n")
