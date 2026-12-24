#!/usr/bin/env python3
"""Pretty-print a JSON file in place: 2-space indent, sorted keys."""
import json
import sys


def main(path: str) -> None:
    with open(path) as f:
        data = json.load(f)
    with open(path, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1])
