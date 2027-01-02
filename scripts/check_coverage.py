import sys

profile, minimum = sys.argv[1:]
total = covered = 0
blocks = {}

# С -coverpkg один блок может встретиться в профилях нескольких тестовых пакетов.
# Учитываем его один раз, если хотя бы один пакет выполнил этот блок.
with open(profile, encoding="utf-8") as stream:
    for line in stream:
        if line.startswith("mode:"):
            continue
        block, statements, hits = line.rsplit(maxsplit=2)
        if block not in blocks:
            total += int(statements)
            blocks[block] = False
        if not blocks[block] and int(hits) > 0:
            covered += int(statements)
            blocks[block] = True

if not total:
    sys.exit("Empty coverage profile")

print(f"Unit test coverage: **{100 * covered / total:.2f}%** (minimum: {minimum}%)")
if 100 * covered < int(minimum) * total:
    sys.exit("Coverage is below the required minimum")
