import csv
import sys

src, dst = sys.argv[1], sys.argv[2]
rows = {}
with open(src, newline="", encoding="utf-8") as f:
    reader = csv.reader(f)
    next(reader)
    for row in reader:
        if len(row) >= 3 and row[0] == "MA-L":
            rows[row[1].strip().upper()] = row[2].strip().replace(chr(9), " ")
with open(dst, "w", encoding="utf-8") as out:
    for key in sorted(rows):
        out.write(key + chr(9) + rows[key] + chr(10))
print(len(rows), "voci")