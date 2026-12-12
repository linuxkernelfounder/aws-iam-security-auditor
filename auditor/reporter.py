import csv
import json

FIELDS = ["severity", "check", "resource", "message"]

def write_json(findings, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(findings, handle, indent=2, default=str)

def write_csv(findings, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(findings)
