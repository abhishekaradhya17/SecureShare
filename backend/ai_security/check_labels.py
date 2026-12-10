import json
from collections import Counter
from pathlib import Path

DATA_DIR = Path(
    r"backend\ai_security\dataset\extracted\ember2018"
)

counts = Counter()
files = sorted(DATA_DIR.glob("train_features_*.jsonl"))

for file_path in files:
    print(f"Checking {file_path.name}...")
    with file_path.open("r", encoding="utf-8") as file:
        for line in file:
            record = json.loads(line)
            counts[record.get("label")] += 1

print("\nTraining label counts:")
print("Benign (0):", counts[0])
print("Malicious (1):", counts[1])
print("Unlabeled (-1):", counts[-1])
print("Other labels:", {
    label: count
    for label, count in counts.items()
    if label not in (-1, 0, 1)
})
print("Total records:", sum(counts.values()))
