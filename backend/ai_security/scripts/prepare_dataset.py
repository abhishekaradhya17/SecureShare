
import json
from pathlib import Path

import numpy as np
from ember.features import PEFeatureExtractor

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = (
    PROJECT_ROOT
    / "backend"
    / "ai_security"
    / "dataset"
    / "extracted"
    / "ember2018"
)
OUTPUT_DIR = PROJECT_ROOT / "backend" / "ai_security" / "dataset" / "processed"

SAMPLES_PER_CLASS = 20_000
RANDOM_SEED = 42


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(RANDOM_SEED)
    extractor = PEFeatureExtractor(2)

    # Reservoir sampling keeps memory usage bounded while scanning files.
    samples = {0: [], 1: []}
    seen = {0: 0, 1: 0}

    feature_files = sorted(DATASET_DIR.glob("train_features_*.jsonl"))
    if not feature_files:
        raise FileNotFoundError(
            f"No training JSONL files found in {DATASET_DIR}"
        )

    print("Scanning EMBER records and selecting balanced samples...")

    for file_path in feature_files:
        print(f"Reading {file_path.name}")

        with file_path.open("r", encoding="utf-8") as file:
            for line in file:
                record = json.loads(line)
                label = record.get("label")

                if label not in (0, 1):
                    continue

                seen[label] += 1
                bucket = samples[label]

                if len(bucket) < SAMPLES_PER_CLASS:
                    bucket.append(record)
                else:
                    position = int(rng.integers(0, seen[label]))
                    if position < SAMPLES_PER_CLASS:
                        bucket[position] = record

    for label in (0, 1):
        if len(samples[label]) < SAMPLES_PER_CLASS:
            raise RuntimeError(
                f"Not enough records for label {label}: "
                f"{len(samples[label])}"
            )

    print("Converting selected records into feature vectors...")

    X_parts = []
    y_parts = []

    for label in (0, 1):
        for index, record in enumerate(samples[label], start=1):
            vector = extractor.process_raw_features(record)
            X_parts.append(vector)
            y_parts.append(label)

            if index % 5000 == 0:
                print(f"Label {label}: converted {index} records")

    X = np.asarray(X_parts, dtype=np.float32)
    y = np.asarray(y_parts, dtype=np.int64)

    # Shuffle rows so the two classes are mixed.
    order = rng.permutation(len(y))
    X = X[order]
    y = y[order]

    np.save(OUTPUT_DIR / "X_ember.npy", X)
    np.save(OUTPUT_DIR / "y_ember.npy", y)

    print("\nDataset preparation complete.")
    print("Feature matrix shape:", X.shape)
    print("Label array shape:", y.shape)
    print("Benign records:", int(np.sum(y == 0)))
    print("Malicious records:", int(np.sum(y == 1)))
    print("Feature dtype:", X.dtype)
    print("Saved to:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
