
from pathlib import Path
import math
from collections import Counter


# Maximum amount of file content read for feature analysis.
# The complete file is never executed.
MAX_SAMPLE_BYTES = 1024 * 1024  # 1 MB


def extract_file_features(file_path: str) -> dict:
    """
    Extract basic static characteristics from a file.

    These features are for research and model development.
    They do not prove that a file is safe or malicious.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    file_size = path.stat().st_size

    # Read only a bounded sample of the file's raw bytes.
    with path.open("rb") as file:
        data = file.read(MAX_SAMPLE_BYTES)

    sample_size = len(data)

    if sample_size == 0:
        entropy = 0.0
        printable_ratio = 0.0
        null_byte_ratio = 0.0
        unique_byte_ratio = 0.0
    else:
        counts = Counter(data)

        # Shannon entropy, measured in bits per byte.
        entropy = -sum(
            (count / sample_size) * math.log2(count / sample_size)
            for count in counts.values()
        )

        printable_count = sum(
            1 for byte in data
            if 32 <= byte <= 126 or byte in (9, 10, 13)
        )

        null_count = data.count(0)

        printable_ratio = printable_count / sample_size
        null_byte_ratio = null_count / sample_size
        unique_byte_ratio = len(counts) / 256

    return {
        "file_size": file_size,
        "entropy": round(entropy, 6),
        "printable_ratio": round(printable_ratio, 6),
        "null_byte_ratio": round(null_byte_ratio, 6),
        "unique_byte_ratio": round(unique_byte_ratio, 6),
        "file_extension": path.suffix.lower() or "[no extension]",
    }
