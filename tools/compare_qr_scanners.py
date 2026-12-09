"""Compare a committed scanner with the working tree on the same image frames.

Results are aggregate counts and times only; decoded payloads are not written.
Run each capture directory separately, e.g.:
    python tools/compare_qr_scanners.py /path/to/captures --ref HEAD --opencv-threads 1
"""

import argparse
import statistics
import subprocess
import time
import types
from pathlib import Path
from types import SimpleNamespace

import cv2

from bitcoin_qr_tools.gui.video_widget import VideoWidget
from tools.benchmark_qr_corpus import read_images


def scanner_from_ref(ref: str):
    source = subprocess.check_output(
        ["git", "show", f"{ref}:bitcoin_qr_tools/gui/video_widget.py"], text=True
    )
    module = types.ModuleType("bitcoin_qr_tools.gui.video_widget_comparison")
    module.__package__ = "bitcoin_qr_tools.gui"
    exec(compile(source, f"{ref}:bitcoin_qr_tools/gui/video_widget.py", "exec"), module.__dict__)
    return module.VideoWidget


def measure(scanner_class, image):
    scanner = SimpleNamespace(
        get_barcodes=lambda array, **kwargs: scanner_class.get_barcodes(None, array, **kwargs)
    )
    cpu_start, wall_start = time.process_time(), time.perf_counter()
    barcodes = scanner_class.detect_barcodes(scanner, image)
    cpu, wall = time.process_time() - cpu_start, time.perf_counter() - wall_start
    payloads = sorted(
        dict.fromkeys(bytes(item.data) for item in barcodes if item.data), key=len, reverse=True
    )
    return (payloads[0] if payloads else None), cpu, wall


def compare(paths: list[Path], baseline, current=VideoWidget):
    rows = []
    for index, path in enumerate(paths):
        image = cv2.imread(str(path), cv2.IMREAD_COLOR)
        if image is None:
            raise ValueError(f"Unable to read image: {path}")
        rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
        order = (("baseline", baseline), ("current", current))
        row = {}
        for name, scanner in order if index % 2 == 0 else reversed(order):
            row[name] = measure(scanner, rgb)
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--ref", default="HEAD", help="Committed baseline; default HEAD")
    parser.add_argument("--opencv-threads", type=int, default=1)
    args = parser.parse_args()
    cv2.setNumThreads(args.opencv_threads)
    rows = compare(read_images(args.directory), scanner_from_ref(args.ref))
    print(f"Frames: {len(rows)}")
    for name in ("baseline", "current"):
        values = [row[name] for row in rows]
        print(
            f"{name}: {sum(value[0] is not None for value in values)} detected; "
            f"CPU {statistics.fmean(value[1] for value in values) * 1000:.2f} ms/frame; "
            f"wall {statistics.fmean(value[2] for value in values) * 1000:.2f} ms/frame"
        )
    print(f"Gained: {sum(row['baseline'][0] is None and row['current'][0] is not None for row in rows)}")
    print(f"Lost: {sum(row['baseline'][0] is not None and row['current'][0] is None for row in rows)}")
    print(
        "Changed selected payload: "
        f"{sum(row['baseline'][0] is not None and row['current'][0] is not None and row['baseline'][0] != row['current'][0] for row in rows)}"
    )


if __name__ == "__main__":
    main()
