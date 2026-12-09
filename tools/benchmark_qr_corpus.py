"""Benchmark QR decoders on a directory of images, including per-frame CPU time.

The main strategy loads the scanner implementation from the local main branch.
The pyzbar dependency must be installed separately or supplied via --pyzbar-path.
Results contain decoded payloads and should be treated as sensitive.
"""

import argparse
import base64
import json
import os
import statistics
import subprocess
import sys
import time
import types
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import cv2
import numpy as np
import zxingcpp

from bitcoin_qr_tools.gui.video_widget import (
    DETECTION_MAX_WORKERS,
    BarcodeData,
    VideoWidget,
    preprocess_for_qr_detection,
    threaded_list,
)


def read_images(directory: Path) -> list[Path]:
    paths = sorted(path for path in directory.iterdir() if path.suffix.lower() in {".png", ".jpg", ".jpeg"})
    if not paths:
        raise ValueError(f"No images found in {directory}")
    return paths


def main_branch_scanner(pyzbar_path: Path | None):
    if pyzbar_path:
        sys.path.append(str(pyzbar_path.resolve()))
    from pyzbar import pyzbar

    source = subprocess.check_output(["git", "show", "main:bitcoin_qr_tools/gui/video_widget.py"], text=True)
    module = types.ModuleType("bitcoin_qr_tools.gui.video_widget_main")
    module.__package__ = "bitcoin_qr_tools.gui"
    exec(compile(source, "main:bitcoin_qr_tools/gui/video_widget.py", "exec"), module.__dict__)
    scanner = SimpleNamespace(pyzbar=pyzbar, cv2=None)

    def scan(array: np.ndarray) -> list[BarcodeData]:
        def transform_and_detect(values):
            if values is None:
                return module.VideoWidget.get_barcodes(scanner, array)
            kernel, threshold = values
            try:
                transformed = module.preprocess_for_qr_detection(
                    array.copy(), gauss_kernel_size=kernel, threshold_blockSize=threshold
                )
                return module.VideoWidget.get_barcodes(scanner, transformed)
            except Exception:
                return []

        results = module.threaded_list(
            transform_and_detect,
            module.DEFAULT_DETECTION_VARIANTS,
            max_workers=module.DEFAULT_DETECTION_MAX_WORKERS,
        )
        return sum(results, [])

    scan.workers = module.DEFAULT_DETECTION_MAX_WORKERS
    return scan


def zxing_scan(array: np.ndarray, *, only_standard_qr: bool = False, **options) -> list[BarcodeData]:
    array = np.ascontiguousarray(array)
    h, w = array.shape[:2]
    image = zxingcpp.ImageView(array, w, h, zxingcpp.ImageFormat.RGB)
    return [
        BarcodeData(result.bytes, None)
        for result in zxingcpp.read_barcodes(image, **options)
        if not only_standard_qr or result.format == zxingcpp.BarcodeFormat.QRCode
    ]


def strategy_scanner(strategy: str, workers: int):
    scanner = SimpleNamespace(
        get_barcodes=lambda image, **options: VideoWidget.get_barcodes(None, image, **options)
    )
    if strategy == "current":
        return lambda image: VideoWidget.detect_barcodes(scanner, image)
    if strategy == "raw":
        return scanner.get_barcodes
    if strategy in {"adaptive_15_10", "adaptive_31_10"}:
        _, block_size, threshold_c = strategy.split("_")

        def scan_adaptive(image):
            gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
            thresholded = cv2.adaptiveThreshold(
                gray,
                255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                cv2.THRESH_BINARY,
                int(block_size),
                int(threshold_c),
            )
            return scanner.get_barcodes(
                thresholded, formats=zxingcpp.BarcodeFormat.QRCode, only_standard_qr=True
            )

        return scan_adaptive
    if strategy in {
        "half_area",
        "zoom_1_5",
        "zoom_2",
        "current_half_area",
        "current_zoom_1_5",
        "current_zoom_2",
    }:
        use_current = strategy.startswith("current_")
        transform = strategy.removeprefix("current_")

        def scan_transformed(image):
            if transform == "half_area":
                image = cv2.resize(image, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA)
            else:
                fraction = 2 / 3 if transform == "zoom_1_5" else 0.5
                height, width = image.shape[:2]
                crop_height, crop_width = round(height * fraction), round(width * fraction)
                top, left = (height - crop_height) // 2, (width - crop_width) // 2
                image = image[top : top + crop_height, left : left + crop_width]
            return VideoWidget.detect_barcodes(scanner, image) if use_current else scanner.get_barcodes(image)

        return scan_transformed
    if strategy == "simulated_320":
        return lambda image: scanner.get_barcodes(resize_to_width(image, 320))
    if strategy == "simulated_320_upscaled":

        def scan_upscaled(image):
            height, width = image.shape[:2]
            reduced = resize_to_width(image, 320)
            return scanner.get_barcodes(cv2.resize(reduced, (width, height), interpolation=cv2.INTER_CUBIC))

        return scan_upscaled
    if strategy == "raw_global":
        return lambda image: zxing_scan(image, binarizer=zxingcpp.Binarizer.GlobalHistogram)
    if strategy == "raw_fixed":
        return lambda image: zxing_scan(image, binarizer=zxingcpp.Binarizer.FixedThreshold)
    if strategy == "raw_denoise":
        return lambda image: zxing_scan(image, try_denoise=True)
    if strategy in {"gray_resize2", "sharp3_gray_resize2"}:

        def scan_gray(image):
            gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
            if strategy == "sharp3_gray_resize2":
                gray = cv2.addWeighted(gray, 4, cv2.GaussianBlur(gray, (0, 0), 1), -3, 0)
            enlarged = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            return VideoWidget.get_barcodes(
                None, enlarged, formats=zxingcpp.BarcodeFormat.QRCode, only_standard_qr=True
            )

        return scan_gray
    if strategy == "sharp3_resize2":

        def scan_sharp(image):
            blurred = cv2.GaussianBlur(image, (0, 0), 1)
            sharpened = cv2.addWeighted(image, 4, blurred, -3, 0)
            enlarged = cv2.resize(sharpened, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            return zxing_scan(enlarged, formats=zxingcpp.BarcodeFormat.QRCode, only_standard_qr=True)

        return scan_sharp
    if strategy == "clahe2_resize3":

        def scan_clahe(image):
            gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
            enhanced = cv2.createCLAHE(clipLimit=2, tileGridSize=(8, 8)).apply(gray)
            enlarged = cv2.resize(enhanced, None, fx=3, fy=3, interpolation=cv2.INTER_CUBIC)
            return [
                BarcodeData(result.bytes, None)
                for result in zxingcpp.read_barcodes(enlarged, formats=zxingcpp.BarcodeFormat.QRCode)
                if result.format == zxingcpp.BarcodeFormat.QRCode
            ]

        return scan_clahe
    if strategy in {
        "qr_raw",
        "qr_two",
        "qr_three",
        "qr_global",
        "qr_two_nodownscale",
        "qr_resize",
        "qr_resize_three",
        "qr_resize_full",
        "mixed_resize_three",
    }:

        def scan_qr(image):
            variants = {
                "qr_raw": [None],
                "qr_two": [None, (5, 11)],
                "qr_three": [None, (5, 11), (5, 21)],
                "qr_global": [None, "global", (5, 11)],
                "qr_two_nodownscale": [None, (5, 11)],
                "qr_resize": [None, "global", "resize", (5, 11), (5, 21)],
                "qr_resize_three": [None, "global", "resize", (5, 11), (5, 21), (3, 11)],
                "qr_resize_full": [
                    None,
                    "global",
                    "resize",
                    (5, 11),
                    (5, 21),
                    (3, 11),
                    (11, 35),
                    (9, 31),
                    (7, 21),
                ],
                "mixed_resize_three": [None, "global", "resize", (5, 11), (5, 21), (3, 11)],
            }[strategy]

            def detect(variant):
                options = {"formats": zxingcpp.BarcodeFormat.QRCode}
                if strategy == "mixed_resize_three":
                    if variant is None:
                        options = {}
                    else:
                        options["only_standard_qr"] = True
                if strategy == "qr_two_nodownscale":
                    options["try_downscale"] = False
                if variant == "global":
                    options["binarizer"] = zxingcpp.Binarizer.GlobalHistogram
                elif variant == "resize":
                    image_resized = cv2.resize(image, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
                    return zxing_scan(image_resized, **options)
                elif variant is not None:
                    kernel, threshold = variant
                    return zxing_scan(
                        preprocess_for_qr_detection(
                            image, gauss_kernel_size=kernel, threshold_blockSize=threshold
                        ),
                        **options,
                    )
                return zxing_scan(image, **options)

            return sum(threaded_list(detect, variants, max_workers=workers), [])

        return scan_qr

    def scan(array: np.ndarray) -> list[BarcodeData]:
        # Try the original first; only spend CPU on fallback transformations
        # when the first scan finds no data.
        raw = scanner.get_barcodes(array)
        if any(result.data for result in raw):
            return raw
        if strategy.startswith("global_"):
            global_result = zxing_scan(array, binarizer=zxingcpp.Binarizer.GlobalHistogram)
            if any(result.data for result in global_result):
                return global_result
        if strategy in {"global_good_resizefirst", "global_two_resizefirst", "global_good_resize_clahe"}:
            enlarged = cv2.resize(array, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            enlarged_results = scanner.get_barcodes(enlarged)
            if any(result.data for result in enlarged_results):
                return enlarged_results
        if strategy == "global_good_resize_clahe":
            gray = cv2.cvtColor(array, cv2.COLOR_RGB2GRAY)
            enhanced = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)
            clahe_results = scanner.get_barcodes(cv2.cvtColor(enhanced, cv2.COLOR_GRAY2RGB))
            if any(result.data for result in clahe_results):
                return clahe_results
        if strategy == "fallback_resize2":
            enlarged = cv2.resize(array, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            return scanner.get_barcodes(enlarged)
        if strategy == "fallback_resize15":
            enlarged = cv2.resize(array, None, fx=1.5, fy=1.5, interpolation=cv2.INTER_CUBIC)
            return scanner.get_barcodes(enlarged)
        if strategy == "fallback_clahe":
            gray = cv2.cvtColor(array, cv2.COLOR_RGB2GRAY)
            enhanced = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)
            return scanner.get_barcodes(cv2.cvtColor(enhanced, cv2.COLOR_GRAY2RGB))
        if strategy == "fallback_sharp":
            blur = cv2.GaussianBlur(array, (0, 0), 1)
            return scanner.get_barcodes(cv2.addWeighted(array, 2, blur, -1, 0))
        if strategy == "fallback_global":
            return zxing_scan(array, binarizer=zxingcpp.Binarizer.GlobalHistogram)
        if strategy == "fallback_fixed":
            return zxing_scan(array, binarizer=zxingcpp.Binarizer.FixedThreshold)
        if strategy == "fallback_denoise":
            return zxing_scan(array, try_denoise=True)

        def transform_and_detect(values):
            kernel, threshold = values
            transformed = preprocess_for_qr_detection(
                array.copy(), gauss_kernel_size=kernel, threshold_blockSize=threshold
            )
            return scanner.get_barcodes(transformed)

        if strategy.startswith("single_"):
            kernel, threshold = (int(value) for value in strategy[7:].split("x"))
            variants = [(kernel, threshold)]
        elif strategy in {"global_good", "global_good_resizefirst", "global_good_resize_clahe"}:
            variants = [(3, 11), (5, 11), (5, 21)]
        elif strategy == "global_two_resizefirst":
            variants = [(3, 11), (5, 11)]
        elif strategy == "global_three":
            variants = [(5, 11), (5, 21), (11, 35)]
        elif strategy == "global_four":
            variants = [(5, 11), (5, 21), (3, 11), (11, 35)]
        elif strategy == "global_five":
            variants = [(5, 11), (5, 21), (3, 11), (11, 35), (7, 21)]
        elif strategy == "global_six":
            variants = [(5, 11), (5, 21), (3, 11), (9, 31), (11, 35), (7, 21)]
        elif strategy == "fallback_one":
            variants = [(5, 11)]
        elif strategy == "fallback_three":
            variants = [(5, 11), (5, 21), (11, 35)]
        elif strategy == "fallback_full":
            variants = [(5, 11), (5, 21), (3, 11), (9, 31), (11, 35), (7, 21)]
        else:
            raise ValueError(f"Unknown strategy: {strategy}")
        return sum(threaded_list(transform_and_detect, variants, max_workers=workers), [])

    return scan


def resize_to_width(image: np.ndarray, width: int) -> np.ndarray:
    height, original_width = image.shape[:2]
    return cv2.resize(
        image, (width, max(1, round(height * width / original_width))), interpolation=cv2.INTER_AREA
    )


def git_commit(ref: str) -> str | None:
    """Return a local commit ID when available, including in shallow checkouts."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def benchmark(paths: list[Path], scanner, strategy: str, output: Path, workers: int) -> None:
    results = []
    start = time.perf_counter()
    for index, path in enumerate(paths, 1):
        image = cv2.imread(str(path), cv2.IMREAD_COLOR)
        if image is None:
            results.append({"image": path.name, "error": "Unable to read image", "detected": False})
            continue
        rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
        cpu_start, wall_start = time.process_time(), time.perf_counter()
        try:
            decoded = scanner(rgb)
            # Match the scanner's stable longest-payload selection, including ties.
            candidates = sorted(
                dict.fromkeys(bytes(item.data) for item in decoded if item.data), key=len, reverse=True
            )
            error = None
        except Exception as exc:
            candidates, error = [], f"{type(exc).__name__}: {exc}"
        wall = time.perf_counter() - wall_start
        cpu = time.process_time() - cpu_start
        results.append(
            {
                "image": path.name,
                "detected": bool(candidates),
                "selected_base64": base64.b64encode(candidates[0]).decode("ascii") if candidates else None,
                "candidates_base64": [base64.b64encode(value).decode("ascii") for value in candidates],
                "cpu_seconds": cpu,
                "wall_seconds": wall,
                "error": error,
            }
        )
        if index % 50 == 0 or index == len(paths):
            print(f"{strategy}: {index}/{len(paths)} in {time.perf_counter() - start:.1f}s", flush=True)
    successful = sum(item["detected"] for item in results)
    errors = sum(bool(item.get("error")) for item in results)
    cpu_values = [item["cpu_seconds"] for item in results if "cpu_seconds" in item]
    wall_values = [item["wall_seconds"] for item in results if "wall_seconds" in item]
    report = {
        "strategy": strategy,
        "workers": getattr(scanner, "workers", DETECTION_MAX_WORKERS if strategy == "current" else workers),
        "source_directory": str(paths[0].parent.resolve()),
        "run_utc": datetime.now(UTC).isoformat(),
        "main_commit": git_commit("main"),
        "current_commit": git_commit("HEAD"),
        "opencv_version": cv2.__version__,
        "opencv_threads": cv2.getNumThreads(),
        "python_version": sys.version,
        "images": len(results),
        "detected": successful,
        "detection_rate": successful / len(results),
        "errors": errors,
        "cpu_seconds_total": sum(cpu_values),
        "cpu_seconds_mean": statistics.fmean(cpu_values) if cpu_values else None,
        "wall_seconds_total": sum(wall_values),
        "wall_seconds_mean": statistics.fmean(wall_values) if wall_values else None,
        "elapsed_seconds_total": time.perf_counter() - start,
        "results": results,
    }
    # Decoded QR contents can be sensitive; do not expose them to other users.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    print(
        f"{strategy}: {successful}/{len(results)} detected; CPU {sum(cpu_values):.2f}s; "
        f"wall {sum(wall_values):.2f}s; errors {errors}; results {output}",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pyzbar-path", type=Path)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--opencv-threads", type=int)
    parser.add_argument(
        "--strategy",
        required=True,
        choices=[
            "main",
            "current",
            "raw",
            "adaptive_15_10",
            "adaptive_31_10",
            "half_area",
            "zoom_1_5",
            "zoom_2",
            "current_half_area",
            "current_zoom_1_5",
            "current_zoom_2",
            "simulated_320",
            "simulated_320_upscaled",
            "raw_global",
            "raw_fixed",
            "raw_denoise",
            "gray_resize2",
            "sharp3_gray_resize2",
            "sharp3_resize2",
            "clahe2_resize3",
            "fallback_one",
            "fallback_three",
            "fallback_full",
            "fallback_global",
            "fallback_fixed",
            "fallback_denoise",
            "fallback_resize2",
            "fallback_resize15",
            "fallback_clahe",
            "fallback_sharp",
            "single_5x11",
            "single_5x21",
            "single_3x11",
            "single_9x31",
            "single_11x35",
            "single_7x21",
            "global_three",
            "global_four",
            "global_five",
            "global_six",
            "global_good",
            "global_good_resizefirst",
            "global_good_resize_clahe",
            "global_two_resizefirst",
            "qr_raw",
            "qr_two",
            "qr_three",
            "qr_global",
            "qr_two_nodownscale",
            "qr_resize",
            "qr_resize_three",
            "qr_resize_full",
            "mixed_resize_three",
        ],
    )
    args = parser.parse_args()
    if args.opencv_threads is not None:
        cv2.setNumThreads(args.opencv_threads)
    paths = read_images(args.directory)
    if args.limit:
        paths = paths[: args.limit]
    if args.strategy == "main":
        scanner = main_branch_scanner(args.pyzbar_path)
    else:
        scanner = strategy_scanner(args.strategy, args.workers)
    benchmark(paths, scanner, args.strategy, args.output, args.workers)


if __name__ == "__main__":
    main()
