import base64
import json
import subprocess
from io import BytesIO

import numpy as np
import segno
from PIL import Image
from unittest.mock import patch

from tools.benchmark_qr_corpus import benchmark, read_images, resize_to_width, strategy_scanner
from bitcoin_qr_tools.gui.video_widget import BarcodeData
from tools.validate_qr_benchmark import validate_payload


def test_corpus_benchmark_records_image_payload_and_cpu(tmp_path):
    payload = "bitcoin:example"
    buf = BytesIO()
    segno.make(payload, micro=False).save(buf, kind="png", scale=6, border=4)
    image_path = tmp_path / "frame.png"
    image_path.write_bytes(buf.getvalue())
    output = tmp_path / "results.json"
    benchmark(read_images(tmp_path), strategy_scanner("current", 3), "current", output, 3)
    report = json.loads(output.read_text())
    result = report["results"][0]
    assert report["images"] == report["detected"] == 1
    assert result["image"] == "frame.png"
    assert base64.b64decode(result["selected_base64"]) == payload.encode()
    assert result["cpu_seconds"] > 0
    assert result["wall_seconds"] > 0
    assert output.stat().st_mode & 0o777 == 0o600


def test_corpus_benchmark_without_a_local_main_branch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True)
    subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/benchmark-test"], check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Benchmark",
            "-c",
            "user.email=benchmark@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
        check=True,
    )
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    Image.new("RGB", (10, 10)).save("frame.png")
    benchmark(
        [tmp_path / "frame.png"],
        lambda _: [BarcodeData(b"payload", None)],
        "test",
        tmp_path / "results.json",
        1,
    )
    report = json.loads((tmp_path / "results.json").read_text())
    assert report["main_commit"] is None
    assert report["current_commit"] == head
    assert report["detected"] == 1


def test_simulated_camera_keeps_aspect_ratio_and_restores_original_size():
    for height, width, reduced_height in [(600, 800, 240), (480, 848, 181)]:
        frame = np.zeros((height, width, 3), dtype=np.uint8)
        assert resize_to_width(frame, 320).shape == (reduced_height, 320, 3)
        with patch("tools.benchmark_qr_corpus.VideoWidget.get_barcodes", return_value=[]) as scan:
            strategy_scanner("simulated_320_upscaled", 1)(frame)
        assert scan.call_args.args[1].shape == frame.shape


def test_zoom_and_half_size_benchmark_strategies():
    frame = np.arange(12 * 18 * 3, dtype=np.uint8).reshape(12, 18, 3)
    for strategy, expected in (
        ("zoom_1_5", frame[2:10, 3:15]),
        ("zoom_2", frame[3:9, 4:13]),
    ):
        with patch("tools.benchmark_qr_corpus.VideoWidget.get_barcodes", return_value=[]) as scan:
            strategy_scanner(strategy, 1)(frame)
        np.testing.assert_array_equal(scan.call_args.args[1], expected)

    with patch("tools.benchmark_qr_corpus.VideoWidget.detect_barcodes", return_value=[]) as scan:
        strategy_scanner("current_half_area", 1)(frame)
    assert scan.call_args.args[1].shape == (6, 9, 3)


def test_benchmark_preserves_longest_payload_tie_order(tmp_path):
    Image.new("RGB", (10, 10)).save(tmp_path / "frame.png")
    output = tmp_path / "results.json"
    benchmark(
        [tmp_path / "frame.png"],
        lambda _: [BarcodeData(b"zlong", None), BarcodeData(b"along", None)],
        "test",
        output,
        1,
    )
    result = json.loads(output.read_text())["results"][0]
    assert base64.b64decode(result["selected_base64"]) == b"zlong"


def test_validation_distinguishes_bitcoin_data_and_incomplete_ur():
    def encoded(value):
        return base64.b64encode(value.encode()).decode()

    assert validate_payload(encoded("a1b2c3d4"))["status"] == "validated"
    assert validate_payload(encoded("not bitcoin data"))["status"] == "unrecognized"
    fragment = "UR:BYTES/162-3/LPCSOEAXCSVTCYHKMSLGOLHDGRVOVLHLGRHDCEFLTBCXCFMUAEAEAEAECMAEBBBGSOVTSOGTTBSTCEZESTRFZMCMZEWDBKBSRORFHLAOFLDYFYAOCXHHLOTYTSVLAHNECMSWYLGTWMRHKPGLZERDLDYTDRCNKGKIASTAJKDMHKROOSTBBAOLCXKP"
    result = validate_payload(encoded(fragment))
    assert result["status"] == "validated"
    assert result["completeness"] == "incomplete_fragment"
    assert result["validation_scope"] == "fragment"
    assert result["collector"] == "URCollector"
    assert result["sequence_id"]
