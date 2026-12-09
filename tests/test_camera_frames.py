from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock

import cv2
import numpy as np
import segno
from PIL import Image

from bitcoin_qr_tools.cv2camera import CV2Camera
from bitcoin_qr_tools.gui.camera_permission import CameraPermissionStatus
from bitcoin_qr_tools.gui.camera_manager import CameraManager
from bitcoin_qr_tools.gui.video_widget import VideoWidget
from bitcoin_qr_tools.rtsp_camera import RTSPCamera
from bitcoin_qr_tools.screen_camera import ScreenCamera


def test_camera_frames_are_rgb_and_keep_orientation():
    bgr = np.array([[[1, 2, 3], [4, 5, 6]], [[7, 8, 9], [10, 11, 12]]], dtype=np.uint8)
    capture = Mock()
    capture.read.return_value = (True, bgr)
    camera = CV2Camera()
    camera._cam, camera._open = capture, True
    np.testing.assert_array_equal(camera.get_image(), bgr[:, :, ::-1])
    camera.stop()

    camera = RTSPCamera("rtsp://example")
    camera._cam, camera._open = capture, True
    np.testing.assert_array_equal(camera.get_image(), bgr[:, ::-1, ::-1])
    camera.stop()


def test_screen_capture_is_rgb(monkeypatch):
    bgra = np.array([[[1, 2, 3, 255], [4, 5, 6, 255]]], dtype=np.uint8)
    capture = Mock()
    capture.monitors = [None, "monitor"]
    capture.grab.return_value = bgra
    context = Mock()
    context.__enter__ = Mock(return_value=capture)
    context.__exit__ = Mock(return_value=False)
    monkeypatch.setattr("bitcoin_qr_tools.screen_camera.mss.mss", lambda: context)
    monkeypatch.setattr("bitcoin_qr_tools.screen_camera._is_wayland_session", lambda: False)
    camera = ScreenCamera()
    camera.start()
    np.testing.assert_array_equal(camera.get_image(), [[[3, 2, 1], [6, 5, 4]]])
    camera.stop()


def test_crop_uses_width_and_height_on_non_square_images():
    image = np.arange(10 * 20 * 3).reshape(10, 20, 3)
    np.testing.assert_array_equal(VideoWidget.crop(image, 0.1, 0.2, 0.2, 0.3), image[2:7, 2:16])


def test_zxing_qr_detection_and_overlay_coordinates():
    buf = BytesIO()
    segno.make("bitcoin:example", micro=False).save(buf, kind="png", scale=5, border=4)
    qr = np.asarray(Image.open(buf).convert("RGB"))
    frame = np.full((250, 400, 3), 255, dtype=np.uint8)
    h, w = qr.shape[:2]
    frame[30 : 30 + h, 170 : 170 + w] = qr
    scanner = SimpleNamespace()
    result = VideoWidget.get_barcodes(scanner, frame)
    assert len(result) == 1
    assert result[0].data == b"bitcoin:example"
    x, y, width, height = result[0].rect
    assert 170 <= x < 170 + w and 30 <= y < 30 + h
    VideoWidget._on_draw_surface(scanner, frame, result[0])
    np.testing.assert_array_equal(frame[y, x], [0, 255, 0])
    assert width > 0 and height > 0


def test_zxing_decodes_noncontiguous_frame():
    buf = BytesIO()
    segno.make("bitcoin:sliced", micro=False).save(buf, kind="png", scale=6, border=4)
    qr = np.asarray(Image.open(buf).convert("RGB"))
    height, width = qr.shape[:2]
    padded = np.zeros((height, width + 20, 3), dtype=np.uint8)
    padded[:, 10 : 10 + width] = qr
    frame = padded[:, 10 : 10 + width]
    assert not frame.flags.c_contiguous
    assert VideoWidget.get_barcodes(SimpleNamespace(), frame)[0].data == b"bitcoin:sliced"


def test_zxing_decodes_grayscale_qr_frame():
    buf = BytesIO()
    segno.make("bitcoin:grayscale", micro=False).save(buf, kind="png", scale=6, border=4)
    frame = np.asarray(Image.open(buf).convert("L"))
    assert VideoWidget.get_barcodes(SimpleNamespace(), frame)[0].data == b"bitcoin:grayscale"


def test_qt_camera_discovery_preserves_device_identity_and_reuses_open_camera(monkeypatch):
    monkeypatch.setattr("bitcoin_qr_tools.gui.camera_manager.sys.platform", "linux")
    monkeypatch.setattr(
        "bitcoin_qr_tools.gui.camera_manager.get_qt_camera_devices",
        lambda: [("Webcam", "/dev/video4"), ("Webcam", "/dev/video9")],
    )
    current = CV2Camera("/dev/video4")
    current.identifier = "/dev/video4"
    open_camera = Mock(side_effect=lambda source: CV2Camera(source))
    widget = SimpleNamespace(
        camera_permission_status=CameraPermissionStatus.AUTHORIZED,
        current_camera=current,
        get_cv2camera=open_camera,
    )
    devices = CameraManager.get_valid_cameras(widget)
    assert [(index, label, camera.identifier) for index, label, camera in devices] == [
        (0, "Webcam (1)", "/dev/video4"),
        (1, "Webcam (2)", "/dev/video9"),
    ]
    assert devices[0][2] is current
    open_camera.assert_called_once_with("/dev/video9")


def test_qt_camera_frame_conversion_handles_padded_rows():
    from PyQt6.QtGui import QColor, QImage
    from PyQt6.QtMultimedia import QVideoFrame
    from bitcoin_qr_tools.gui.qt_camera import QtCamera

    image = QImage(1, 2, QImage.Format.Format_RGB888)
    image.setPixelColor(0, 0, QColor(1, 2, 3))
    image.setPixelColor(0, 1, QColor(4, 5, 6))
    camera = QtCamera.__new__(QtCamera)
    camera._on_frame(QVideoFrame(image))
    np.testing.assert_array_equal(camera._frame, [[[1, 2, 3]], [[4, 5, 6]]])


def test_denied_camera_permission_skips_discovery(monkeypatch):
    discover = Mock()
    monkeypatch.setattr("bitcoin_qr_tools.gui.camera_manager.get_qt_camera_devices", discover)
    widget = SimpleNamespace(camera_permission_status=CameraPermissionStatus.DENIED)
    assert CameraManager.get_valid_cameras(widget) == []
    discover.assert_not_called()


def test_update_frame_detects_and_displays_qr_without_changing_frame_orientation():
    from collections import deque
    import time

    buf = BytesIO()
    segno.make("bitcoin:example", micro=False).save(buf, kind="png", scale=5, border=4)
    qr = np.asarray(Image.open(buf).convert("RGB"))
    frame = np.full((250, 400, 3), 255, dtype=np.uint8)
    h, w = qr.shape[:2]
    frame[30 : 30 + h, 170 : 170 + w] = qr

    class Scanner:
        crop = staticmethod(VideoWidget.crop)
        get_barcodes = VideoWidget.get_barcodes
        detect_barcodes = VideoWidget.detect_barcodes
        _on_draw_surface = VideoWidget._on_draw_surface
        _draw_scan_animation_frame = VideoWidget._draw_scan_animation_frame

    scanner = Scanner()
    scanner.camera_manager = SimpleNamespace(get_image=lambda: frame)
    scanner.frame_counter, scanner.last_display_fps = deque(maxlen=5000), time.time()
    scanner.zoom = 1
    scanner.post_process_checkbox = SimpleNamespace(isChecked=lambda: False)
    scanner.signal_raw_qr_data = SimpleNamespace(emit=Mock())
    scanner.showSurface = Mock()
    VideoWidget.update_frame(scanner)
    scanner.signal_raw_qr_data.emit.assert_called_once_with(b"bitcoin:example")
    rendered = scanner.showSurface.call_args.args[0]
    assert rendered.shape == frame.shape
    x, y, _, _ = scanner.last_selected_barcode.rect
    np.testing.assert_array_equal(rendered[y, x], [0, 255, 0])


def test_zxing_preserves_binary_qr_payload():
    payload = b"\x00\xff\x80binary"
    buf = BytesIO()
    segno.make(payload, micro=False, mode="byte").save(buf, kind="png", scale=6, border=4)
    frame = np.asarray(Image.open(buf).convert("RGB"))
    assert VideoWidget.get_barcodes(SimpleNamespace(), frame)[0].data == payload


def test_enhanced_detection_filters_micro_qr_subtypes(monkeypatch):
    import zxingcpp

    point = SimpleNamespace(x=1, y=1)
    position = SimpleNamespace(top_left=point, top_right=point, bottom_right=point, bottom_left=point)
    results = [
        SimpleNamespace(format=zxingcpp.BarcodeFormat.MicroQRCode, bytes=b"micro", position=position),
        SimpleNamespace(format=zxingcpp.BarcodeFormat.QRCode, bytes=b"standard", position=position),
    ]
    monkeypatch.setattr(zxingcpp, "read_barcodes", lambda *_args, **_kwargs: results)
    frame = np.zeros((10, 10, 3), dtype=np.uint8)
    assert [x.data for x in VideoWidget.get_barcodes(None, frame)] == [b"micro", b"standard"]
    assert [x.data for x in VideoWidget.get_barcodes(None, frame, only_standard_qr=True)] == [b"standard"]


def test_detection_runs_original_and_transformed_frames_in_thread_pool(monkeypatch):
    from bitcoin_qr_tools.gui.video_widget import (
        DETECTION_ADAPTIVE_FALLBACKS,
        DETECTION_MAX_WORKERS,
        DETECTION_VARIANTS,
    )

    frame = np.zeros((50, 50, 3), dtype=np.uint8)
    scanner = SimpleNamespace(get_barcodes=Mock(return_value=[]))
    executor = Mock(side_effect=lambda func, variants, max_workers: [func(variant) for variant in variants])
    monkeypatch.setattr("bitcoin_qr_tools.gui.video_widget.threaded_list", executor)

    assert VideoWidget.detect_barcodes(scanner, frame) == []
    assert executor.call_args.args[1] == DETECTION_VARIANTS
    assert executor.call_args.kwargs["max_workers"] == DETECTION_MAX_WORKERS
    assert scanner.get_barcodes.call_count == len(DETECTION_VARIANTS) + 2 + len(DETECTION_ADAPTIVE_FALLBACKS)
    np.testing.assert_array_equal(scanner.get_barcodes.call_args_list[0].args[0], frame)
    assert scanner.get_barcodes.call_args_list[len(DETECTION_VARIANTS)].args[0].shape == (100, 100)


def test_resized_detection_maps_overlay_and_retains_longer_results():
    import zxingcpp
    from bitcoin_qr_tools.gui.video_widget import BarcodeData

    frame = np.zeros((240, 424, 3), dtype=np.uint8)
    options_seen = []

    def get_barcodes(image, **options):
        options_seen.append(options)
        if image.shape[:2] == (480, 848):
            return [BarcodeData(b"longer payload", (101, 51, 201, 101))]
        if not options:
            return [BarcodeData(b"short", (1, 2, 3, 4))]
        return []

    results = VideoWidget.detect_barcodes(SimpleNamespace(get_barcodes=get_barcodes), frame)
    selected = max(results, key=lambda result: len(result.data))
    assert selected.data == b"longer payload"
    assert selected.rect == (50, 25, 101, 51)
    assert len(options_seen) == 3  # The fallback is skipped when an existing pass found data.
    assert {} in options_seen
    assert all(options.get("formats") == zxingcpp.BarcodeFormat.QRCode for options in options_seen if options)
    assert all(options.get("only_standard_qr") for options in options_seen if options)
    VideoWidget._on_draw_surface(None, frame, selected)
    np.testing.assert_array_equal(frame[25, 50], [0, 255, 0])


def test_sharpened_fallback_runs_only_after_no_detection_and_scales_overlay():
    from bitcoin_qr_tools.gui.video_widget import BarcodeData

    frame = np.zeros((60, 80, 3), dtype=np.uint8)
    frame[20:40, 30:50] = 100
    gray = cv2.cvtColor(frame, cv2.COLOR_RGB2GRAY)
    enlarged = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    calls = []

    def scan(image, **_options):
        calls.append(image)
        if image.shape == enlarged.shape and not np.array_equal(image, enlarged):
            return [BarcodeData(b"recovered", (21, 11, 41, 21))]
        return []

    results = VideoWidget.detect_barcodes(SimpleNamespace(get_barcodes=scan), frame)
    assert len(calls) == 4
    assert results[0].data == b"recovered"
    assert results[0].rect == (10, 5, 21, 11)


def test_adaptive_fallback_uses_original_gray_and_stops_on_detection(monkeypatch):
    from bitcoin_qr_tools.gui.video_widget import BarcodeData, DETECTION_ADAPTIVE_FALLBACKS

    rng = np.random.default_rng(42)
    frame = rng.integers(0, 256, (60, 80, 3), dtype=np.uint8)
    gray = cv2.cvtColor(frame, cv2.COLOR_RGB2GRAY)
    monkeypatch.setattr(
        "bitcoin_qr_tools.gui.video_widget.threaded_list",
        lambda func, variants, max_workers: [func(variant) for variant in variants],
    )
    for success_index in range(len(DETECTION_ADAPTIVE_FALLBACKS)):
        calls = []

        def scan(image, **options):
            calls.append((image, options))
            if len(calls) == 5 + success_index:
                return [BarcodeData(b"recovered", (10, 20, 30, 25))]
            return []

        results = VideoWidget.detect_barcodes(SimpleNamespace(get_barcodes=scan), frame)
        assert len(calls) == 5 + success_index
        assert results[0].data == b"recovered"
        assert results[0].rect == (10, 20, 30, 25)
        for index, (block_size, threshold_c) in enumerate(DETECTION_ADAPTIVE_FALLBACKS[: success_index + 1]):
            image, options = calls[4 + index]
            expected = cv2.adaptiveThreshold(
                gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, block_size, threshold_c
            )
            np.testing.assert_array_equal(image, expected)
            assert options["only_standard_qr"]


def test_red_crop_fallback_maps_detection_to_original_frame(monkeypatch):
    from bitcoin_qr_tools.gui.video_widget import BarcodeData

    rng = np.random.default_rng(43)
    frame = rng.integers(0, 256, (60, 80, 3), dtype=np.uint8)
    monkeypatch.setattr(
        "bitcoin_qr_tools.gui.video_widget.threaded_list",
        lambda func, variants, max_workers: [func(variant) for variant in variants],
    )
    calls = []

    def scan(image, **options):
        calls.append((image, options))
        return [BarcodeData(b"recovered", (11, 13, 10, 15))] if len(calls) == 7 else []

    results = VideoWidget.detect_barcodes(SimpleNamespace(get_barcodes=scan), frame)
    assert len(calls) == 7
    expected = cv2.adaptiveThreshold(
        frame[10:50, 13:66, 0], 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 15, 10
    )
    np.testing.assert_array_equal(calls[-1][0], expected)
    assert calls[-1][1]["only_standard_qr"]
    assert results[0].data == b"recovered"
    assert results[0].rect == (24, 23, 10, 15)


def test_transition_crop_locates_off_center_qr():
    from bitcoin_qr_tools.gui.video_widget import qr_transition_crop

    buf = BytesIO()
    segno.make("bitcoin:localized", micro=False).save(buf, kind="png", scale=3, border=4)
    qr = np.asarray(Image.open(BytesIO(buf.getvalue())).convert("L"))
    image = np.full((300, 500), 255, dtype=np.uint8)
    height, width = qr.shape
    image[170 : 170 + height, 320 : 320 + width] = qr
    left, top, right, bottom = qr_transition_crop(image)
    decoded = VideoWidget.get_barcodes(None, image[top:bottom, left:right])
    assert any(barcode.data == b"bitcoin:localized" for barcode in decoded)
    assert qr_transition_crop(np.full((50, 50), 255, dtype=np.uint8)) is None


def test_transition_crop_fallback_maps_bounds_and_stops(monkeypatch):
    from bitcoin_qr_tools.gui.video_widget import BarcodeData

    frame = np.random.default_rng(47).integers(0, 256, (180, 240, 3), dtype=np.uint8)
    monkeypatch.setattr(
        "bitcoin_qr_tools.gui.video_widget.threaded_list",
        lambda func, variants, max_workers: [func(variant) for variant in variants],
    )
    monkeypatch.setattr(
        "bitcoin_qr_tools.gui.video_widget.qr_transition_crop", lambda binary: (51, 33, 151, 133)
    )

    for success_call in (8, 9):
        calls = []

        def scan(image, **options):
            calls.append((image, options))
            return [BarcodeData(b"recovered", (21, 11, 41, 21))] if len(calls) == success_call else []

        result = VideoWidget.detect_barcodes(SimpleNamespace(get_barcodes=scan), frame)
        assert len(calls) == success_call
        assert result[0].rect == (61, 38, 21, 11)
        assert calls[-1][0].shape == (200, 200)
        assert calls[-1][1]["only_standard_qr"]
