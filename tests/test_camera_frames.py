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
        _on_draw_surface = VideoWidget._on_draw_surface
        _draw_scan_animation_frame = VideoWidget._draw_scan_animation_frame

    scanner = Scanner()
    scanner.camera_manager = SimpleNamespace(get_image=lambda: frame)
    scanner.frame_counter, scanner.last_display_fps = deque(maxlen=5000), time.time()
    scanner.zoom = 1
    scanner.post_process_checkbox = SimpleNamespace(isChecked=lambda: False)
    scanner.detection_variants, scanner.max_workers = [None], 1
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


def test_detection_switch_configures_single_or_parallel_pass():
    from bitcoin_qr_tools.gui.video_widget import DEFAULT_DETECTION_VARIANTS, ENHANCED_DETECTION_VARIANTS

    class Scanner:
        set_detection_config = VideoWidget.set_detection_config
        set_enhanced_detection = VideoWidget.set_enhanced_detection

    scanner = Scanner()
    scanner.set_enhanced_detection(True)
    assert scanner.detection_variants == ENHANCED_DETECTION_VARIANTS
    assert scanner.max_workers == 3
    scanner.set_enhanced_detection(False)
    assert scanner.detection_variants == DEFAULT_DETECTION_VARIANTS == [None]


def test_single_pass_skips_thread_pool(monkeypatch):
    from collections import deque
    import time

    monkeypatch.setattr("bitcoin_qr_tools.gui.video_widget.threaded_list", Mock(side_effect=AssertionError))
    scanner = SimpleNamespace(
        frame_counter=deque(maxlen=5000),
        last_display_fps=time.time(),
        zoom=1,
        camera_manager=SimpleNamespace(get_image=lambda: np.zeros((20, 30, 3), dtype=np.uint8)),
        crop=VideoWidget.crop,
        post_process_checkbox=SimpleNamespace(isChecked=lambda: False),
        get_barcodes=Mock(return_value=[]),
        detection_variants=[None],
        max_workers=None,
        _draw_scan_animation_frame=Mock(),
        showSurface=Mock(),
    )
    VideoWidget.update_frame(scanner)
    scanner.get_barcodes.assert_called_once()
