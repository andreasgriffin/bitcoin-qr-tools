from datetime import datetime, timezone
from types import SimpleNamespace

import numpy as np
from PIL import Image

from capture_qr_images import save_frame


def test_save_frame_uses_timestamp_and_never_overwrites_on_collision(tmp_path):
    captured_at = datetime(2026, 12, 9, 12, 34, 56, 123456, tzinfo=timezone.utc)
    first_frame = np.array([[[255, 0, 1], [2, 3, 4]]], dtype=np.uint8)
    second_frame = np.array([[[0, 255, 6], [7, 8, 9]]], dtype=np.uint8)

    first = save_frame(first_frame, tmp_path / "captures", captured_at)
    second = save_frame(second_frame, tmp_path / "captures", captured_at)

    assert first.name == "20261209T123456.123456Z.png"
    assert second.name == "20261209T123456.123456Z_1.png"
    np.testing.assert_array_equal(np.asarray(Image.open(first)), first_frame)
    np.testing.assert_array_equal(np.asarray(Image.open(second)), second_frame)


def test_capture_window_samples_at_default_rate_and_drains_on_close(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    frames = [np.full((2, 3, 3), value, dtype=np.uint8) for value in (10, 15, 20, 20)]
    times = iter([0.0, 0.2, 0.5, 1.0])
    monkeypatch.setattr("capture_qr_images.time", SimpleNamespace(monotonic=lambda: next(times)))
    manager = Mock()
    manager.current_camera = None
    manager.get_image.side_effect = frames
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)

    window = CaptureWindow(tmp_path)
    window.timer.stop()
    window.toggle_recording()
    for _ in frames:
        window.update_frame()
    window.close()

    saved = list(tmp_path.glob("*.png"))
    assert len(saved) == 3
    assert sorted(int(np.asarray(Image.open(path))[0, 0, 0]) for path in saved) == [10, 20, 20]
    assert window.saved_frames == 3
    manager.close.assert_called_once()
    assert app is not None


def test_capture_stops_when_writer_cannot_keep_up(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    manager = Mock()
    manager.current_camera = None
    manager.get_image.return_value = np.zeros((2, 3, 3), dtype=np.uint8)
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)
    window = CaptureWindow(tmp_path)
    window.timer.stop()
    window.MAX_PENDING_FRAMES = 0
    window.toggle_recording()
    window.update_frame()
    assert not window.recording
    assert "could not keep up" in window.status.text()
    window.close()
    assert app is not None


def test_qt_source_samples_delivered_frames(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])

    class FakeQtCamera:
        def __init__(self):
            self._sink = Mock()

    monkeypatch.setattr("capture_qr_images.QtCamera", FakeQtCamera)
    manager = Mock()
    manager.current_camera = FakeQtCamera()
    manager.get_image.return_value = np.zeros((2, 3, 3), dtype=np.uint8)
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)
    window = CaptureWindow(tmp_path)
    window.timer.stop()
    window.update_frame()  # The timer does not poll event-driven sources.
    assert manager.get_image.call_count == 0
    window.toggle_recording()
    times = iter([0.0, 0.2, 0.5])
    monkeypatch.setattr("capture_qr_images.time", SimpleNamespace(monotonic=lambda: next(times)))
    window.on_source_frame(None)
    window.on_source_frame(None)
    window.on_source_frame(None)
    window.close()
    assert len(list(tmp_path.glob("*.png"))) == 2
    assert app is not None


def test_frame_rate_can_be_changed_while_recording(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    manager = Mock()
    manager.current_camera = None
    manager.get_image.return_value = np.zeros((2, 3, 3), dtype=np.uint8)
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)
    times = iter([0.0, 0.2, 0.21, 0.4, 0.42])
    monkeypatch.setattr("capture_qr_images.time", SimpleNamespace(monotonic=lambda: next(times)))
    window = CaptureWindow(tmp_path)
    window.timer.stop()
    assert window.fps.value() == 2.0
    window.toggle_recording()
    window.update_frame()  # Captured at 2 fps.
    window.update_frame()  # Too early for another frame.
    window.fps.setValue(5.0)
    window.update_frame()  # A rate change takes effect immediately.
    window.update_frame()  # Still before the next frame at 5 fps.
    window.update_frame()
    window.close()
    assert window.saved_frames == 3
    assert len(list(tmp_path.glob("*.png"))) == 3
    assert app is not None


def test_space_toggles_recording_indicator_and_capture(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest
    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    manager = Mock()
    manager.current_camera = None
    manager.get_image.return_value = np.zeros((2, 3, 3), dtype=np.uint8)
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)
    window = CaptureWindow(tmp_path)
    window.timer.stop()
    window.show()
    window.activateWindow()
    window.setFocus()
    app.processEvents()

    assert not window.recording
    assert window.indicator.text() == "STOPPED"
    window.update_frame()
    assert not window.pending
    window.record_button.setFocus()
    QTest.keyClick(window.record_button, Qt.Key.Key_Space)
    assert window.recording
    assert "RECORDING" in window.indicator.text()
    window.update_frame()
    window.fps.lineEdit().setFocus()
    QTest.keyClick(window.fps.lineEdit(), Qt.Key.Key_Space)
    assert not window.recording
    assert window.indicator.text() == "STOPPED"
    window.close()
    assert len(list(tmp_path.glob("*.png"))) == 1
