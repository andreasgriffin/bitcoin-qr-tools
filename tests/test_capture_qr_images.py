from uuid import UUID

import numpy as np
from PIL import Image

from capture_qr_images import save_frame


def test_save_frame_preserves_rgb_and_never_overwrites_on_collision(tmp_path, monkeypatch):
    names = iter([UUID(int=1), UUID(int=1), UUID(int=2)])
    monkeypatch.setattr("capture_qr_images.uuid4", lambda: next(names))
    first_frame = np.array([[[255, 0, 1], [2, 3, 4]]], dtype=np.uint8)
    second_frame = np.array([[[0, 255, 6], [7, 8, 9]]], dtype=np.uint8)

    first = save_frame(first_frame, tmp_path / "captures")
    second = save_frame(second_frame, tmp_path / "captures")

    assert first != second
    np.testing.assert_array_equal(np.asarray(Image.open(first)), first_frame)
    np.testing.assert_array_equal(np.asarray(Image.open(second)), second_frame)


def test_capture_window_records_every_frame_and_drains_on_close(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from PyQt6.QtWidgets import QApplication

    from capture_qr_images import CaptureWindow

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    frames = [np.full((2, 3, 3), value, dtype=np.uint8) for value in (10, 20, 20)]
    manager = Mock()
    manager.current_camera = None
    manager.get_image.side_effect = frames
    monkeypatch.setattr("capture_qr_images.CameraManager", lambda selector, parent: manager)

    window = CaptureWindow(tmp_path)
    window.timer.stop()
    for _ in frames:
        window.update_frame()
    window.close()

    saved = list(tmp_path.glob("*.png"))
    assert len(saved) == len(frames)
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
    window.update_frame()
    assert not window.recording
    assert "could not keep up" in window.status.text()
    window.close()
    assert app is not None


def test_qt_source_saves_each_delivered_frame_once(tmp_path, monkeypatch):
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
    window.on_source_frame(None)
    window.on_source_frame(None)
    window.close()
    assert len(list(tmp_path.glob("*.png"))) == 2
    assert app is not None
