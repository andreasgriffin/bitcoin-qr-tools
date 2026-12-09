from types import SimpleNamespace
from unittest.mock import Mock, call

import cv2

from bitcoin_qr_tools.cv2camera import CV2Camera
from bitcoin_qr_tools.gui.camera_manager import CameraManager, detection_brightness
from bitcoin_qr_tools.gui.video_widget import VideoWidget


def test_scanner_uses_default_detection_brightness():
    camera = object()
    slider = Mock()
    manager = SimpleNamespace(get_brightness=lambda camera: (0, 255, 128))
    widget = SimpleNamespace(
        current_camera=camera,
        camera_manager=manager,
        brightness_slider=slider,
        preset_process_checkbox=SimpleNamespace(isChecked=lambda: False),
        on_preset_process_checkbox=Mock(),
    )
    VideoWidget._on_camera_changed(widget)
    slider.setMinimum.assert_called_once_with(0)
    slider.setMaximum.assert_called_once_with(255)
    slider.setValue.assert_called_once_with(51)


def test_capture_detection_brightness_writes_camera_hardware():
    capture = Mock()
    capture.get.return_value = 128
    camera = CV2Camera()
    camera._cam = capture
    manager = SimpleNamespace(
        get_brightness=lambda selected: CameraManager.get_brightness(None, selected),
        set_brightness=lambda value, camera: CameraManager.change_brightness(None, camera, value),
    )
    CameraManager.set_detection_brightness(manager, camera)
    assert call(cv2.CAP_PROP_BRIGHTNESS, 51) in capture.set.call_args_list
    assert detection_brightness(10, 110) == 30
