from bitcoin_qr_tools.gui.camera_manager import (
    SCREEN_CAMERA_KEY,
    choose_camera_key_after_refresh,
    device_camera_key,
    device_identifier,
    rtsp_camera_key,
    should_retry_empty_camera_refresh,
)


def test_choose_camera_key_after_refresh_switches_to_new_device_when_requested():
    assert choose_camera_key_after_refresh(
        current_key=SCREEN_CAMERA_KEY,
        previous_device_keys=[device_camera_key(0)],
        refreshed_device_keys=[device_camera_key(0), device_camera_key(1)],
        preserved_custom_keys=[SCREEN_CAMERA_KEY],
        auto_switch_new=True,
    ) == device_camera_key(1)


def test_choose_camera_key_after_refresh_preserves_current_device_without_new_camera():
    assert choose_camera_key_after_refresh(
        current_key=device_camera_key(0),
        previous_device_keys=[device_camera_key(0)],
        refreshed_device_keys=[device_camera_key(0)],
        preserved_custom_keys=[SCREEN_CAMERA_KEY],
        auto_switch_new=True,
    ) == device_camera_key(0)


def test_choose_camera_key_after_refresh_falls_back_to_remaining_device():
    assert choose_camera_key_after_refresh(
        current_key=device_camera_key(1),
        previous_device_keys=[device_camera_key(0), device_camera_key(1)],
        refreshed_device_keys=[device_camera_key(0)],
        preserved_custom_keys=[SCREEN_CAMERA_KEY],
        auto_switch_new=False,
    ) == device_camera_key(0)


def test_choose_camera_key_after_refresh_prefers_rtsp_before_screen_when_no_devices_remain():
    assert choose_camera_key_after_refresh(
        current_key=device_camera_key(0),
        previous_device_keys=[device_camera_key(0)],
        refreshed_device_keys=[],
        preserved_custom_keys=[SCREEN_CAMERA_KEY, rtsp_camera_key("rtsp://example.local/cam")],
        auto_switch_new=False,
    ) == rtsp_camera_key("rtsp://example.local/cam")


def test_choose_camera_key_after_refresh_defaults_to_first_camera_on_startup():
    assert choose_camera_key_after_refresh(
        current_key=None,
        previous_device_keys=[],
        refreshed_device_keys=[device_camera_key("/dev/video0"), device_camera_key("/dev/video2")],
        preserved_custom_keys=[],
        auto_switch_new=False,
    ) == device_camera_key("/dev/video0")


def test_device_identifier_prefers_camera_name_when_available():
    assert device_identifier("/dev/video2", 1) == "/dev/video2"
    assert device_identifier("", 1) == 1


def test_should_retry_empty_camera_refresh_when_previous_devices_exist():
    assert should_retry_empty_camera_refresh(
        previous_device_keys=[device_camera_key("/dev/video0")],
        refreshed_device_keys=[],
        retries_remaining=2,
    )
    assert not should_retry_empty_camera_refresh(
        previous_device_keys=[],
        refreshed_device_keys=[],
        retries_remaining=2,
    )


def make_video_widget(monkeypatch):
    from PyQt6.QtWidgets import QApplication
    from bitcoin_qr_tools.gui.camera_permission import CameraPermissionStatus
    from bitcoin_qr_tools.gui.video_widget import VideoWidget
    from bitcoin_qr_tools.gui.camera_manager import CameraManager
    from bitcoin_qr_tools.screen_camera import ScreenCamera

    app = QApplication.instance() or QApplication(['pytest', '-platform', 'offscreen'])
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.ensure_camera_permission',
                        lambda: CameraPermissionStatus.AUTHORIZED)
    monkeypatch.setattr(CameraManager, 'get_valid_cameras', lambda self: [])
    monkeypatch.setattr(CameraManager, '_connect_camera_hotplug_notifications', lambda self: None)
    monkeypatch.setattr('bitcoin_qr_tools.gui.video_widget.signal.signal', lambda *args: None)
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.time.sleep', lambda *args: None)
    monkeypatch.setattr(ScreenCamera, 'start', lambda self: None)
    widget = VideoWidget()
    widget.timer.stop()
    return app, widget


def test_unplug_selected_camera_with_failed_controls_switches_to_remaining_camera(monkeypatch):
    from bitcoin_qr_tools.cv2camera import CV2Camera

    class Capture:
        def __init__(self, disconnected=False):
            self.disconnected = disconnected

        def get(self, prop):
            if self.disconnected:
                raise OSError('device removed')
            return 100

        def set(self, prop, value):
            if self.disconnected:
                raise OSError('device removed')

        def release(self):
            if self.disconnected:
                raise OSError('device removed')

    class Camera(CV2Camera):
        def __init__(self, identifier):
            super().__init__(identifier)
            self.identifier = identifier
            self.starts = 0

        def start(self):
            self.starts += 1
            self._cam = Capture()
            self._open = True

    import gc
    import weakref

    app, widget = make_video_widget(monkeypatch)
    screen = weakref.ref(widget.current_camera)
    remaining, removed = Camera('/dev/video0'), Camera('/dev/video2')
    widget.camera_manager._add_camera_item('Built-in', remaining, device_camera_key(remaining.identifier))
    widget.camera_manager._add_camera_item('USB', removed, device_camera_key(removed.identifier))
    widget.combo_cameras.setCurrentIndex(widget.combo_cameras.count() - 1)
    assert widget.current_camera is removed
    gc.collect()
    assert screen() is not None
    removed._cam.disconnected = True
    widget.camera_manager.get_valid_cameras = lambda: [(0, 'Built-in', remaining)]

    assert widget.camera_manager.refresh_camera_list(auto_switch_new=True)
    assert widget.current_camera is remaining
    assert widget.camera_manager._current_camera_key() == device_camera_key('/dev/video0')
    assert remaining.starts == 1
    assert removed._cam is None
    assert widget.camera_manager._camera_for_index(widget.camera_manager._index_for_camera_key(SCREEN_CAMERA_KEY)) is screen()
    widget.close()


def test_camera_removed_between_discovery_and_start_falls_back(monkeypatch):
    from bitcoin_qr_tools.cv2camera import CV2Camera
    from bitcoin_qr_tools.screen_camera import ScreenCamera

    class MissingCamera(CV2Camera):
        def start(self):
            raise ValueError('Could not open camera')

    app, widget = make_video_widget(monkeypatch)
    missing = MissingCamera('/dev/video2')
    widget.camera_manager._add_camera_item('USB', missing, device_camera_key('/dev/video2'))
    widget.combo_cameras.setCurrentIndex(widget.combo_cameras.count() - 1)
    assert isinstance(widget.current_camera, ScreenCamera)
    assert widget.camera_manager._current_camera_key() == SCREEN_CAMERA_KEY
    widget.close()


def test_qt_camera_is_not_kept_when_device_list_becomes_empty(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from bitcoin_qr_tools.cv2camera import CV2Camera
    from bitcoin_qr_tools.gui.camera_permission import CameraPermissionStatus
    from bitcoin_qr_tools.gui.camera_manager import CameraManager

    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.get_qt_camera_devices', lambda: [])
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.sys.platform', 'linux')
    camera = CV2Camera(0)
    camera.identifier = 0
    camera._discovered_by_qt = True
    get_cv2camera = Mock(return_value=None)
    widget = SimpleNamespace(camera_permission_status=CameraPermissionStatus.AUTHORIZED,
                             current_camera=camera, get_cv2camera=get_cv2camera)
    assert CameraManager.get_valid_cameras(widget) == []
    get_cv2camera.assert_called_once_with(0)


def test_macos_discovery_uses_qt_device_identity_after_reordering(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from bitcoin_qr_tools.gui.camera_permission import CameraPermissionStatus
    from bitcoin_qr_tools.gui.camera_manager import CameraManager

    class Device:
        def __init__(self, identifier, name):
            self.identifier, self.name = identifier, name
        def id(self):
            return self.identifier.encode()
        def description(self):
            return self.name

    class Camera:
        def __init__(self, device, identifier):
            self.device, self.identifier = device, identifier
            self._capture_failed = False

    builtin, usb = Device('builtin-id', 'Built-in'), Device('usb-id', 'USB')
    devices = [builtin, usb]
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.sys.platform', 'darwin')
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.QMediaDevices.videoInputs', lambda: devices)
    monkeypatch.setattr('bitcoin_qr_tools.gui.camera_manager.QtCamera', Camera)
    manager = SimpleNamespace(camera_permission_status=CameraPermissionStatus.AUTHORIZED,
                              current_camera=None, get_cv2camera=Mock())
    first = CameraManager.get_valid_cameras(manager)
    manager.current_camera = first[0][2]
    devices[:] = [usb, builtin]
    refreshed = CameraManager.get_valid_cameras(manager)
    assert [(name, camera.device, camera.identifier) for _, name, camera in refreshed] == [
        ('USB', usb, 'usb-id'), ('Built-in', builtin, 'builtin-id'),
    ]
    assert refreshed[1][2] is manager.current_camera
    manager.get_cv2camera.assert_not_called()


def test_unplug_last_camera_falls_back_to_screen_after_retry(monkeypatch):
    from bitcoin_qr_tools.cv2camera import CV2Camera
    from bitcoin_qr_tools.screen_camera import ScreenCamera

    class Camera(CV2Camera):
        def start(self):
            self._open = True

    app, widget = make_video_widget(monkeypatch)
    camera = Camera('/dev/video2')
    camera.identifier = '/dev/video2'
    widget.camera_manager._add_camera_item('USB', camera, device_camera_key(camera.identifier))
    widget.combo_cameras.setCurrentIndex(widget.combo_cameras.count() - 1)
    widget.camera_manager.get_valid_cameras = lambda: []
    widget.camera_manager._camera_refresh_retries_remaining = 1
    assert not widget.camera_manager.refresh_camera_list(auto_switch_new=True)
    widget.camera_manager._camera_refresh_retries_remaining = 0
    assert widget.camera_manager.refresh_camera_list(auto_switch_new=True)
    assert isinstance(widget.current_camera, ScreenCamera)
    assert widget.camera_manager._current_camera_key() == SCREEN_CAMERA_KEY
    widget.close()


def test_failed_camera_frame_schedules_only_one_refresh_until_frame_recovers():
    from types import SimpleNamespace
    from unittest.mock import Mock

    import numpy as np

    from bitcoin_qr_tools.cv2camera import CV2Camera
    from bitcoin_qr_tools.gui.camera_manager import CameraManager

    capture = Mock()
    capture.read.return_value = (False, None)
    camera = CV2Camera()
    camera._cam, camera._open = capture, True
    timer = SimpleNamespace(isActive=lambda: False)
    manager = SimpleNamespace(current_camera=camera, camera_refresh_timer=timer,
                              schedule_camera_refresh=Mock())
    assert CameraManager.get_image(manager) is None
    assert CameraManager.get_image(manager) is None
    manager.schedule_camera_refresh.assert_called_once()
    capture.read.return_value = (True, np.zeros((2, 3, 3), dtype=np.uint8))
    assert CameraManager.get_image(manager).shape == (2, 3, 3)
    capture.read.return_value = (False, None)
    assert CameraManager.get_image(manager) is None
    assert manager.schedule_camera_refresh.call_count == 2
    camera.stop()


def test_screen_capture_errors_reach_widget_only_for_active_source(monkeypatch):
    from bitcoin_qr_tools.cv2camera import CV2Camera

    class Camera(CV2Camera):
        def start(self):
            self._open = True

    app, widget = make_video_widget(monkeypatch)
    screen = widget.current_camera
    screen.capture_error.emit('Screen capture denied')
    assert widget.label_image.text() == 'Screen capture denied'
    camera = Camera('/dev/video2')
    widget.camera_manager._add_camera_item('USB', camera, device_camera_key('/dev/video2'))
    widget.combo_cameras.setCurrentIndex(widget.combo_cameras.count() - 1)
    screen.capture_error.emit('Stale error')
    assert widget.label_image.text() != 'Stale error'
    widget.close()


def test_hotplug_refresh_switches_to_new_camera(monkeypatch):
    from bitcoin_qr_tools.cv2camera import CV2Camera

    class Camera(CV2Camera):
        def start(self):
            self._open = True

    app, widget = make_video_widget(monkeypatch)
    camera = Camera('/dev/video2')
    camera.identifier = '/dev/video2'
    widget.camera_manager.get_valid_cameras = lambda: [(0, 'USB', camera)]
    widget.camera_manager.schedule_camera_refresh()
    widget.camera_manager._refresh_available_cameras()
    assert widget.current_camera is camera
    assert widget.camera_manager._current_camera_key() == device_camera_key('/dev/video2')
    widget.close()
