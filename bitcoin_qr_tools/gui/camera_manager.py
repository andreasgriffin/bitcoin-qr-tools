"""Manage camera sources, device refreshes, and capture lifecycle."""

import logging
import sys
import time
from typing import Any

import cv2
import numpy as np
from bitcoin_safe_lib.gui.qt.signal_tracker import SignalTracker
from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtMultimedia import QMediaDevices
from PyQt6.QtWidgets import QComboBox

from bitcoin_qr_tools.cv2camera import CV2Camera
from bitcoin_qr_tools.i18n import translate
from bitcoin_qr_tools.rtsp_camera import RTSPCamera
from bitcoin_qr_tools.screen_camera import ScreenCamera

from .camera_labels import _decode_qt_camera_id, get_qt_camera_devices, uniquify_camera_labels
from .camera_permission import CameraPermissionStatus, ensure_camera_permission
from .qt_camera import QtCamera

logger = logging.getLogger(__name__)

TypeSomeCamera = CV2Camera | QtCamera | RTSPCamera | ScreenCamera
CameraKey = tuple[str, str | int]
CAMERA_KEY_ROLE = Qt.ItemDataRole.UserRole + 1
SCREEN_CAMERA_KEY: CameraKey = ("screen", "screen")
CAMERA_REFRESH_SETTLE_MS = 250
CAMERA_REFRESH_RETRY_MS = 1000
CAMERA_REFRESH_MAX_RETRIES = 4


def detection_brightness(minimum: float, maximum: float) -> int:
    """Match the scanner's default hardware brightness for bright QR displays."""
    return int(minimum + (maximum - minimum) / 5)


def device_camera_key(identifier: str | int) -> CameraKey:
    return ("device", identifier)


def rtsp_camera_key(url: str) -> CameraKey:
    return ("rtsp", url)


def device_identifier(camera_name: str | int, index: int) -> str | int:
    if isinstance(camera_name, str) and camera_name.strip():
        return camera_name.strip()
    return index


def choose_camera_key_after_refresh(
    current_key: CameraKey | None,
    previous_device_keys: list[CameraKey],
    refreshed_device_keys: list[CameraKey],
    preserved_custom_keys: list[CameraKey],
    auto_switch_new: bool,
) -> CameraKey | None:
    if auto_switch_new:
        new_device_keys = [key for key in refreshed_device_keys if key not in previous_device_keys]
        if new_device_keys:
            return new_device_keys[-1]

    if current_key in refreshed_device_keys or current_key in preserved_custom_keys:
        return current_key

    if refreshed_device_keys:
        return refreshed_device_keys[0]

    non_screen_custom_keys = [key for key in preserved_custom_keys if key != SCREEN_CAMERA_KEY]
    if non_screen_custom_keys:
        return non_screen_custom_keys[-1]

    if preserved_custom_keys:
        return preserved_custom_keys[0]

    return None


def should_retry_empty_camera_refresh(
    previous_device_keys: list[CameraKey],
    refreshed_device_keys: list[CameraKey],
    retries_remaining: int,
) -> bool:
    return bool(previous_device_keys) and not refreshed_device_keys and retries_remaining > 0


class CameraManager(QObject):
    """Keep the source selector and camera lifecycle in sync."""

    camera_changed = pyqtSignal()
    status_message = pyqtSignal(str)

    def __init__(self, selector: QComboBox, parent: QObject | None = None):
        super().__init__(parent)
        self.combo_cameras = selector
        self.current_camera: TypeSomeCamera | None = None
        # QComboBox stores only keys: QObject pointers in itemData don't own the
        # Python wrapper, which would leave a dangling pointer after switching.
        self._camera_objects: dict[CameraKey, TypeSomeCamera] = {}
        self._media_devices: QMediaDevices | None = None
        self._camera_refresh_retries_remaining = 0
        self.signal_tracker = SignalTracker()
        self.camera_permission_status = ensure_camera_permission()
        self.camera_refresh_timer = QTimer(self)
        self.camera_refresh_timer.setInterval(CAMERA_REFRESH_SETTLE_MS)
        self.camera_refresh_timer.setSingleShot(True)
        self.signal_tracker.connect(self.camera_refresh_timer.timeout, self._refresh_available_cameras)

    def start(self):
        self.refresh_camera_list(auto_switch_new=False)
        screen_camera = ScreenCamera()
        self.signal_tracker.connect(screen_camera.capture_error, self._on_screen_capture_error)
        self._add_camera_item(translate("video", "Screen"), screen_camera, SCREEN_CAMERA_KEY)
        self.signal_tracker.connect(self.combo_cameras.currentIndexChanged, self.switch_camera)
        if self.current_camera is None:
            self.switch_camera(self.combo_cameras.currentIndex())
        self._connect_camera_hotplug_notifications()

    def close(self):
        self._disconnect_camera_hotplug_notifications()
        self.stop_cameras()

    def add_rtsp_camera(self, url: str) -> bool:
        for enable_udp in (False, True):
            camera = RTSPCamera(url)
            try:
                camera.start(enable_udp=enable_udp)
                camera.stop()
                self._add_camera_item(url, camera, rtsp_camera_key(url))
                index = self.combo_cameras.count() - 1
                self.combo_cameras.setCurrentIndex(index)
                self.switch_camera(index)
                return True
            except Exception as e:
                logger.debug("Could not open RTSP camera (UDP=%s): %s", enable_udp, e)
        return False

    def get_image(self) -> np.ndarray | None:
        camera = self.current_camera
        if camera is None:
            return None
        try:
            frame = camera.get_image()
            if isinstance(camera, (CV2Camera, QtCamera)) and frame is not None:
                camera._refresh_requested_for_failed_frame = False
            return frame
        except Exception as e:
            logger.debug("Could not capture image: %s", e)
            if isinstance(camera, (CV2Camera, QtCamera)) and not getattr(
                camera, "_refresh_requested_for_failed_frame", False
            ):
                camera._refresh_requested_for_failed_frame = True
                if not self.camera_refresh_timer.isActive():
                    self.schedule_camera_refresh()
            return None

    def _connect_camera_hotplug_notifications(self):
        try:
            self._media_devices = QMediaDevices(self)
            self.signal_tracker.connect(self._media_devices.videoInputsChanged, self.schedule_camera_refresh)
        except Exception as e:
            logger.debug(f"Could not connect camera hotplug notifications: {e}")

    def _disconnect_camera_hotplug_notifications(self):
        self.camera_refresh_timer.stop()
        self.signal_tracker.disconnect_all()

    def schedule_camera_refresh(self):
        self._camera_refresh_retries_remaining = CAMERA_REFRESH_MAX_RETRIES
        self.camera_refresh_timer.setInterval(CAMERA_REFRESH_SETTLE_MS)
        self.camera_refresh_timer.start()

    def _refresh_available_cameras(self):
        logger.info("Camera device change detected; refreshing available cameras")
        refreshed = self.refresh_camera_list(auto_switch_new=True)
        if refreshed:
            self._camera_refresh_retries_remaining = 0
            return

        self._camera_refresh_retries_remaining -= 1
        self.camera_refresh_timer.setInterval(CAMERA_REFRESH_RETRY_MS)
        self.camera_refresh_timer.start()

    def _add_camera_item(self, label: str, camera: TypeSomeCamera, camera_key: CameraKey):
        self._camera_objects[camera_key] = camera
        self.combo_cameras.addItem(str(label))
        index = self.combo_cameras.count() - 1
        self.combo_cameras.setItemData(index, camera_key, CAMERA_KEY_ROLE)

    def _camera_key_for_index(self, index: int) -> CameraKey | None:
        if index < 0:
            return None
        camera_key = self.combo_cameras.itemData(index, CAMERA_KEY_ROLE)
        if isinstance(camera_key, tuple) and len(camera_key) == 2:
            return camera_key
        return None

    def _camera_for_index(self, index: int) -> TypeSomeCamera | None:
        camera_key = self._camera_key_for_index(index)
        return self._camera_objects.get(camera_key) if camera_key is not None else None

    def _current_camera_key(self) -> CameraKey | None:
        return self._camera_key_for_index(self.combo_cameras.currentIndex())

    def _index_for_camera_key(self, camera_key: CameraKey | None) -> int:
        if camera_key is None:
            return -1
        for index in range(self.combo_cameras.count()):
            if self._camera_key_for_index(index) == camera_key:
                return index
        return -1

    def _custom_camera_items(self) -> list[tuple[str, TypeSomeCamera, CameraKey]]:
        custom_items: list[tuple[str, TypeSomeCamera, CameraKey]] = []
        for index in range(self.combo_cameras.count()):
            camera_key = self._camera_key_for_index(index)
            camera = self._camera_for_index(index)
            if camera_key is None or camera is None or camera_key[0] == "device":
                continue
            custom_items.append((self.combo_cameras.itemText(index), camera, camera_key))
        return custom_items

    def refresh_camera_list(self, auto_switch_new: bool) -> bool:
        previous_key = self._current_camera_key()
        previous_device_keys = [
            camera_key
            for index in range(self.combo_cameras.count())
            if (camera_key := self._camera_key_for_index(index)) and camera_key[0] == "device"
        ]
        custom_items = self._custom_camera_items()
        discovered_camera_items = [
            (str(camera_name), camera, device_camera_key(getattr(camera, "identifier", index)))
            for index, camera_name, camera in self.get_valid_cameras()
        ]
        refreshed_device_keys = [camera_key for _, _, camera_key in discovered_camera_items]
        if should_retry_empty_camera_refresh(
            previous_device_keys=previous_device_keys,
            refreshed_device_keys=refreshed_device_keys,
            retries_remaining=self._camera_refresh_retries_remaining,
        ):
            logger.info("Camera refresh returned no physical devices; preserving current list until retry")
            return False

        preserved_custom_keys = [camera_key for _, _, camera_key in custom_items]
        next_camera_key = choose_camera_key_after_refresh(
            current_key=previous_key,
            previous_device_keys=previous_device_keys,
            refreshed_device_keys=refreshed_device_keys,
            preserved_custom_keys=preserved_custom_keys,
            auto_switch_new=auto_switch_new,
        )

        self.combo_cameras.blockSignals(True)
        self.combo_cameras.clear()
        self._camera_objects.clear()
        for label, camera, camera_key in [*discovered_camera_items, *custom_items]:
            self._add_camera_item(label, camera, camera_key)

        next_index = self._index_for_camera_key(next_camera_key)
        if next_index < 0 and self.combo_cameras.count():
            next_index = 0
        if next_index >= 0:
            self.combo_cameras.setCurrentIndex(next_index)
        self.combo_cameras.blockSignals(False)

        if self._camera_for_index(next_index) is not self.current_camera:
            self.switch_camera(next_index)
        return True

    def stop_cameras(self):
        if self.current_camera:
            self.set_brightness_defaults(self.current_camera)

        for i in range(self.combo_cameras.count()):
            camera = self._camera_for_index(i)
            if camera:
                try:
                    logger.debug(f"Stopping {camera}")
                    camera.stop()
                except SystemError as e:
                    if "ioctl(VIDIOC_STREAMOFF) failure" in str(e):
                        pass  # this is expected
                    else:
                        logger.debug(str(e))
                except Exception as e:
                    # if it is already closed, it gives an exception.
                    logger.debug(str(e))

    def set_brightness(self, value=128, camera=None):
        selected_camera = (
            camera if camera is not None else self._camera_for_index(self.combo_cameras.currentIndex())
        )
        if isinstance(selected_camera, CV2Camera):
            self.change_brightness(selected_camera, value)

    def set_detection_brightness(self, camera: TypeSomeCamera) -> None:
        minimum, maximum, _ = self.get_brightness(camera)
        self.set_brightness(detection_brightness(minimum, maximum), camera=camera)

    def set_brightness_defaults(self, camera: Any):
        if camera is not None:
            self.set_brightness(128, camera=camera)

    def get_brightness(self, camera: Any) -> tuple[float, float, float]:
        if isinstance(camera, CV2Camera) and camera._cam:
            try:
                brightness = camera._cam.get(cv2.CAP_PROP_BRIGHTNESS)
                return 0, 255, brightness
            except Exception as e:
                logger.debug("Could not read camera brightness: %s", e)
        return 0, 255, 128

    def change_brightness(self, camera: CV2Camera, value: float):
        if camera._cam:
            try:
                prop = cv2.CAP_PROP_BRIGHTNESS
                old_value = camera._cam.get(prop)
                camera._cam.set(prop, int(value))
                new_value = camera._cam.get(prop)
                if new_value != old_value:
                    logger.debug(f"Changed {prop} from {old_value} --> {new_value}")
            except Exception as e:
                logger.debug("Could not change camera brightness: %s", e)

    def find_best_resolution(self, camera_index=0):
        # Common resolutions to try
        common_resolutions = [(1280, 720), (1024, 768), (800, 600), (640, 480)]

        camera = cv2.VideoCapture(camera_index)
        best_resolution = (0, 0)

        for resolution in common_resolutions:
            # Set camera resolution
            camera.set(cv2.CAP_PROP_FRAME_WIDTH, resolution[0])
            camera.set(cv2.CAP_PROP_FRAME_HEIGHT, resolution[1])

            # Check if the camera accepts this resolution
            test_width = camera.get(cv2.CAP_PROP_FRAME_WIDTH)
            test_height = camera.get(cv2.CAP_PROP_FRAME_HEIGHT)

            if (test_width, test_height) == resolution:
                best_resolution = resolution
                break

        camera.release()
        return best_resolution

    def get_cv2camera(self, index: str | int) -> CV2Camera | None:
        try:
            resolution = self.find_best_resolution(index)
            temp_camera = CV2Camera(index, resolution)
            temp_camera.start()
            temp_camera.stop()
            logger.debug(f"Found CV2Camera({index}, {resolution})")
            return temp_camera
        except Exception as e:
            logger.debug(f"Could not get CV2Camera({index}). {e}")
        return None

    def get_valid_cameras(self) -> list[tuple[int, str, TypeSomeCamera]]:
        if self.camera_permission_status in {
            CameraPermissionStatus.DENIED,
            CameraPermissionStatus.RESTRICTED,
        }:
            logger.info("Camera permission denied; skipping camera discovery")
            return []

        if sys.platform == "darwin":
            devices = QMediaDevices.videoInputs()
            cameras = []
            for index, device in enumerate(devices):
                identifier = _decode_qt_camera_id(device.id())
                if not identifier:
                    logger.warning("Skipping camera without a stable device identifier")
                    continue
                current = self.current_camera
                if (
                    isinstance(current, QtCamera)
                    and current.identifier == identifier
                    and not current._capture_failed
                ):
                    camera = current
                else:
                    camera = QtCamera(device, identifier)
                cameras.append((index, device.description().strip() or identifier, camera))
            labels = uniquify_camera_labels([name for _, name, _ in cameras])
            return [
                (index, label, camera) for (index, _, camera), label in zip(cameras, labels, strict=False)
            ]

        camera_devices = get_qt_camera_devices()
        valid_cameras: list[tuple[int, str, TypeSomeCamera]] = []
        for index, (description, identifier) in enumerate(camera_devices):
            # V4L device paths identify the same device in Qt and OpenCV. Other
            # platforms' Qt identifiers cannot generally be opened by OpenCV.
            source = identifier if identifier.startswith("/dev/video") else index
            camera_key = identifier or index
            current = self.current_camera
            if (
                isinstance(current, CV2Camera)
                and getattr(current, "identifier", None) == camera_key
                and current.device_index == source
                and not current._capture_failed
            ):
                camera = current
            else:
                camera = self.get_cv2camera(source)
            if camera:
                camera.identifier = camera_key
                camera._discovered_by_qt = True
                valid_cameras.append((index, description or str(source), camera))

        if not camera_devices:
            current = self.current_camera
            if (
                isinstance(current, CV2Camera)
                and getattr(current, "identifier", None) == 0
                and not getattr(current, "_discovered_by_qt", False)
                and not current._capture_failed
            ):
                camera = current
            else:
                camera = self.get_cv2camera(0)
            if camera:
                camera.identifier = 0
                valid_cameras.append((0, "0", camera))

        unique_labels = uniquify_camera_labels([name for _, name, _ in valid_cameras])
        return [
            (index, label, camera)
            for (index, _, camera), label in zip(valid_cameras, unique_labels, strict=False)
        ]

    def _on_screen_capture_error(self, message: str):
        if isinstance(self.current_camera, ScreenCamera):
            self.status_message.emit(message)

    def switch_camera(self, index: int):
        selected_camera = self._camera_for_index(index)
        if selected_camera is self.current_camera and selected_camera is not None:
            return

        previous_camera = self.current_camera
        self.current_camera = None
        if previous_camera:
            try:
                self.set_brightness_defaults(previous_camera)
                previous_camera.stop()
            except Exception as e:
                logger.debug("Could not stop the previous camera: %s", e)

        # A camera can disappear after discovery but before it is opened. Try the
        # other available sources rather than allowing an exception out of a Qt slot.
        indices = [index] + [i for i in range(self.combo_cameras.count()) if i != index]
        for candidate_index in indices:
            if candidate_index < 0:
                continue
            camera = self._camera_for_index(candidate_index)
            if camera is None:
                continue
            self.combo_cameras.blockSignals(True)
            self.combo_cameras.setCurrentIndex(candidate_index)
            self.combo_cameras.blockSignals(False)
            self.current_camera = camera
            if isinstance(camera, ScreenCamera):
                self.status_message.emit(translate("video", "Waiting for screen capture"))
            try:
                camera.start()
            except Exception as e:
                logger.warning("Could not start camera: %s", e)
                try:
                    camera.stop()
                except Exception:
                    logger.debug("Could not stop failed camera", exc_info=True)
                self.current_camera = None
                continue
            if not isinstance(camera, ScreenCamera):
                time.sleep(0.1)  # Add a short delay
            break

        if self.current_camera is None:
            self.status_message.emit(translate("video", "No camera available"))
        self.camera_changed.emit()
