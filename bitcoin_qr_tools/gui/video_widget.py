import logging
import signal
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import cv2
import numpy as np
from bitcoin_safe_lib.gui.qt.signal_tracker import SignalTracker
from PyQt6 import QtCore, QtGui, QtWidgets
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QAction, QCloseEvent
from PyQt6.QtMultimedia import QMediaDevices
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSlider,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from bitcoin_qr_tools.i18n import translate
from bitcoin_qr_tools.rtsp_camera import RTSPCamera
from bitcoin_qr_tools.screen_camera import ScreenCamera

from ..cv2camera import CV2Camera
from .camera_labels import get_qt_camera_devices, uniquify_camera_labels
from .camera_permission import CameraPermissionStatus, ensure_camera_permission

logger = logging.getLogger(__name__)

DetectionVariant = tuple[int, int] | None
FULL_DETECTION_VARIANTS = [
    None,
    (5, 11),
    (5, 21),
    (3, 11),
    (9, 31),
    (11, 35),
    (7, 21),
]
DEFAULT_DETECTION_VARIANTS = [
    None,
    (5, 11),
    (5, 21),
    (11, 35),
]
DEFAULT_DETECTION_MAX_WORKERS = 3


def threaded_list(f, args, max_workers=None):
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        res = [executor.submit(f, arg) for arg in args]
    return [r.result() for r in res]


def normalize_detection_variants(variants):
    if variants is None:
        return list(DEFAULT_DETECTION_VARIANTS)
    normalized = list(variants)
    if not normalized:
        return [None]
    return normalized


def preprocess_for_qr_detection(
    array: np.ndarray,
    gauss_kernel_size: int = 5,
    single_channel: int | None = None,
    threshold_blockSize: int = 11,
    threshold_C: float = 0,
) -> np.ndarray:
    """
    Preprocess a 3D NumPy array for QR detection, returning a 3D NumPy array.

    Args:
        array (np.ndarray): Input 3D NumPy array in RGB format.

    Returns:
        np.ndarray: Processed 3D NumPy array in RGB format.
    """
    # Ensure the array is in the right format (RGB)
    if array.ndim != 3 or array.shape[2] != 3:
        raise ValueError("Input array must be a 3D NumPy array with 3 channels (RGB)")

    # Convert RGB to Grayscale
    if single_channel is None:
        gray = cv2.cvtColor(array, cv2.COLOR_RGB2GRAY)
    else:
        gray = array[:, :, single_channel]

    # logger.debug("Average brightness (grayscale):",  np.mean(gray))

    # Enhance contrast using histogram equalization
    gray = cv2.equalizeHist(gray)

    # # Apply Gaussian blur to reduce noise
    gray = cv2.GaussianBlur(gray, (gauss_kernel_size, gauss_kernel_size), 0)

    # # Apply adaptive thresholding
    gray = cv2.adaptiveThreshold(
        gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, threshold_blockSize, threshold_C
    )

    return cv2.cvtColor(gray, cv2.COLOR_GRAY2RGB)


class BarcodeData:
    def __init__(self, data, rect):
        self.data = data  # The decoded text of the barcode
        self.rect = rect  # The bounding rectangle of the barcode as a tuple (x, y, width, height)

    def __repr__(self):
        return f"BarcodeData(data={self.data}, rect={self.rect})"


TypeSomeCamera = CV2Camera | RTSPCamera | ScreenCamera
CameraKey = tuple[str, str | int]
CAMERA_KEY_ROLE = Qt.ItemDataRole.UserRole + 1
SCREEN_CAMERA_KEY: CameraKey = ("screen", "screen")
CAMERA_REFRESH_SETTLE_MS = 250
CAMERA_REFRESH_RETRY_MS = 1000
CAMERA_REFRESH_MAX_RETRIES = 4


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


class VideoWidget(QWidget):
    aboutToClose = pyqtSignal(QWidget)
    signal_raw_qr_data = pyqtSignal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(translate("video", "Camera"))
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.frame_counter: deque[float] = deque(maxlen=5000)
        self.last_display_fps = time.time()
        self.cv2 = None
        self.pyzbar = None
        self.scan_animation_position = 0
        self.last_selected_barcode: BarcodeData | None = None
        self.detection_variants = normalize_detection_variants(None)
        self.max_workers = DEFAULT_DETECTION_MAX_WORKERS
        self.signal_tracker = SignalTracker()
        try:
            # check if loading works
            # it depend on zlib installed in the os
            from pyzbar import pyzbar

            self.pyzbar = pyzbar
            logger.info("Load pyzbar successful")
        except Exception:
            logger.info("Could not load pyzbar. Trying to load fallback cv2")
            import cv2

            self.cv2 = cv2

        self.label_image = QLabel()
        self.label_image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.label_image.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.label_image.setMinimumSize(640, 480)
        self.lower_widget = QWidget()
        self.lower_widget_layout = QHBoxLayout(self.lower_widget)

        self.combo_cameras = QComboBox()
        self.combo_cameras.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.label_camera_choose = QLabel(translate("video", "Camera:"))
        self.lower_widget_layout.addWidget(self.label_camera_choose)
        self.lower_widget_layout.addWidget(self.combo_cameras)

        # Create the tool button
        settingsButton = QToolButton(self)
        settingsButton.setText(translate("video", "Settings"))
        settingsButton.setToolButtonStyle(
            Qt.ToolButtonStyle.ToolButtonTextBesideIcon
        )  # Show text beside the icon
        self.lower_widget_layout.addWidget(settingsButton)

        # Create postprocess_checkbox
        self.preset_process_checkbox = QCheckBox(
            translate("video", "Enhance picture for detection"), parent=self
        )
        self.signal_tracker.connect(
            self.preset_process_checkbox.stateChanged, self.on_preset_process_checkbox
        )
        self.preset_process_checkbox.setChecked(False)

        # middle widget
        self.middle_widget = QWidget()
        self.middle_widget.setVisible(False)
        self.middle_widget_layout = QHBoxLayout(self.middle_widget)

        # Create zoom slider
        self.zoom_slider = QSlider(Qt.Orientation.Horizontal, self)
        self.zoom_slider.setMinimum(10)
        self.zoom_slider.setMaximum(50)
        self.zoom_slider.setValue(10)  # Default value
        self.zoom_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.zoom_slider.setTickInterval(1)

        self.label_zoom_slider = QLabel(translate("video", "Zoom:"))
        self.middle_widget_layout.addWidget(self.label_zoom_slider)
        self.middle_widget_layout.addWidget(self.zoom_slider)

        # Create brightness slider
        self.brightness_slider = QSlider(Qt.Orientation.Horizontal, self)
        self.brightness_slider.setMinimum(0)
        self.brightness_slider.setMaximum(200)
        self.brightness_slider.setValue(100)
        self.brightness_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.brightness_slider.setTickInterval(10)
        self.signal_tracker.connect(self.brightness_slider.valueChanged, self.on_change_brightness)

        self.label_brightness_slider = QLabel(translate("video", "Brightness (reduce for bright displays):"))
        self.middle_widget_layout.addWidget(self.label_brightness_slider)
        self.middle_widget_layout.addWidget(self.brightness_slider)

        # Create postprocess_checkbox
        self.post_process_checkbox = QCheckBox(parent=self)
        self.post_process_checkbox.setChecked(False)
        self.label_post_process_checkbox = QLabel(translate("video", "Postprocess"))
        self.middle_widget_layout.addWidget(self.label_post_process_checkbox)
        self.middle_widget_layout.addWidget(self.post_process_checkbox)

        # Create a menu for the button
        menu = QMenu("", self)
        settingsButton.setMenu(menu)
        settingsButton.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)

        action_show_camera_controls = QAction(translate("video", "Show camera controls"), self)
        menu.addAction(action_show_camera_controls)
        action_show_camera_controls.setCheckable(True)
        self.signal_tracker.connect(action_show_camera_controls.triggered, self.middle_widget.setVisible)

        action_add_rtsp_camera = QAction(translate("video", "Add RTSP Camera"), self)
        menu.addAction(action_add_rtsp_camera)
        self.signal_tracker.connect(action_add_rtsp_camera.triggered, self.prompt_rtsp_url)

        self.camera_permission_status = ensure_camera_permission()

        self._layout = QVBoxLayout()
        self._layout.addWidget(self.label_image)
        self._layout.addWidget(self.preset_process_checkbox)
        self._layout.addWidget(self.middle_widget)
        self._layout.addWidget(self.lower_widget)

        self.setLayout(self._layout)

        self.current_camera: TypeSomeCamera | None = None
        self._media_devices: QMediaDevices | None = None
        self._camera_refresh_retries_remaining = 0
        self.camera_refresh_timer = QtCore.QTimer(self)
        self.camera_refresh_timer.setInterval(CAMERA_REFRESH_SETTLE_MS)
        self.camera_refresh_timer.setSingleShot(True)
        self.signal_tracker.connect(self.camera_refresh_timer.timeout, self._refresh_available_cameras)

        self.timer = QtCore.QTimer(self)
        self.signal_tracker.connect(self.timer.timeout, self.update_frame)
        self.timer.start(int(1000.0 / 30.0))  # 30 FPS

        self.refresh_camera_list(auto_switch_new=False)
        screen_camera = ScreenCamera()
        self.signal_tracker.connect(screen_camera.capture_error, self._on_screen_capture_error)
        self._add_camera_item(translate("video", "Screen"), screen_camera, SCREEN_CAMERA_KEY)

        # signals
        self.signal_tracker.connect(self.combo_cameras.currentIndexChanged, self.switch_camera)
        if self.current_camera is None:
            self.switch_camera(self.combo_cameras.currentIndex())
        self._connect_camera_hotplug_notifications()

        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)  # Handle Ctrl+C

    def signal_handler(self, sig, frame):
        logger.debug("Signal received:", sig)
        self.stop_timer_and_stop_all_cameras()
        sys.exit(0)

    @property
    def zoom(self) -> float:
        return self.zoom_slider.value() / 10

    def prompt_rtsp_url(self):
        text, ok = QInputDialog.getText(
            self, translate("video", "Enter RTSP URL"), translate("video", "RTSP URL:"), text="rtsp://"
        )
        if ok and text:
            self.add_rtsp_camera(text)

    def add_rtsp_camera(self, url: str):
        # Here you would add your actual logic to handle the RTSP camera
        # This is a placeholder function to illustrate what you might do
        logger.debug("Adding RTSP Camera with URL:", url)
        # Assume validation of the URL or further actions here

        for enable_udp in [False, True]:
            temp_camera = RTSPCamera(url)
            try:
                temp_camera.start(enable_udp=enable_udp)
                temp_camera.stop()
                self._add_camera_item(str(url), temp_camera, rtsp_camera_key(url))
                self.combo_cameras.setCurrentIndex(self.combo_cameras.count() - 1)
                self.switch_camera(self.combo_cameras.count() - 1)
                return
            except Exception:
                logger.debug(f"{temp_camera} with enable_udp {enable_udp} could not be opened")

        QMessageBox().warning(
            None, translate("video", "Error"), translate("video", "The camera could not be opened")
        )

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
        self.combo_cameras.addItem(str(label), userData=camera)
        index = self.combo_cameras.count() - 1
        self.combo_cameras.setItemData(index, camera_key, CAMERA_KEY_ROLE)

    def _camera_key_for_index(self, index: int) -> CameraKey | None:
        if index < 0:
            return None
        camera_key = self.combo_cameras.itemData(index, CAMERA_KEY_ROLE)
        if isinstance(camera_key, tuple) and len(camera_key) == 2:
            return camera_key
        return None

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
            camera = self.combo_cameras.itemData(index)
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
        for label, camera, camera_key in [*discovered_camera_items, *custom_items]:
            self._add_camera_item(label, camera, camera_key)

        next_index = self._index_for_camera_key(next_camera_key)
        if next_index < 0 and self.combo_cameras.count():
            next_index = 0
        if next_index >= 0:
            self.combo_cameras.setCurrentIndex(next_index)
        self.combo_cameras.blockSignals(False)

        if next_index >= 0 and self.combo_cameras.itemData(next_index) is not self.current_camera:
            self.switch_camera(next_index)
        return True

    def stop_timer_and_stop_all_cameras(self):
        self.timer.stop()

        if self.current_camera:
            self.set_brightness_defaults(self.current_camera)

        for i in range(self.combo_cameras.count()):
            camera: TypeSomeCamera = self.combo_cameras.itemData(i)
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

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self.aboutToClose.emit(self)  # Emit the signal when the window is about to close
        self._disconnect_camera_hotplug_notifications()
        self.stop_timer_and_stop_all_cameras()
        super().closeEvent(event)

    def set_brightness(self, value=128, camera=None):
        selected_camera = camera if camera is not None else self.combo_cameras.currentData()
        if isinstance(selected_camera, CV2Camera):
            self.change_brightness(selected_camera, value)

    def set_brightness_defaults(self, camera: Any):
        if camera is not None:
            self.set_brightness(128, camera=camera)

    def on_change_brightness(self, value: int):
        self.set_brightness(value)

    def get_brightness(self, camera: Any) -> tuple[float, float, float]:
        if isinstance(camera, CV2Camera) and camera._cam:
            return 0, 255, camera._cam.get(cv2.CAP_PROP_BRIGHTNESS)
        return 0, 255, 128

    def change_brightness(self, camera: CV2Camera, value: float):
        if camera._cam:
            prop = cv2.CAP_PROP_BRIGHTNESS
            old_value = camera._cam.get(prop)
            camera._cam.set(prop, int(value))
            new_value = camera._cam.get(prop)
            if new_value != old_value:
                logger.debug(f"Changed {prop} from {old_value} --> {new_value}")

    def on_preset_process_checkbox(self, state: Any):
        self.post_process_checkbox.setChecked(self.preset_process_checkbox.isChecked())
        if self.preset_process_checkbox.isChecked():
            self.zoom_slider.setValue(25)
            self.brightness_slider.setValue(20)
        else:
            self.zoom_slider.setValue(0)
            self.brightness_slider.setValue(128)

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

        qt_camera_devices = get_qt_camera_devices()
        valid_cameras: list[tuple[int, str, TypeSomeCamera]] = []
        for index, (description, identifier) in enumerate(qt_camera_devices):
            # V4L device paths identify the same device in Qt and OpenCV. Other
            # platforms' Qt identifiers cannot generally be opened by OpenCV.
            source = identifier if identifier.startswith("/dev/video") else index
            camera_key = identifier or index
            current = self.current_camera
            if isinstance(current, CV2Camera) and getattr(current, "identifier", None) == camera_key:
                camera = current
            else:
                camera = self.get_cv2camera(source)
            if camera:
                camera.identifier = camera_key
                valid_cameras.append((index, description or str(source), camera))

        if not qt_camera_devices:
            current = self.current_camera
            if isinstance(current, CV2Camera) and getattr(current, "identifier", None) == 0:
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
            self.label_image.setText(message)

    def switch_camera(self, index: int):
        selected_camera: TypeSomeCamera = self.combo_cameras.currentData()

        self.set_brightness_defaults(self.current_camera)
        self.on_preset_process_checkbox(False)
        if self.current_camera:
            try:
                self.current_camera.stop()
            except Exception:
                pass

        self.current_camera = selected_camera

        if self.current_camera:
            if isinstance(self.current_camera, ScreenCamera):
                self.label_image.setText(translate("video", "Waiting for screen capture"))
            self.current_camera.start()
            if not isinstance(self.current_camera, ScreenCamera):
                time.sleep(0.1)  # Add a short delay
        else:
            # The logic of capture is in update_frame
            pass

        b_min, b_max, b = self.get_brightness(self.current_camera)
        self.brightness_slider.setMinimum(int(b_min))
        self.brightness_slider.setMaximum(int(b_max))
        self.on_preset_process_checkbox(self.preset_process_checkbox.isChecked())
        self.brightness_slider.setValue(int(b_min + (b_max - b_min) / 5))

    def _on_draw_surface(self, surface: np.ndarray, barcode: BarcodeData):
        x, y, w, h = barcode.rect
        cv2.rectangle(surface, (x, y), (x + w - 1, y + h - 1), (0, 255, 0), 2)

    def _draw_scan_animation_frame(self, surface: np.ndarray):
        height, width = surface.shape[:2]
        self.scan_animation_position = (self.scan_animation_position - max(1, height // 64)) % height
        cv2.line(
            surface, (0, self.scan_animation_position), (width - 1, self.scan_animation_position),
            (0, 255, 0), 5
        )

    @staticmethod
    def crop(
        image_surface: np.ndarray, left: float, right: float, top: float, bottom: float
    ) -> np.ndarray:
        """Crop proportions from the edges of an RGB frame."""
        h, w = image_surface.shape[:2]
        left_idx = max(int(w * left), 0)
        right_idx = min(int(w * (1 - right)), w)
        top_idx = max(int(h * top), 0)
        bottom_idx = min(int(h * (1 - bottom)), h)
        return image_surface[top_idx:bottom_idx, left_idx:right_idx]

    def get_barcodes(self, array: np.ndarray) -> list[BarcodeData]:
        if self.pyzbar:
            decoded_codes = self.pyzbar.decode(array)
            return [BarcodeData(data=decoded.data, rect=decoded.rect) for decoded in decoded_codes]
        elif self.cv2:
            array = self.cv2.cvtColor(array, self.cv2.COLOR_RGB2BGR)
            # Use OpenCV's QRCodeDetector to detect and decode the QR code.
            detector = self.cv2.QRCodeDetector()
            val, points, straight_qrcode = detector.detectAndDecode(array)

            barcodes = []
            if val:
                # If a QR code is detected, 'val' contains the decoded text.
                # 'points' contain the coordinates of the QR code corners.
                if points is not None:
                    # Convert points to a more manageable format
                    points = points[0]  # Points are returned in a nested array.

                    # Calculate the bounding rectangle using the points.
                    x, y, w, h = self.cv2.boundingRect(points.astype(np.int32))
                    rect = (x, y, w, h)  # Store the rectangle as a tuple

                    barcode = BarcodeData(val.encode(), rect)
                    barcodes.append(barcode)

            return barcodes
        else:
            return []

    def set_detection_config(self, detection_variants=None, max_workers: int | None = None) -> None:
        self.detection_variants = normalize_detection_variants(detection_variants)
        if max_workers is not None:
            self.max_workers = max_workers
        elif self.detection_variants == list(DEFAULT_DETECTION_VARIANTS):
            self.max_workers = DEFAULT_DETECTION_MAX_WORKERS
        else:
            self.max_workers = None

    def get_detection_config(self):
        return list(self.detection_variants), self.max_workers

    def update_frame(self):
        self.last_selected_barcode = None
        self.frame_counter.append(time.time())
        if time.time() - self.last_display_fps > 10:
            self.last_display_fps = time.time()
            if self.frame_counter[-1] - self.frame_counter[0] > 0:
                logger.debug(
                    f"fps: {len(self.frame_counter) / (self.frame_counter[-1] - self.frame_counter[0])}"
                )

        barcodes: list[BarcodeData] = []
        if self.current_camera:
            try:
                surface = self.current_camera.get_image()
                if surface is None:
                    return
            except Exception as e:
                logger.debug(str(e))
                return
        else:
            return

        crop_value = min((1 - 1 / self.zoom) / 2, 0.48)
        surface = self.crop(
            surface,
            crop_value,
            crop_value,
            crop_value,
            crop_value,
        )
        array_original = np.ascontiguousarray(surface)
        if self.post_process_checkbox.isChecked():
            surface = preprocess_for_qr_detection(array_original.copy())
        else:
            surface = array_original.copy()

        def transform_and_detect(values: tuple[int, int] | None) -> list[BarcodeData]:
            if values is None:
                return self.get_barcodes(array_original)
            gauss_kernel_size, thres = values
            try:
                return self.get_barcodes(
                    preprocess_for_qr_detection(
                        array_original.copy(), gauss_kernel_size=gauss_kernel_size, threshold_blockSize=thres
                    )
                )
            except Exception:
                return []

        list_of_barcodes = threaded_list(
            transform_and_detect, self.detection_variants, max_workers=self.max_workers
        )
        barcodes = sum(list_of_barcodes, [])
        if barcodes:
            logger.debug(
                "Found barcodes with parameters "
                f"{[argument for barcodes, argument in zip(list_of_barcodes, self.detection_variants, strict=False) if barcodes]}"
            )

        sorted_barcodes = sorted(barcodes, key=lambda item: len(item.data), reverse=True)
        # only show the 1. barcode (with the longest data)
        selected_barcode = sorted_barcodes[0] if sorted_barcodes else None
        if selected_barcode and not selected_barcode.data:
            selected_barcode = None
        self.last_selected_barcode = selected_barcode

        if selected_barcode:
            self._on_draw_surface(surface, selected_barcode)
        else:
            self._draw_scan_animation_frame(surface)

        self.showSurface(surface, scale_to=(640, 480))

        if selected_barcode:
            self.signal_raw_qr_data.emit(selected_barcode.data)

    def showSurface(self, surface: np.ndarray, scale_to=(640, 480)):
        array3d = np.ascontiguousarray(surface)
        height, width, _ = array3d.shape
        bytes_per_line = 3 * width
        q_image = QtGui.QImage(array3d.data, width, height, bytes_per_line, QtGui.QImage.Format.Format_RGB888)

        # Convert QImage to QPixmap
        pixmap = QtGui.QPixmap.fromImage(q_image)

        # Scale the pixmap if scaling dimensions are provided
        if scale_to:
            pixmap = pixmap.scaled(
                scale_to[0],
                scale_to[1],
                QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                QtCore.Qt.TransformationMode.SmoothTransformation,
            )

        self.label_image.setPixmap(pixmap)


class DemoVideoWidget(VideoWidget):
    def __init__(self, parent=None):
        super().__init__(parent=parent)

        self.label_qr = QtWidgets.QTextEdit()

        self.layout().addWidget(self.label_qr)  # type: ignore

        self.signal_tracker.connect(self.signal_raw_qr_data, self.show_qr)

    def show_qr(self, qr_data):
        s = qr_data.decode("utf-8")
        logger.info(s)
        self.label_qr.setText(s)
