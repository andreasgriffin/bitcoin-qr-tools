import logging
import math
import signal
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import cv2
import numpy as np
import zxingcpp
from bitcoin_safe_lib.gui.qt.signal_tracker import SignalTracker
from PyQt6 import QtCore, QtGui, QtWidgets
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QAction, QCloseEvent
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

# Preserve the existing module-level camera helpers for callers.
from .camera_manager import (
    CAMERA_KEY_ROLE as CAMERA_KEY_ROLE,
)
from .camera_manager import (
    CAMERA_REFRESH_MAX_RETRIES as CAMERA_REFRESH_MAX_RETRIES,
)
from .camera_manager import (
    CAMERA_REFRESH_RETRY_MS as CAMERA_REFRESH_RETRY_MS,
)
from .camera_manager import (
    CAMERA_REFRESH_SETTLE_MS as CAMERA_REFRESH_SETTLE_MS,
)
from .camera_manager import (
    SCREEN_CAMERA_KEY as SCREEN_CAMERA_KEY,
)
from .camera_manager import (
    CameraKey as CameraKey,
)
from .camera_manager import (
    CameraManager,
    detection_brightness,
)
from .camera_manager import (
    TypeSomeCamera as TypeSomeCamera,
)
from .camera_manager import (
    choose_camera_key_after_refresh as choose_camera_key_after_refresh,
)
from .camera_manager import (
    device_camera_key as device_camera_key,
)
from .camera_manager import (
    device_identifier as device_identifier,
)
from .camera_manager import (
    rtsp_camera_key as rtsp_camera_key,
)
from .camera_manager import (
    should_retry_empty_camera_refresh as should_retry_empty_camera_refresh,
)

logger = logging.getLogger(__name__)

DetectionVariant = tuple[int, int] | str | None
DETECTION_VARIANTS: list[DetectionVariant] = [None, "resize", (3, 11)]
DETECTION_MAX_WORKERS = 3
# These complement the equalized, blurred variants for small, bright displays.
# Try them only after the existing passes fail, and stop at the first result.
DETECTION_ADAPTIVE_FALLBACKS = ((15, 10), (31, 10))
# Enhanced images can produce spurious Micro QR results; the original pass
# still searches all formats.
QR_FORMATS = zxingcpp.BarcodeFormat.QRCode
QR_DENSITY_WINDOW = 96
QR_DENSITY_CROP_RADIUS = QR_DENSITY_WINDOW * 0.8


def qr_transition_crop(binary: np.ndarray) -> tuple[int, int, int, int] | None:
    """Locate a small region with many local black/white transitions.

    This is only a proposal for the decoder, not a QR-code classification.
    """
    edges = cv2.morphologyEx(binary, cv2.MORPH_GRADIENT, np.ones((3, 3), dtype=np.uint8))
    scores = cv2.boxFilter(edges, cv2.CV_32F, (QR_DENSITY_WINDOW, QR_DENSITY_WINDOW))
    _, maximum, _, (x, y) = cv2.minMaxLoc(scores)
    if maximum <= 0:
        return None
    height, width = binary.shape
    radius = QR_DENSITY_CROP_RADIUS
    return (
        max(0, int(x - radius)),
        max(0, int(y - radius)),
        min(width, int(x + radius)),
        min(height, int(y + radius)),
    )


def threaded_list(f, args, max_workers=None):
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        res = [executor.submit(f, arg) for arg in args]
    return [r.result() for r in res]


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

    gray = _threshold_equalized_gray(gray, gauss_kernel_size, threshold_blockSize, threshold_C)

    return cv2.cvtColor(gray, cv2.COLOR_GRAY2RGB)


def _threshold_equalized_gray(gray: np.ndarray, kernel: int, block_size: int, threshold_c: float = 0):
    blurred = cv2.GaussianBlur(gray, (kernel, kernel), 0)
    return cv2.adaptiveThreshold(
        blurred, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, block_size, threshold_c
    )


class BarcodeData:
    def __init__(self, data, rect):
        self.data = data  # The decoded text of the barcode
        self.rect = rect  # The bounding rectangle of the barcode as a tuple (x, y, width, height)

    def __repr__(self):
        return f"BarcodeData(data={self.data}, rect={self.rect})"


class VideoWidget(QWidget):
    aboutToClose = pyqtSignal(QWidget)
    signal_raw_qr_data = pyqtSignal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(translate("video", "Camera"))
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)
        self.frame_counter: deque[float] = deque(maxlen=5000)
        self.last_display_fps = time.time()
        self.scan_animation_position = 0
        self.last_selected_barcode: BarcodeData | None = None
        self.signal_tracker = SignalTracker()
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

        self._layout = QVBoxLayout()
        self._layout.addWidget(self.label_image)
        self._layout.addWidget(self.preset_process_checkbox)
        self._layout.addWidget(self.middle_widget)
        self._layout.addWidget(self.lower_widget)

        self.setLayout(self._layout)

        self.camera_manager = CameraManager(self.combo_cameras, self)
        self.signal_tracker.connect(self.camera_manager.camera_changed, self._on_camera_changed)
        self.signal_tracker.connect(self.camera_manager.status_message, self.label_image.setText)

        self.timer = QtCore.QTimer(self)
        self.signal_tracker.connect(self.timer.timeout, self.update_frame)
        self.timer.start(int(1000.0 / 30.0))  # 30 FPS
        self.camera_manager.start()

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
        if not self.camera_manager.add_rtsp_camera(url):
            QMessageBox().warning(
                None, translate("video", "Error"), translate("video", "The camera could not be opened")
            )

    @property
    def current_camera(self):
        return self.camera_manager.current_camera

    @current_camera.setter
    def current_camera(self, camera):
        self.camera_manager.current_camera = camera

    # Keep the existing camera entry points available to callers of VideoWidget.
    def switch_camera(self, index: int):
        return self.camera_manager.switch_camera(index)

    def refresh_camera_list(self, auto_switch_new: bool) -> bool:
        return self.camera_manager.refresh_camera_list(auto_switch_new)

    def schedule_camera_refresh(self):
        return self.camera_manager.schedule_camera_refresh()

    def get_valid_cameras(self):
        return self.camera_manager.get_valid_cameras()

    def get_cv2camera(self, index):
        return self.camera_manager.get_cv2camera(index)

    def find_best_resolution(self, camera_index=0):
        return self.camera_manager.find_best_resolution(camera_index)

    def set_brightness(self, value=128, camera=None):
        return self.camera_manager.set_brightness(value, camera)

    def set_brightness_defaults(self, camera):
        return self.camera_manager.set_brightness_defaults(camera)

    def get_brightness(self, camera):
        return self.camera_manager.get_brightness(camera)

    def change_brightness(self, camera, value):
        return self.camera_manager.change_brightness(camera, value)

    def stop_timer_and_stop_all_cameras(self):
        self.timer.stop()
        self.camera_manager.close()

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self.aboutToClose.emit(self)
        self.stop_timer_and_stop_all_cameras()
        self.signal_tracker.disconnect_all()
        super().closeEvent(event)

    def _on_camera_changed(self):
        if self.current_camera is None:
            return
        b_min, b_max, _ = self.camera_manager.get_brightness(self.current_camera)
        self.brightness_slider.setMinimum(int(b_min))
        self.brightness_slider.setMaximum(int(b_max))
        self.on_preset_process_checkbox(self.preset_process_checkbox.isChecked())
        self.brightness_slider.setValue(detection_brightness(b_min, b_max))

    def on_change_brightness(self, value: int):
        self.camera_manager.set_brightness(value)

    def on_preset_process_checkbox(self, state: Any):
        self.post_process_checkbox.setChecked(self.preset_process_checkbox.isChecked())
        if self.preset_process_checkbox.isChecked():
            self.zoom_slider.setValue(25)
            self.brightness_slider.setValue(20)
        else:
            self.zoom_slider.setValue(0)
            self.brightness_slider.setValue(128)

    def _on_draw_surface(self, surface: np.ndarray, barcode: BarcodeData):
        x, y, w, h = barcode.rect
        cv2.rectangle(surface, (x, y), (x + w - 1, y + h - 1), (0, 255, 0), 2)

    def _draw_scan_animation_frame(self, surface: np.ndarray):
        height, width = surface.shape[:2]
        self.scan_animation_position = (self.scan_animation_position - max(1, height // 64)) % height
        cv2.line(
            surface,
            (0, self.scan_animation_position),
            (width - 1, self.scan_animation_position),
            (0, 255, 0),
            5,
        )

    @staticmethod
    def crop(image_surface: np.ndarray, left: float, right: float, top: float, bottom: float) -> np.ndarray:
        """Crop proportions from the edges of an RGB frame."""
        h, w = image_surface.shape[:2]
        left_idx = max(int(w * left), 0)
        right_idx = min(int(w * (1 - right)), w)
        top_idx = max(int(h * top), 0)
        bottom_idx = min(int(h * (1 - bottom)), h)
        return image_surface[top_idx:bottom_idx, left_idx:right_idx]

    def get_barcodes(
        self, array: np.ndarray, *, only_standard_qr: bool = False, **options
    ) -> list[BarcodeData]:
        barcodes = []
        array = np.ascontiguousarray(array)
        height, width = array.shape[:2]
        image_format = zxingcpp.ImageFormat.Lum if array.ndim == 2 else zxingcpp.ImageFormat.RGB
        image = zxingcpp.ImageView(array, width, height, image_format)
        for result in zxingcpp.read_barcodes(image, **options):
            if only_standard_qr and result.format != zxingcpp.BarcodeFormat.QRCode:
                continue
            position = result.position
            corners = (position.top_left, position.top_right, position.bottom_right, position.bottom_left)
            xs = [point.x for point in corners]
            ys = [point.y for point in corners]
            rect = (min(xs), min(ys), max(xs) - min(xs) + 1, max(ys) - min(ys) + 1)
            barcodes.append(BarcodeData(result.bytes, rect))
        return barcodes

    def detect_barcodes(self, array_original: np.ndarray) -> list[BarcodeData]:
        gray = cv2.cvtColor(array_original, cv2.COLOR_RGB2GRAY)
        equalized = cv2.equalizeHist(gray)

        def detect_enlarged(array: np.ndarray) -> list[BarcodeData]:
            enlarged = cv2.resize(array, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            results = self.get_barcodes(enlarged, formats=QR_FORMATS, only_standard_qr=True)
            height, width = array_original.shape[:2]
            scaled = []
            for barcode in results:
                x, y, w, h = barcode.rect
                left, top = max(0, x // 2), max(0, y // 2)
                right, bottom = min(width, math.ceil((x + w) / 2)), min(height, math.ceil((y + h) / 2))
                scaled.append(BarcodeData(barcode.data, (left, top, right - left, bottom - top)))
            return scaled

        def transform_and_detect(values: DetectionVariant) -> list[BarcodeData]:
            if values is None:
                return self.get_barcodes(array_original)
            try:
                if values == "resize":
                    return detect_enlarged(gray)
                gauss_kernel_size, thres = values
                return self.get_barcodes(
                    _threshold_equalized_gray(equalized, gauss_kernel_size, thres),
                    formats=QR_FORMATS,
                    only_standard_qr=True,
                )
            except Exception:
                return []

        list_of_barcodes = threaded_list(
            transform_and_detect, DETECTION_VARIANTS, max_workers=DETECTION_MAX_WORKERS
        )
        barcodes = sum(list_of_barcodes, [])
        fallback_barcodes = []
        if not any(barcode.data for barcode in barcodes):
            blurred = cv2.GaussianBlur(gray, (0, 0), 1)
            sharpened = cv2.addWeighted(gray, 4, blurred, -3, 0)
            fallback_barcodes = detect_enlarged(sharpened)
            barcodes.extend(fallback_barcodes)
        adaptive_variant = None
        density_binary = None
        if not any(barcode.data for barcode in barcodes):
            for block_size, threshold_c in DETECTION_ADAPTIVE_FALLBACKS:
                thresholded = cv2.adaptiveThreshold(
                    gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, block_size, threshold_c
                )
                if (block_size, threshold_c) == (15, 10):
                    density_binary = thresholded
                results = self.get_barcodes(thresholded, formats=QR_FORMATS, only_standard_qr=True)
                if any(barcode.data for barcode in results):
                    barcodes.extend(results)
                    adaptive_variant = (block_size, threshold_c)
                    break
        red_crop_detected = False
        if not any(barcode.data for barcode in barcodes):
            # A centered 1.5x zoom keeps the decoder's input small. The red
            # channel sometimes preserves display contrast lost in grayscale.
            height, width = array_original.shape[:2]
            crop_height = max(1, round(height * 2 / 3))
            crop_width = max(1, round(width * 2 / 3))
            top, left = (height - crop_height) // 2, (width - crop_width) // 2
            red = array_original[top : top + crop_height, left : left + crop_width, 0]
            thresholded = cv2.adaptiveThreshold(
                red, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 15, 10
            )
            results = self.get_barcodes(thresholded, formats=QR_FORMATS, only_standard_qr=True)
            if any(barcode.data for barcode in results):
                for barcode in results:
                    x, y, w, h = barcode.rect
                    barcodes.append(BarcodeData(barcode.data, (x + left, y + top, w, h)))
                red_crop_detected = True
        density_channel = None
        if density_binary is not None and not any(barcode.data for barcode in barcodes):
            bounds = qr_transition_crop(density_binary)
            if bounds:
                left, top, right, bottom = bounds
                for channel, plane in (
                    ("red", array_original[top:bottom, left:right, 0]),
                    ("gray", gray[top:bottom, left:right]),
                ):
                    enlarged = cv2.resize(plane, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
                    thresholded = cv2.adaptiveThreshold(
                        enlarged, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 5
                    )
                    results = self.get_barcodes(thresholded, formats=QR_FORMATS, only_standard_qr=True)
                    if any(barcode.data for barcode in results):
                        for barcode in results:
                            x, y, w, h = barcode.rect
                            x1, y1 = max(0, x // 2), max(0, y // 2)
                            x2 = min(right - left, math.ceil((x + w) / 2))
                            y2 = min(bottom - top, math.ceil((y + h) / 2))
                            barcodes.append(
                                BarcodeData(barcode.data, (left + x1, top + y1, x2 - x1, y2 - y1))
                            )
                        density_channel = channel
                        break
        if barcodes:
            found_variants = [
                argument
                for barcodes, argument in zip(list_of_barcodes, DETECTION_VARIANTS, strict=False)
                if barcodes
            ]
            if fallback_barcodes:
                found_variants.append("sharpened")
            if adaptive_variant is not None:
                found_variants.append(f"adaptive {adaptive_variant}")
            if red_crop_detected:
                found_variants.append("red crop")
            if density_channel:
                found_variants.append(f"transition-density crop {density_channel}")
            logger.debug("Found barcodes with parameters %s", found_variants)

        return barcodes

    def update_frame(self):
        self.last_selected_barcode = None
        self.frame_counter.append(time.time())
        if time.time() - self.last_display_fps > 10:
            self.last_display_fps = time.time()
            if self.frame_counter[-1] - self.frame_counter[0] > 0:
                logger.debug(
                    f"fps: {len(self.frame_counter) / (self.frame_counter[-1] - self.frame_counter[0])}"
                )

        surface = self.camera_manager.get_image()
        if surface is None:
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

        barcodes = self.detect_barcodes(array_original)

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
