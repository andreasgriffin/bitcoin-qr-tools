import logging
import os
import sys

import mss
import numpy as np
from PyQt6.QtCore import QObject, pyqtSignal, qVersion
from PyQt6.QtGui import QGuiApplication, QImage
from PyQt6.QtMultimedia import QMediaCaptureSession, QScreenCapture, QVideoSink

logger = logging.getLogger(__name__)


def _is_wayland_session() -> bool:
    return sys.platform.startswith("linux") and (
        os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"
        or bool(os.environ.get("WAYLAND_DISPLAY"))
    )


def _rgb_image(image: QImage) -> np.ndarray:
    """Copy a QImage to a tightly packed, height-by-width RGB array."""
    image = image.convertToFormat(QImage.Format.Format_RGB888)
    if image.isNull():
        raise ValueError("Could not convert the captured screen frame")
    pixels = image.constBits().asstring(image.sizeInBytes())
    rows = np.frombuffer(pixels, dtype=np.uint8).reshape(image.height(), image.bytesPerLine())
    return rows[:, : image.width() * 3].reshape(image.height(), image.width(), 3).copy()


class ScreenCamera(QObject):
    capture_error = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self._running = False
        self._failed = False
        self._wayland = False
        self._frame = None
        self._session = None
        self._capture = None
        self._sink = None

    def start(self):
        self.stop()
        self._running = True
        self._failed = False
        self._wayland = _is_wayland_session()
        if not self._wayland:
            return

        if tuple(int(part) for part in qVersion().split(".")[:2]) < (6, 8):
            self._report_error("Screen sharing on Wayland requires Qt 6.8 or newer.")
            return
        if not QGuiApplication.platformName().startswith("wayland"):
            self._report_error(
                "Screen sharing on Wayland requires the Qt Wayland platform. "
                "Restart the application with QT_QPA_PLATFORM=wayland."
            )
            return

        self._session = QMediaCaptureSession(self)
        self._capture = QScreenCapture(self)
        self._sink = QVideoSink(self)
        self._capture.errorOccurred.connect(self._on_capture_error)
        self._sink.videoFrameChanged.connect(self._on_frame)
        self._session.setScreenCapture(self._capture)
        self._session.setVideoSink(self._sink)
        self._capture.start()

    def stop(self):
        self._running = False
        if self._capture is not None:
            self._capture.stop()
        if self._session is not None:
            self._session.setScreenCapture(None)
            self._session.setVideoSink(None)
        for obj in (self._capture, self._sink, self._session):
            if obj is not None:
                obj.deleteLater()
        self._capture = self._sink = self._session = None
        self._frame = None

    def _report_error(self, message: str):
        if not self._running or self._failed:
            return
        self._failed = True
        self._frame = None
        logger.warning("Screen capture failed: %s", message)
        self.capture_error.emit(message)

    def _on_capture_error(self, error, message: str):
        self._report_error(message or "Could not capture the screen.")

    def _on_frame(self, frame):
        if self._running and not self._failed and frame.isValid():
            self._frame = frame

    def get_image(self) -> np.ndarray | None:
        """Return the latest screen frame as RGB, or None while unavailable."""
        if not self._running or self._failed:
            return None
        if self._wayland:
            if self._frame is None:
                return None
            try:
                return _rgb_image(self._frame.toImage())
            except ValueError as e:
                self._report_error(str(e))
                return None

        try:
            with mss.mss() as sct:
                image = np.asarray(sct.grab(sct.monitors[1]))
            return np.ascontiguousarray(image[:, :, [2, 1, 0]])
        except Exception as e:
            self._report_error(str(e) or "Could not capture the screen.")
            return None
