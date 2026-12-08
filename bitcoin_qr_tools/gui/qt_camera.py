"""Capture frames from the same Qt device used to label the camera."""

import numpy as np
from PyQt6.QtGui import QImage
from PyQt6.QtMultimedia import QCamera, QCameraDevice, QMediaCaptureSession, QVideoFrame, QVideoSink


class QtCamera:
    def __init__(self, device: QCameraDevice, identifier: str):
        self.identifier = identifier
        self.device = device
        self._camera = QCamera(device)
        self._session = QMediaCaptureSession()
        self._sink = QVideoSink()
        self._session.setCamera(self._camera)
        self._session.setVideoSink(self._sink)
        self._sink.videoFrameChanged.connect(self._on_frame)
        self._camera.errorOccurred.connect(self._on_error)
        self._frame: np.ndarray | None = None
        self._error: str | None = None
        self._capture_failed = False

    def _on_frame(self, frame: QVideoFrame):
        image = frame.toImage().convertToFormat(QImage.Format.Format_RGB888)
        if image.isNull():
            return
        data = image.constBits()
        data.setsize(image.sizeInBytes())
        rows = np.frombuffer(data, dtype=np.uint8).reshape(image.height(), image.bytesPerLine())
        self._frame = rows[:, : image.width() * 3].reshape(image.height(), image.width(), 3).copy()
        self._capture_failed = False
        self._error = None

    def _on_error(self, error, message: str):
        if error != QCamera.Error.NoError:
            self._capture_failed = True
            self._error = message or "Could not capture camera frames"

    def start(self):
        self._frame = None
        self._error = None
        self._capture_failed = False
        self._camera.start()

    def stop(self):
        self._camera.stop()
        self._frame = None

    def get_image(self) -> np.ndarray | None:
        if self._error:
            raise RuntimeError(self._error)
        return self._frame
