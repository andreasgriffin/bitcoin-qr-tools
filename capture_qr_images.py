"""Preview a camera or screen source and save frames for QR detection benchmarks."""

import argparse
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import cv2
import numpy as np
from PIL import Image
from PyQt6.QtCore import QEvent, QObject, Qt, QTimer
from PyQt6.QtGui import QCloseEvent, QImage, QKeyEvent, QKeySequence, QPixmap, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from bitcoin_qr_tools.cv2camera import CV2Camera
from bitcoin_qr_tools.gui.camera_manager import CameraManager
from bitcoin_qr_tools.gui.qt_camera import QtCamera
from bitcoin_qr_tools.screen_camera import ScreenCamera


def save_frame(frame: np.ndarray, output_dir: Path, captured_at: datetime | None = None) -> Path:
    """Save an RGB frame as a timestamped PNG without replacing an existing file."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = (captured_at or datetime.now(UTC)).astimezone(UTC)
    basename = timestamp.strftime("%Y%m%dT%H%M%S.%fZ")
    suffix = 0
    while True:
        path = output_dir / f"{basename}{f'_{suffix}' if suffix else ''}.png"
        try:
            file = path.open("xb")
        except FileExistsError:
            suffix += 1
            continue
        try:
            with file:
                Image.fromarray(frame).save(file, format="PNG")
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return path


# Start with a modest increase over 640 × 480 to avoid expensive full-resolution capture.
DEFAULT_RESOLUTION = (800, 600)
CAMERA_RESOLUTIONS = [(640, 480), (800, 600), (1024, 768), (1280, 720), (1280, 960), (1920, 1080)]


def set_camera_resolution(camera: CV2Camera | QtCamera, width: int, height: int) -> None:
    """Request a camera mode; the preview displays the dimensions actually received."""
    if isinstance(camera, QtCamera):
        formats = camera.device.videoFormats()
        formats = [f for f in formats if f.resolution().width() > 0 and f.resolution().height() > 0]
        if not formats:
            return
        # Prefer an exact match; otherwise use the closest reported dimensions.
        best = min(
            formats,
            key=lambda f: (
                abs(f.resolution().width() / width - 1) + abs(f.resolution().height() / height - 1),
                -f.maxFrameRate(),
            ),
        )
        camera._camera.stop()
        camera._camera.setCameraFormat(best)
        camera._frame = None
        camera._camera.start()
    elif camera._cam is not None:
        camera._cam.set(cv2.CAP_PROP_FRAME_WIDTH, width)
        camera._cam.set(cv2.CAP_PROP_FRAME_HEIGHT, height)


class CaptureWindow(QWidget):
    MAX_PENDING_FRAMES = 128

    def __init__(self, output_dir: Path, fps: float = 2.0):
        super().__init__()
        self.output_dir = output_dir
        self.recording = False
        self.saved_frames = 0
        self.pending: set[Future[Path]] = set()
        self.writer = ThreadPoolExecutor(max_workers=1)
        self.frame_signal = None
        self.last_preview = 0.0
        self.next_capture = 0.0
        self.configured_camera = None
        self.setWindowTitle("Capture QR benchmark images")
        self.resize(800, 600)

        self.preview = QLabel("Waiting for a frame…")
        self.preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview.setMinimumSize(640, 480)
        self.source = QComboBox()
        self.frame_size = QLabel("Frame: waiting")
        self.resolution = QComboBox()
        for width, height in CAMERA_RESOLUTIONS:
            self.resolution.addItem(f"{width} × {height}", (width, height))
        self.resolution.setCurrentIndex(CAMERA_RESOLUTIONS.index(DEFAULT_RESOLUTION))
        self.resolution.currentIndexChanged.connect(self.on_resolution_changed)
        self.fps = QDoubleSpinBox()
        self.fps.setRange(0.1, 120.0)
        self.fps.setDecimals(2)
        self.fps.setSingleStep(0.5)
        self.fps.setValue(fps)
        self.fps.valueChanged.connect(self.on_fps_changed)
        self.fps.installEventFilter(self)
        self.fps.lineEdit().installEventFilter(self)
        self.record_button = QPushButton("Start recording (Space)")
        self.record_button.clicked.connect(self.toggle_recording)
        self.indicator = QLabel()
        self.indicator.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.update_recording_indicator()
        self.status = QLabel(f"Ready to save to {output_dir}")
        self.status.setWordWrap(True)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Source:"))
        controls.addWidget(self.source, 1)
        controls.addWidget(self.record_button)
        settings = QHBoxLayout()
        settings.addWidget(QLabel("Camera resolution:"))
        settings.addWidget(self.resolution)
        settings.addWidget(self.frame_size, 1)
        settings.addWidget(QLabel("Frames saved per second:"))
        settings.addWidget(self.fps)
        layout = QVBoxLayout(self)
        layout.addWidget(self.indicator)
        layout.addWidget(self.preview, 1)
        layout.addLayout(controls)
        layout.addLayout(settings)
        layout.addWidget(self.status)

        self.shortcut = QShortcut(QKeySequence("Space"), self)
        self.shortcut.setAutoRepeat(False)
        self.shortcut.activated.connect(self.toggle_recording)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_frame)
        self.manager = CameraManager(self.source, self)
        self.manager.camera_changed.connect(self.source_changed)
        self.manager.status_message.connect(self.status.setText)
        self.manager.start()
        self.source_changed()

    def source_changed(self):
        self.next_capture = 0.0
        if self.frame_signal is not None:
            self.frame_signal.disconnect(self.on_source_frame)
            self.frame_signal = None
        self.preview.setText("Waiting for a frame…")
        camera = self.manager.current_camera
        self.frame_size.setText("Frame: waiting")
        self.resolution.setEnabled(isinstance(camera, (CV2Camera, QtCamera)))
        if camera is not self.configured_camera:
            self.configured_camera = camera
            self.apply_resolution()
        if isinstance(camera, QtCamera):
            self.frame_signal = camera._sink.videoFrameChanged
        elif isinstance(camera, ScreenCamera) and camera._wayland and camera._sink is not None:
            self.frame_signal = camera._sink.videoFrameChanged
        if self.frame_signal is not None:
            # CameraManager's own handler updates the frame before this slot runs.
            self.frame_signal.connect(self.on_source_frame)
        # OpenCV sources provide frames when read. X11 screen capture has no
        # frame events, so sample it at approximately 30 Hz.
        self.timer.start(
            33 if self.frame_signal is not None or camera is None or isinstance(camera, ScreenCamera) else 0
        )

    def apply_resolution(self):
        camera = self.manager.current_camera
        selected = self.resolution.currentData()
        if isinstance(camera, (CV2Camera, QtCamera)) and selected is not None:
            width, height = selected
            set_camera_resolution(camera, width, height)
            self.manager.set_detection_brightness(camera)

    def on_resolution_changed(self, _index: int):
        self.next_capture = 0.0
        self.frame_size.setText("Frame: waiting")
        self.apply_resolution()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        # The spin box's editor normally consumes Space before QShortcut sees it.
        if isinstance(event, QKeyEvent) and event.key() == Qt.Key.Key_Space:
            if event.type() == QEvent.Type.KeyPress and not event.isAutoRepeat():
                self.toggle_recording()
            if event.type() in (QEvent.Type.ShortcutOverride, QEvent.Type.KeyPress, QEvent.Type.KeyRelease):
                event.accept()
                return True
        return super().eventFilter(watched, event)

    def on_fps_changed(self, _fps: float):
        self.next_capture = 0.0

    def update_recording_indicator(self):
        self.indicator.setText("● RECORDING" if self.recording else "STOPPED")
        color = "#b91c1c" if self.recording else "#374151"
        self.indicator.setStyleSheet(
            f"background-color: {color}; color: white; font-size: 20px; font-weight: bold; padding: 10px;"
        )
        self.record_button.setText("Stop recording (Space)" if self.recording else "Start recording (Space)")

    def toggle_recording(self):
        self.recording = not self.recording
        if self.recording:
            self.next_capture = 0.0
        self.update_recording_indicator()
        self.status.setText("Recording" if self.recording else "Stopped")

    def stop_recording(self, message: str):
        self.recording = False
        self.update_recording_indicator()
        self.status.setText(message)
        print(message, file=sys.stderr, flush=True)

    def check_saved_frames(self):
        for future in list(self.pending):
            if not future.done():
                continue
            self.pending.remove(future)
            try:
                future.result()
            except Exception as error:
                self.stop_recording(f"Recording stopped: could not save image: {error}")
            else:
                self.saved_frames += 1

    def on_source_frame(self, _frame):
        self.capture_frame()

    def update_frame(self):
        self.check_saved_frames()
        if self.frame_signal is None:
            self.capture_frame()
        elif self.recording:
            self.status.setText(f"Recording: {self.saved_frames} saved, {len(self.pending)} pending")

    def capture_frame(self):
        frame = self.manager.get_image()
        if frame is None:
            return
        height, width = frame.shape[:2]
        self.frame_size.setText(f"Frame: {width} × {height}")
        now = time.monotonic()
        if self.recording and now >= self.next_capture:
            self.check_saved_frames()
            if not self.recording:
                return
            if len(self.pending) >= self.MAX_PENDING_FRAMES:
                self.stop_recording("Recording stopped: image writer could not keep up")
                return
            self.next_capture = now + 1.0 / self.fps.value()
            self.pending.add(
                self.writer.submit(
                    save_frame,
                    np.ascontiguousarray(frame).copy(),
                    self.output_dir,
                    datetime.now(UTC),
                )
            )
            self.status.setText(f"Recording: {self.saved_frames} saved, {len(self.pending)} pending")
        # Preview updates are rate-limited independently of image capture.
        if now - self.last_preview >= 0.1:
            self.last_preview = now
            rgb = np.ascontiguousarray(frame)
            height, width = rgb.shape[:2]
            image = QImage(rgb.data, width, height, rgb.strides[0], QImage.Format.Format_RGB888)
            self.preview.setPixmap(
                QPixmap.fromImage(image).scaled(
                    self.preview.size(),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self.timer.stop()
        self.manager.close()
        self.writer.shutdown(wait=True)
        self.check_saved_frames()
        super().closeEvent(event)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, default=Path("qr-captures"), help="Directory for PNG images"
    )
    parser.add_argument(
        "--fps", type=float, default=2.0, help="Frames to save per second (0.1–120; default: 2)"
    )
    args = parser.parse_args()
    if not 0.1 <= args.fps <= 120:
        parser.error("--fps must be between 0.1 and 120")
    app = QApplication([sys.argv[0]])
    window = CaptureWindow(args.output_dir, fps=args.fps)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
