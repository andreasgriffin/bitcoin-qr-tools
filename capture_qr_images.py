"""Preview a camera or screen source and save frames for QR detection benchmarks."""

import argparse
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import numpy as np
from PIL import Image
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QCloseEvent, QImage, QPixmap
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

from bitcoin_qr_tools.gui.camera_manager import CameraManager
from bitcoin_qr_tools.gui.qt_camera import QtCamera
from bitcoin_qr_tools.screen_camera import ScreenCamera


def save_frame(frame: np.ndarray, output_dir: Path) -> Path:
    """Save an RGB frame as a PNG without replacing an existing file."""
    output_dir.mkdir(parents=True, exist_ok=True)
    while True:
        path = output_dir / f"{uuid4()}.png"
        try:
            file = path.open("xb")
        except FileExistsError:
            continue
        try:
            with file:
                Image.fromarray(frame).save(file, format="PNG")
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return path


class CaptureWindow(QWidget):
    MAX_PENDING_FRAMES = 128

    def __init__(self, output_dir: Path, fps: float = 2.0):
        super().__init__()
        self.output_dir = output_dir
        self.recording = True
        self.saved_frames = 0
        self.pending: set[Future[Path]] = set()
        self.writer = ThreadPoolExecutor(max_workers=1)
        self.frame_signal = None
        self.last_preview = 0.0
        self.next_capture = 0.0
        self.setWindowTitle("Capture QR benchmark images")
        self.resize(800, 600)

        self.preview = QLabel("Waiting for a frame…")
        self.preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview.setMinimumSize(640, 480)
        self.source = QComboBox()
        self.fps = QDoubleSpinBox()
        self.fps.setRange(0.1, 120.0)
        self.fps.setDecimals(2)
        self.fps.setSingleStep(0.5)
        self.fps.setValue(fps)
        self.fps.valueChanged.connect(self.on_fps_changed)
        self.record_button = QPushButton("Pause recording")
        self.record_button.clicked.connect(self.toggle_recording)
        self.status = QLabel(f"Recording to {output_dir}")
        self.status.setWordWrap(True)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Source:"))
        controls.addWidget(self.source, 1)
        controls.addWidget(QLabel("Frames per second:"))
        controls.addWidget(self.fps)
        controls.addWidget(self.record_button)
        layout = QVBoxLayout(self)
        layout.addWidget(self.preview, 1)
        layout.addLayout(controls)
        layout.addWidget(self.status)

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

    def on_fps_changed(self, _fps: float):
        self.next_capture = 0.0

    def toggle_recording(self):
        self.recording = not self.recording
        if self.recording:
            self.next_capture = 0.0
        self.record_button.setText("Pause recording" if self.recording else "Resume recording")
        self.status.setText("Recording" if self.recording else "Paused")

    def stop_recording(self, message: str):
        self.recording = False
        self.record_button.setText("Resume recording")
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
                self.writer.submit(save_frame, np.ascontiguousarray(frame).copy(), self.output_dir)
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
