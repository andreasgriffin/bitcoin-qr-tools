from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock

import cv2
import numpy as np
import segno
from PyQt6.QtGui import QColor, QImage

from bitcoin_qr_tools.gui.video_widget import VideoWidget
from bitcoin_qr_tools.screen_camera import ScreenCamera, _rgb_image


def test_qimage_conversion_handles_padding_and_rgb_order():
    image = QImage(3, 2, QImage.Format.Format_RGB888)
    image.fill(0)
    image.setPixelColor(2, 1, QColor(12, 34, 56))
    result = _rgb_image(image)
    assert result.shape == (2, 3, 3)
    assert result.flags.c_contiguous
    assert result[1, 2].tolist() == [12, 34, 56]


def test_wayland_capture_lifecycle_and_unmirrored_qr(monkeypatch):
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera._is_wayland_session', lambda: True)
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.qVersion', lambda: '6.8.0')
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.QGuiApplication',
                        SimpleNamespace(platformName=lambda: 'wayland'))
    session, capture, sink = Mock(), Mock(), Mock()
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.QMediaCaptureSession', lambda parent: session)
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.QScreenCapture', lambda parent: capture)
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.QVideoSink', lambda parent: sink)
    camera = ScreenCamera()
    camera.start()
    session.setScreenCapture.assert_called_once_with(capture)
    session.setVideoSink.assert_called_once_with(sink)
    capture.start.assert_called_once()
    assert camera.get_image() is None

    # A real QR image verifies orientation all the way through OpenCV's detector.
    qr = segno.make('bitcoin:screen', micro=False)
    buf = BytesIO()
    qr.save(buf, kind='png', scale=6, border=4)
    image = QImage.fromData(buf.getvalue())
    camera._on_frame(SimpleNamespace(isValid=lambda: True, toImage=lambda: image))
    rgb = camera.get_image()
    codes = VideoWidget.get_barcodes(SimpleNamespace(pyzbar=None, cv2=cv2), rgb)
    assert [code.data for code in codes] == [b'bitcoin:screen']
    camera.stop()
    capture.stop.assert_called_once()
    assert camera.get_image() is None


def test_wayland_errors_report_once_and_ignore_stale_frames(monkeypatch):
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera._is_wayland_session', lambda: True)
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.qVersion', lambda: '6.8.0')
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.QGuiApplication',
                        SimpleNamespace(platformName=lambda: 'xcb'))
    camera = ScreenCamera()
    errors = []
    camera.capture_error.connect(errors.append)
    camera.start()
    assert len(errors) == 1
    assert 'QT_QPA_PLATFORM=wayland' in errors[0]
    camera._on_frame(SimpleNamespace(isValid=lambda: True))
    assert camera.get_image() is None
    camera._report_error('another error')
    assert len(errors) == 1
    camera.stop()


def test_x11_capture_error_is_not_retried_every_frame(monkeypatch):
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera._is_wayland_session', lambda: False)
    grab = Mock(side_effect=RuntimeError('XGetImage() failed'))
    monkeypatch.setattr('bitcoin_qr_tools.screen_camera.mss.mss', grab)
    camera = ScreenCamera()
    errors = []
    camera.capture_error.connect(errors.append)
    camera.start()
    assert camera.get_image() is None
    assert camera.get_image() is None
    assert errors == ['XGetImage() failed']
    grab.assert_called_once()
    camera.stop()
