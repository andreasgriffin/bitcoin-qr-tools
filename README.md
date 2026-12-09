# Bitcoin qr tools

* `BitcoinVideoWidget` recognizes (and classifies)  **blazingly fast**  
  * Addresses  (also BIP21 with amount)
  * Transactions (also base43 electrum encoding)
  * PSBT
  * Xpub
  * Descriptor
  * Partial descriptors (Specter DIY) (finger print , derivation, xpub)
  * TxId
  * SignerInfo(s) for Hardware Signer Exports (Wallet Export)
  * Animated QR Codes (BBQR), used by Coldcard
  * Animated QR Codes ([UR](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md)), used by Foundation Passport, Keystone
  * Animated QR Codes used by Specter DIY
  * SignMessageRequest  (supports `signmessage m/84h/1h/0h/0/5 ascii:hello` and the json format https://coldcard.com/docs/message-signing/)
* Recognizes (and classifies)  **blazingly fast**  
* Animated QR Code generation via  `UnifiedEncoder.generate_fragments_for_qr()`
  * For BBQR, UR, and Specter DIY
* QR Code Widgets, via the widgets `QRCodeWidget`,  `QRCodeWidgetSVG`

### Demo

Run the demo with

```
python demo_reader.py
```

### Screen capture on Linux

On Wayland, selecting **Screen** opens the desktop's screen-sharing dialog. Choose the
screen or window containing the QR code and allow sharing. This requires Qt 6.8 or
newer, the FFmpeg Qt Multimedia backend, PipeWire, and an XDG Desktop Portal with
screencast support (such as the KDE portal). The application must use Qt's Wayland
platform; if it starts under XWayland, restart it with `QT_QPA_PLATFORM=wayland`.

On X11, the screen source captures the first monitor directly.

### Capture images for detection benchmarks

Run `poetry run python capture_qr_images.py` and choose a camera or screen.
The tool requests 800 × 600 by default; use the camera resolution selector to
try other sizes. The actual frame size is displayed next to the selector because
cameras may not support every requested mode. OpenCV cameras use the same
default hardware brightness as the scanner when supported. Press Space or click **Start recording**
to capture unmodified PNGs at 2 frames
per second in `qr-captures/`. The recording indicator stays visible while
capturing; press Space again to stop. Adjust the rate in the window or pass
`--fps 5` when starting. The actual rate is limited by the source and capture
speed. Close the window when finished; pending images are saved before exit.
Use `--output-dir PATH` to choose another directory. Filenames contain the UTC
capture timestamp, with a suffix for collisions, and existing files are never
overwritten. Recording stops with an error if the disk cannot keep up or a write
fails. X11 screen capture is sampled at roughly 30 Hz.

To benchmark a saved image, run:

```sh
poetry run python tools/benchmark_qr_detection.py --image qr-captures/IMAGE.png
```

### QR detection

The scanner uses ZXing-C++ on the original frame and several transformed
variants in parallel to improve detection in difficult conditions. The
benchmark in `tools/benchmark_qr_detection.py` compares detection workloads.

### Detection even in bad light contitions and bad camera

![screenshot](docs/bad-light.png)

### Automatic image enhancement for bright hardware signer screens

![screenshot](docs/enhanced.png)

# Install package

### From pypi

```shell
pip install bitcoin_qr_tools
```

### From git

* Setup poetry and install dependencies 
  
  ```sh
  curl -sSL https://install.python-poetry.org | python3 -  # see https://python-poetry.org/docs/master/#installing-with-the-official-installer
  poetry config virtualenvs.in-project true
  poetry install
  ```

* Run  
  
  ```sh
  poetry shell
  python -m bitcoin_qr_tools
  ```

# Licences

The python files in *bitcoin_qr_tools*  are under the [GPL3](LICENSE).

The folder *bitcoin_qr_tools/ur* is from https://github.com/Foundation-Devices/foundation-ur-py  and under   [BSD-2-Clause Plus Patent License](ur/LICENSE).

The folder *bitcoin_qr_tools/urtypes* from https://github.com/selfcustody/urtypes  is under  [MIT](urtypes/LICENSE.md).
