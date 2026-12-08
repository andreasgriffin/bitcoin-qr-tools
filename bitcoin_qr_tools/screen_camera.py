import mss
import numpy as np


class ScreenCamera:
    def __init__(self):
        pass

    def start(self):
        pass

    def stop(self):
        pass

    def get_image(self) -> np.ndarray:
        """Return the mirrored screen as a height-by-width RGB array."""
        with mss.mss() as sct:
            monitor = sct.monitors[1]  # capture the first monitor
            sct_img = sct.grab(monitor)

        image = np.array(sct_img)

        # Convert BGRA to RGB by reordering the channels
        image = image[:, :, [2, 1, 0]]  # Rearrange BGR to RGB

        return np.ascontiguousarray(image[:, ::-1])

    def __del__(self):
        self.stop()
