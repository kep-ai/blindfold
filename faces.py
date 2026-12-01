"""Face detection on screenshots. MediaPipe if a model file is available, else OpenCV Haar.

MediaPipe 1.2.3 ships only the Tasks API and no bundled model, so it needs a
`blaze_face_short_range.tflite` file at `redactor/models/` or at $BLINDFOLD_FACE_MODEL.
Without it we fall back to the Haar cascade that ships inside opencv.
The detector is built once and cached.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

import cv2
import numpy as np

Box = tuple[int, int, int, int]  # x, y, w, h in image pixels
FaceDetectorFn = Callable[[np.ndarray], list[Box]]  # BGR image -> boxes

_MODEL_NAME = "blaze_face_short_range.tflite"
_cached: FaceDetectorFn | None = None
backend = "none"


def _mediapipe_detector() -> FaceDetectorFn | None:
    path = os.environ.get("BLINDFOLD_FACE_MODEL") or str(Path(__file__).parent / "models" / _MODEL_NAME)
    if not Path(path).is_file():
        return None
    try:
        import mediapipe as mp
        from mediapipe.tasks import python as mp_python
        from mediapipe.tasks.python import vision

        opts = vision.FaceDetectorOptions(
            base_options=mp_python.BaseOptions(model_asset_path=path),
            min_detection_confidence=0.5,
        )
        det = vision.FaceDetector.create_from_options(opts)
    except Exception:
        return None

    def run(img: np.ndarray) -> list[Box]:
        rgb = np.ascontiguousarray(cv2.cvtColor(img, cv2.COLOR_BGR2RGB))
        res = det.detect(mp.Image(image_format=mp.ImageFormat.SRGB, data=rgb))
        out = []
        for d in res.detections:
            b = d.bounding_box
            out.append((int(b.origin_x), int(b.origin_y), int(b.width), int(b.height)))
        return out

    return run


def _haar_detector() -> FaceDetectorFn | None:
    cascade = cv2.CascadeClassifier(str(Path(cv2.data.haarcascades) / "haarcascade_frontalface_default.xml"))
    if cascade.empty():
        return None

    def run(img: np.ndarray) -> list[Box]:
        h, w = img.shape[:2]
        scale = min(1.0, 640.0 / w)
        small = cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA) if scale < 1 else img
        gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
        faces = cascade.detectMultiScale(gray, scaleFactor=1.2, minNeighbors=8, minSize=(24, 24))
        return [(int(x / scale), int(y / scale), int(fw / scale), int(fh / scale)) for x, y, fw, fh in faces]

    def relaxed(crop: np.ndarray) -> list[Box]:
        """For a crop already known to be an <img>: upscale and use looser settings."""
        h, w = crop.shape[:2]
        scale = max(1.0, 320.0 / min(h, w))
        big = cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC) if scale > 1 else crop
        gray = cv2.cvtColor(big, cv2.COLOR_BGR2GRAY)
        faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=4, minSize=(48, 48))
        return [(int(x / scale), int(y / scale), int(fw / scale), int(fh / scale)) for x, y, fw, fh in faces]

    run.relaxed = relaxed  # type: ignore[attr-defined]
    return run


def default_detector() -> FaceDetectorFn:
    global _cached, backend
    if _cached is None:
        det = _mediapipe_detector()
        backend = "mediapipe" if det else "none"
        if det is None:
            det = _haar_detector()
            backend = "opencv-haar" if det else "none"
        _cached = det or (lambda img: [])
    return _cached


def detect_in_images(img: np.ndarray, detector: FaceDetectorFn, img_boxes: list) -> list[Box]:
    """Second pass on each <img> element's bbox (faces in small photos are missed at full-page scale).
    Only runs for detectors exposing a `.relaxed` crop detector (the default Haar one)."""
    relaxed = getattr(detector, "relaxed", None)
    if relaxed is None:
        return []
    H, W = img.shape[:2]
    out: list[Box] = []
    for b in img_boxes:
        x0, y0 = max(0, int(b.x)), max(0, int(b.y))
        x1, y1 = min(W, int(b.x + b.w)), min(H, int(b.y + b.h))
        if x1 - x0 < 24 or y1 - y0 < 24:
            continue
        for fx, fy, fw, fh in relaxed(img[y0:y1, x0:x1]):
            out.append((x0 + fx, y0 + fy, fw, fh))
    return out


def merge_boxes(boxes: list[Box]) -> list[Box]:
    """Drop boxes mostly contained in an already kept (larger) box."""
    kept: list[Box] = []
    for b in sorted(boxes, key=lambda t: -t[2] * t[3]):
        x, y, w, h = b
        dup = False
        for kx, ky, kw, kh in kept:
            ix = max(0, min(x + w, kx + kw) - max(x, kx))
            iy = max(0, min(y + h, ky + kh) - max(y, ky))
            if ix * iy > 0.5 * w * h:
                dup = True
                break
        if not dup:
            kept.append(b)
    return kept


def blur_boxes(img: np.ndarray, boxes: list[Box], pad: float = 0.15) -> None:
    """Irreversibly blur (mosaic + gaussian) each box, in place."""
    H, W = img.shape[:2]
    for x, y, w, h in boxes:
        x0, y0 = max(0, int(x - w * pad)), max(0, int(y - h * pad))
        x1, y1 = min(W, int(x + w * (1 + pad))), min(H, int(y + h * (1 + pad)))
        if x1 <= x0 or y1 <= y0:
            continue
        roi = img[y0:y1, x0:x1]
        small = cv2.resize(roi, (max(1, (x1 - x0) // 16), max(1, (y1 - y0) // 16)), interpolation=cv2.INTER_AREA)
        mosaic = cv2.resize(small, (x1 - x0, y1 - y0), interpolation=cv2.INTER_NEAREST)
        img[y0:y1, x0:x1] = cv2.GaussianBlur(mosaic, (0, 0), 6)
