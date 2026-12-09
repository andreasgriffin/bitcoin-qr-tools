# QR localization experiment

The scanner's existing passes can miss a small QR code even when it is visible
in the frame. This experiment uses local transition density to suggest one
region for another ZXing scan. It is a fallback: all existing scans run first.

The fallback reuses the existing 15/10 adaptive threshold, finds black/white
edges with a 3×3 morphological gradient, and scores 96×96 windows using a box
filter. Around the highest-scoring window it takes a roughly 154×154 pixel crop
(clipped to the frame). It enlarges the red channel by 2×, applies adaptive
threshold 21/5, and asks ZXing to decode a standard QR code. If that fails it
tries the grayscale crop. A successful result's rectangle is translated and
scaled back to the original frame. This detects texture, not QR codes: text or
other detail can be selected instead, and a fixed window may not suit every
camera or QR size.

## Initial paired results

The existing scanner at commit `eff94ae` and the initial density implementation were run
on the same frames, alternating their order per image. Image loading was
excluded; OpenCV used one thread and the scanner's existing three-worker setup
was retained. The host was Linux x86-64, Python 3.14.10, OpenCV 4.14.0 and
ZXing-C++ 3.2.1. Times are process CPU and wall time per frame, not per
successful decode.

| Capture set | Existing detections | New detections | Existing CPU ms | New CPU ms | Existing wall ms | New wall ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 800 | 217/507 | 227/507 | 36.36 | 37.83 | 20.10 | 21.46 |
| 800 jade | 43/87 | 49/87 | 33.32 | 34.20 | 19.48 | 20.34 |

There were 16 newly detected frames, no lost frames and no changes to the
selected payload on frames both scanners decoded. All 16 new payloads passed
UR fragment structural validation; no complete animated payload or independent
ground truth was available to validate them end to end. The capture sets are
correlated video frames and the times are machine-dependent, so these numbers
should not be interpreted as universal scan rates or latency guarantees.

## Other prototypes

On the 290 `800` and 44 `800 jade` frames missed by the baseline, exploratory
prototypes produced these results. Their timings are CPU time **per missed
frame** and are not directly comparable with the paired totals above.

| Prototype | 800 extra / ms | 800 jade extra / ms |
| --- | ---: | ---: |
| Nested contours, geometric grouping, crop and decode | 0 / 9.16 | 0 / 7.44 |
| Horizontal/vertical 1:1:3:1:1 runs, geometric grouping, crop and decode | 1 / 20.31 | 0 / 13.78 |
| OpenCV QR detector, perspective correction and ZXing | 0 / 12.62 | 0 / 9.67 |
| Multiscale transition-density crops, unenhanced and enlarged | 2 / 8.21 | 0 / 6.88 |

These are particular prototype implementations and parameter choices, not a
comprehensive evaluation of the underlying techniques. Global row and column
projections were not separately tested. The selected density-based method
instead uses local windows, plus thresholding of the enlarged crop. Its
parameters were selected using these same captures, so additional unseen
captures would be needed to evaluate generalization.

## Reproduce the paired comparison

```sh
poetry run python tools/compare_qr_scanners.py /path/to/800 --ref eff94ae
poetry run python tools/compare_qr_scanners.py '/path/to/800 jade' --ref eff94ae
```

The comparison tool prints aggregate counts and timing only. It does not save
payloads. It compares the working tree with the specified local Git revision;
run it from the repository root with that revision available.

## Removing existing passes

A follow-up ablation ran complete pipelines on all 594 frames. Each variant
removed one existing pass while retaining the transition-density fallback; the
original and variants were run on the same image with their execution order
rotated. CPU and wall timings exclude image loading, and are in milliseconds
per frame. Each row's lost count is relative to the full scanner on that same
frame. Every run had zero pipeline exceptions and zero changes to the selected
payload on frames both pipelines decoded.

| Removed pass | 800 detections / lost | 800 jade detections / lost | All CPU ms/frame | All wall ms/frame |
| --- | ---: | ---: | ---: | ---: |
| None: full scanner | 227 / 0 | 49 / 0 | 33.89 | 19.26 |
| Density fallback | 217 / 10 | 43 / 6 | 32.92 | 18.25 |
| Original scan | 227 / 0 | 49 / 0 | 27.15 | 17.86 |
| 2× grayscale enlargement | 222 / 5 | 49 / 0 | 30.43 | 19.30 |
| Equalized blur 5, threshold 11 | 227 / 0 | 49 / 0 | 31.05 | 19.18 |
| Equalized blur 5, threshold 21 | 227 / 0 | 49 / 0 | 30.47 | 19.10 |
| Equalized blur 3, threshold 11 | 225 / 2 | 49 / 0 | 31.04 | 19.34 |
| All three equalized scans | 225 / 2 | 49 / 0 | 23.17 | 18.87 |
| Sharpened 2× grayscale fallback | 195 / 32 | 49 / 0 | 30.97 | 16.28 |
| Adaptive 15/10 decoding | 221 / 6 | 45 / 4 | 33.74 | 19.24 |
| Adaptive 31/10 decoding | 216 / 11 | 43 / 6 | 33.77 | 19.09 |
| Both adaptive decodings | 210 / 17 | 39 / 10 | 33.46 | 18.87 |
| Centered red crop | 226 / 1 | 49 / 0 | 33.42 | 18.77 |
| All except original and density | 129 / 98 | 30 / 19 | 14.76 | 14.77 |

For ablations of adaptive decoding, thresholding 15/10 was still computed
because the density fallback needs it. The minimal-pipeline experiment also
still computed the unused equalization and 31/10 threshold, so its timing is
not an optimized implementation of that pipeline. The original scan searches
all barcode formats; the other scans intentionally accept only standard QR
codes. Its apparent redundancy on this QR corpus therefore does not justify
removing it for general barcode support.

Because two individually redundant passes could still cover one another, a
separate paired run removed **both** equalized blur-5 passes together. It found
227/507 and 49/87, with no lost detections and no selected payload changes.
Across all frames, CPU fell from 35.12 to 28.00 ms/frame (20.3%); wall time
fell from 20.02 to 19.39 ms/frame (3.1%). These timings come from that separate
paired run, so they should be compared with each other, not with individual
rows from the previous table.

A further paired run disabled the density fallback in both pipelines. Removing
both blur-5 passes then also preserved all 217 and 43 detections and selected
payloads. Thus this corpus shows that the two blur-5 passes overlap with the
remaining *older* passes; it does not demonstrate that the new density fallback
replaces their unique detections. Removing them is a candidate optimization,
but their behavior on other cameras, barcode sizes, and lighting is untested.
The final branch removes the two blur-5 passes.

## Final branch compared with main

A final paired run compared main (`eff94ae`) with the density fallback and both
blur-5 passes removed. Each image was loaded once, the order alternated, and
OpenCV used one thread. CPU is process time, including all decoder workers;
wall time is elapsed scan time.

| Capture set | Frames | Main detections | Branch detections | Main CPU ms/frame | Branch CPU ms/frame | Main wall ms/frame | Branch wall ms/frame |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 800 | 507 | 217 | 227 | 36.29 | 29.76 | 19.98 | 20.58 |
| 800 jade | 87 | 43 | 49 | 32.36 | 26.84 | 18.63 | 19.17 |
| Total | 594 | 260 | 276 | 35.72 | 29.33 | 19.78 | 20.37 |

There were no lost detections and no changes to selected payloads. The 16 new
decodes passed UR fragment structural validation; complete payloads were not
available for end-to-end validation. These correlated captures do not establish
that other devices or lighting conditions will have no loss. In this run CPU
time fell by about 18%, while mean wall time rose by about 3%.
