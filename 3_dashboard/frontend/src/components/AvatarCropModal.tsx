import React, { useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "./Icons";

interface Props {
  file: File;
  saving: boolean;
  onCancel: () => void;
  onConfirm: (blob: Blob) => void;
}

const STAGE_SIZE = 280;
const CROP_RADIUS = 116;
const OUTPUT_SIZE = 320;
const MIN_ZOOM = 1;
const MAX_ZOOM = 3;

export const AvatarCropModal: React.FC<Props> = ({ file, saving, onCancel, onConfirm }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const previewRef = useRef<HTMLCanvasElement | null>(null);
  const bitmapRef = useRef<ImageBitmap | null>(null);

  const [ready, setReady] = useState(false);
  const [loadErr, setLoadErr] = useState("");
  const [zoom, setZoom] = useState(1);
  const [rotation, setRotation] = useState(0); // 0, 90, 180, 270
  const [flipX, setFlipX] = useState(false);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef<{ px: number; py: number; ox: number; oy: number } | null>(null);

  // Decode selected File via createImageBitmap (zero blob:/data: URLs -> 100% strict CSP default-src 'self')
  useEffect(() => {
    let alive = true;
    setReady(false);
    setLoadErr("");
    createImageBitmap(file)
      .then((bmp) => {
        if (!alive) {
          bmp.close();
          return;
        }
        bitmapRef.current?.close();
        bitmapRef.current = bmp;
        setZoom(1);
        setRotation(0);
        setFlipX(false);
        setOffset({ x: 0, y: 0 });
        setReady(true);
      })
      .catch(() => {
        if (alive) setLoadErr("Could not read image. Please choose a valid PNG, JPG, or WEBP file.");
      });

    return () => {
      alive = false;
      if (bitmapRef.current) {
        bitmapRef.current.close();
        bitmapRef.current = null;
      }
    };
  }, [file]);

  // Escape to close
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving) onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel, saving]);

  const computeDims = useCallback(
    (z: number, rot: number) => {
      const bmp = bitmapRef.current;
      if (!bmp) return { drawW: STAGE_SIZE, drawH: STAGE_SIZE, maxX: 0, maxY: 0 };
      const swapped = rot % 180 !== 0;
      const effW = swapped ? bmp.height : bmp.width;
      const effH = swapped ? bmp.width : bmp.height;
      const cropDiameter = CROP_RADIUS * 2;
      const baseScale = Math.max(cropDiameter / effW, cropDiameter / effH);
      const scale = baseScale * z;
      const drawW = bmp.width * scale;
      const drawH = bmp.height * scale;
      const visW = swapped ? drawH : drawW;
      const visH = swapped ? drawW : drawH;
      const maxX = Math.max(0, (visW - cropDiameter) / 2);
      const maxY = Math.max(0, (visH - cropDiameter) / 2);
      return { drawW, drawH, maxX, maxY };
    },
    []
  );

  const clampOffset = useCallback(
    (nx: number, ny: number, z: number, rot: number) => {
      const { maxX, maxY } = computeDims(z, rot);
      return {
        x: Math.max(-maxX, Math.min(maxX, nx)),
        y: Math.max(-maxY, Math.min(maxY, ny)),
      };
    },
    [computeDims]
  );

  // Re-clamp whenever zoom or rotation changes
  useEffect(() => {
    if (!ready) return;
    setOffset((prev) => clampOffset(prev.x, prev.y, zoom, rotation));
  }, [ready, zoom, rotation, clampOffset]);

  // Render interactive stage + miniature circular preview
  useEffect(() => {
    const canvas = canvasRef.current;
    const bmp = bitmapRef.current;
    if (!canvas || !bmp || !ready) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = STAGE_SIZE * dpr;
    canvas.height = STAGE_SIZE * dpr;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const { drawW, drawH } = computeDims(zoom, rotation);
    const cx = STAGE_SIZE / 2;
    const cy = STAGE_SIZE / 2;

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, STAGE_SIZE, STAGE_SIZE);

    // Checker/neutral backdrop
    ctx.fillStyle = "#18191c";
    ctx.fillRect(0, 0, STAGE_SIZE, STAGE_SIZE);

    // Draw transformed image
    ctx.save();
    ctx.translate(cx + offset.x, cy + offset.y);
    ctx.rotate((rotation * Math.PI) / 180);
    if (flipX) ctx.scale(-1, 1);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bmp, -drawW / 2, -drawH / 2, drawW, drawH);
    ctx.restore();

    // Circular spotlight mask (dim outside circle)
    ctx.save();
    ctx.beginPath();
    ctx.rect(0, 0, STAGE_SIZE, STAGE_SIZE);
    ctx.arc(cx, cy, CROP_RADIUS, 0, Math.PI * 2, true);
    ctx.fillStyle = "rgba(15, 18, 24, 0.62)";
    ctx.fill("evenodd");
    ctx.restore();

    // Alignment rule-of-thirds grid inside circle while dragging
    if (dragging) {
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, CROP_RADIUS, 0, Math.PI * 2);
      ctx.clip();
      ctx.strokeStyle = "rgba(255, 255, 255, 0.28)";
      ctx.lineWidth = 1;
      const step = (CROP_RADIUS * 2) / 3;
      const left = cx - CROP_RADIUS;
      const top = cy - CROP_RADIUS;
      for (let i = 1; i <= 2; i++) {
        ctx.beginPath();
        ctx.moveTo(left + step * i, top);
        ctx.lineTo(left + step * i, top + CROP_RADIUS * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(left, top + step * i);
        ctx.lineTo(left + CROP_RADIUS * 2, top + step * i);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Crisp circular ring
    ctx.beginPath();
    ctx.arc(cx, cy, CROP_RADIUS, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(255, 255, 255, 0.9)";
    ctx.lineWidth = 2;
    ctx.stroke();

    // Subtle square corner ticks
    const bLeft = cx - CROP_RADIUS;
    const bTop = cy - CROP_RADIUS;
    const bRight = cx + CROP_RADIUS;
    const bBot = cy + CROP_RADIUS;
    const tick = 14;
    ctx.strokeStyle = "rgba(255, 255, 255, 0.72)";
    ctx.lineWidth = 2;
    const corners: Array<[number, number, number, number]> = [
      [bLeft, bTop, 1, 1],
      [bRight, bTop, -1, 1],
      [bLeft, bBot, 1, -1],
      [bRight, bBot, -1, -1],
    ];
    for (const [x, y, dx, dy] of corners) {
      ctx.beginPath();
      ctx.moveTo(x, y + dy * tick);
      ctx.lineTo(x, y);
      ctx.lineTo(x + dx * tick, y);
      ctx.stroke();
    }
    ctx.restore();

    // Render small live circular preview (44x44)
    const pv = previewRef.current;
    if (pv) {
      const pSize = 44;
      pv.width = pSize * dpr;
      pv.height = pSize * dpr;
      const pctx = pv.getContext("2d");
      if (pctx) {
        const ratio = pSize / (CROP_RADIUS * 2);
        pctx.save();
        pctx.scale(dpr, dpr);
        pctx.clearRect(0, 0, pSize, pSize);
        pctx.beginPath();
        pctx.arc(pSize / 2, pSize / 2, pSize / 2, 0, Math.PI * 2);
        pctx.clip();
        pctx.translate(pSize / 2 + offset.x * ratio, pSize / 2 + offset.y * ratio);
        pctx.rotate((rotation * Math.PI) / 180);
        if (flipX) pctx.scale(-1, 1);
        pctx.drawImage(bmp, (-drawW / 2) * ratio, (-drawH / 2) * ratio, drawW * ratio, drawH * ratio);
        pctx.restore();
      }
    }
  }, [ready, zoom, rotation, flipX, offset, dragging, computeDims]);

  const onPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!ready || saving) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setDragging(true);
    dragStartRef.current = { px: e.clientX, py: e.clientY, ox: offset.x, oy: offset.y };
  };

  const onPointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragging || !dragStartRef.current) return;
    const dx = e.clientX - dragStartRef.current.px;
    const dy = e.clientY - dragStartRef.current.py;
    setOffset(clampOffset(dragStartRef.current.ox + dx, dragStartRef.current.oy + dy, zoom, rotation));
  };

  const onPointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (dragging) {
      try {
        e.currentTarget.releasePointerCapture(e.pointerId);
      } catch {
        /* ignore */
      }
      setDragging(false);
      dragStartRef.current = null;
    }
  };

  const onWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (!ready || saving) return;
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.12 : -0.12;
    setZoom((z) => Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, Number((z + delta).toFixed(2)))));
  };

  const handleConfirm = () => {
    const bmp = bitmapRef.current;
    if (!bmp || saving) return;

    const out = document.createElement("canvas");
    out.width = OUTPUT_SIZE;
    out.height = OUTPUT_SIZE;
    const ctx = out.getContext("2d");
    if (!ctx) return;

    const { drawW, drawH } = computeDims(zoom, rotation);
    const ratio = OUTPUT_SIZE / (CROP_RADIUS * 2);

    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, OUTPUT_SIZE, OUTPUT_SIZE);
    ctx.save();
    ctx.translate(OUTPUT_SIZE / 2 + offset.x * ratio, OUTPUT_SIZE / 2 + offset.y * ratio);
    ctx.rotate((rotation * Math.PI) / 180);
    if (flipX) ctx.scale(-1, 1);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bmp, (-drawW / 2) * ratio, (-drawH / 2) * ratio, drawW * ratio, drawH * ratio);
    ctx.restore();

    out.toBlob(
      (blob) => {
        if (blob) onConfirm(blob);
      },
      "image/jpeg",
      0.92
    );
  };

  return (
    <div
      className="av-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="av-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving) onCancel();
      }}
    >
      <div className="av-modal-card">
        <div className="av-modal-head">
          <div>
            <h2 id="av-modal-title">Adjust Profile Photo</h2>
            <p className="av-modal-sub">Drag to reposition · Scroll or slide to zoom</p>
          </div>
          <button
            type="button"
            className="wz-ikon-btn"
            onClick={onCancel}
            disabled={saving}
            aria-label="Close photo editor"
          >
            <Icon name="x" />
          </button>
        </div>

        {loadErr ? (
          <p className="galat">{loadErr}</p>
        ) : (
          <>
            <div className="av-stage-wrap">
              <canvas
                ref={canvasRef}
                className={`av-stage-canvas${dragging ? " seret" : ""}`}
                onPointerDown={onPointerDown}
                onPointerMove={onPointerMove}
                onPointerUp={onPointerUp}
                onPointerCancel={onPointerUp}
                onWheel={onWheel}
              />
            </div>

            <div className="av-controls">
              <div className="av-zoom-row">
                <button
                  type="button"
                  className="av-tool-btn"
                  disabled={saving || zoom <= MIN_ZOOM}
                  onClick={() => setZoom((z) => Math.max(MIN_ZOOM, Number((z - 0.15).toFixed(2))))}
                  aria-label="Zoom out"
                >
                  −
                </button>
                <input
                  type="range"
                  className="av-zoom-slider"
                  min={MIN_ZOOM}
                  max={MAX_ZOOM}
                  step={0.02}
                  value={zoom}
                  disabled={saving}
                  aria-label="Zoom level"
                  onChange={(e) => setZoom(parseFloat(e.target.value))}
                />
                <button
                  type="button"
                  className="av-tool-btn"
                  disabled={saving || zoom >= MAX_ZOOM}
                  onClick={() => setZoom((z) => Math.min(MAX_ZOOM, Number((z + 0.15).toFixed(2))))}
                  aria-label="Zoom in"
                >
                  +
                </button>
                <span className="av-zoom-val mono">{zoom.toFixed(1)}×</span>
              </div>

              <div className="av-tools-row">
                <div className="av-preview-chip">
                  <canvas ref={previewRef} className="av-preview-mini" />
                  <span className="kecil redup">Preview</span>
                </div>

                <div className="aksi-baris">
                  <button
                    type="button"
                    className="av-tool-btn"
                    title="Flip horizontally"
                    disabled={saving}
                    onClick={() => setFlipX((f) => !f)}
                  >
                    <Icon name="flip" />
                    <span>Flip</span>
                  </button>
                  <button
                    type="button"
                    className="av-tool-btn"
                    title="Rotate 90°"
                    disabled={saving}
                    onClick={() => setRotation((r) => (r + 90) % 360)}
                  >
                    <Icon name="rotate" />
                    <span>Rotate</span>
                  </button>
                  <button
                    type="button"
                    className="av-tool-btn"
                    title="Reset adjustments"
                    disabled={saving}
                    onClick={() => {
                      setZoom(1);
                      setRotation(0);
                      setFlipX(false);
                      setOffset({ x: 0, y: 0 });
                    }}
                  >
                    <Icon name="reset" />
                    <span>Reset</span>
                  </button>
                </div>
              </div>
            </div>
          </>
        )}

        <div className="av-modal-foot">
          <button type="button" onClick={onCancel} disabled={saving}>
            Cancel
          </button>
          {!loadErr && (
            <button type="button" className="utama sedang" onClick={handleConfirm} disabled={!ready || saving}>
              {saving ? "Saving…" : "Set Photo"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
