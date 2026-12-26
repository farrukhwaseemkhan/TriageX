import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Camera,
  ClipboardPaste,
  Loader2,
  Move,
  RotateCcw,
  RotateCw,
  Upload,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';

export interface CroppedAvatarPayload {
  fileName: string;
  mimeType: 'image/png' | 'image/jpeg';
  contentBase64: string;
}

const ALLOWED_MIME_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);
const MAX_SOURCE_BYTES = 10 * 1024 * 1024; // Allow larger originals; canvas exports a compact <=2MB image
const MAX_EXPORT_BYTES = 1.9 * 1024 * 1024;
const VIEWPORT_SIZE = 240;
const EXPORT_SIZE = 512;

interface NaturalSize {
  width: number;
  height: number;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

/**
 * Computes the effective rotated dimensions of an image inside the crop viewport.
 */
function getRotatedDimensions(natural: NaturalSize, rotationDeg: number): NaturalSize {
  const normalized = ((rotationDeg % 360) + 360) % 360;
  if (normalized === 90 || normalized === 270) {
    return { width: natural.height, height: natural.width };
  }
  return natural;
}

/**
 * Computes the minimum scale factor so the rotated image fully covers the square viewport.
 */
function getCoverScale(natural: NaturalSize, rotationDeg: number, viewportSize: number): number {
  const rotated = getRotatedDimensions(natural, rotationDeg);
  if (rotated.width === 0 || rotated.height === 0) return 1;
  return Math.max(viewportSize / rotated.width, viewportSize / rotated.height);
}

/**
 * Clamps pan offsets (in viewport pixels) so no empty margin appears inside the circle frame.
 */
function clampOffset(
  offset: { x: number; y: number },
  natural: NaturalSize,
  rotationDeg: number,
  zoom: number,
  viewportSize: number
): { x: number; y: number } {
  const cover = getCoverScale(natural, rotationDeg, viewportSize);
  const rotated = getRotatedDimensions(natural, rotationDeg);
  const drawWidth = rotated.width * cover * zoom;
  const drawHeight = rotated.height * cover * zoom;
  const maxX = Math.max(0, (drawWidth - viewportSize) / 2);
  const maxY = Math.max(0, (drawHeight - viewportSize) / 2);
  return {
    x: clamp(offset.x, -maxX, maxX),
    y: clamp(offset.y, -maxY, maxY),
  };
}

/**
 * Lightweight client-side magic-byte check matching the server's allowed image formats.
 */
async function hasValidImageHeader(file: File): Promise<boolean> {
  const slice = new Uint8Array(await file.slice(0, 12).arrayBuffer());
  if (slice.length < 12) return false;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  const isPng =
    slice[0] === 0x89 &&
    slice[1] === 0x50 &&
    slice[2] === 0x4e &&
    slice[3] === 0x47 &&
    slice[4] === 0x0d &&
    slice[5] === 0x0a &&
    slice[6] === 0x1a &&
    slice[7] === 0x0a;
  // JPEG: FF D8 FF
  const isJpeg = slice[0] === 0xff && slice[1] === 0xd8 && slice[2] === 0xff;
  // WebP: RIFF....WEBP
  const isWebp =
    slice[0] === 0x52 &&
    slice[1] === 0x49 &&
    slice[2] === 0x46 &&
    slice[3] === 0x46 &&
    slice[8] === 0x57 &&
    slice[9] === 0x45 &&
    slice[10] === 0x42 &&
    slice[11] === 0x50;
  return isPng || isJpeg || isWebp;
}

function estimateBase64Bytes(dataUrl: string): number {
  const comma = dataUrl.indexOf(',');
  const b64 = comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
  return Math.ceil((b64.length * 3) / 4);
}

export function AvatarCropModal({
  open,
  initialFile,
  initialImageUrl,
  userName,
  onClose,
  onSave,
}: {
  open: boolean;
  initialFile?: File | null;
  initialImageUrl?: string | null;
  userName: string;
  onClose: () => void;
  onSave: (payload: CroppedAvatarPayload) => Promise<void>;
}) {
  const [imageSrc, setImageSrc] = useState<string | null>(null);
  const [isObjectUrl, setIsObjectUrl] = useState(false);
  const [sourceName, setSourceName] = useState<string>('profile-photo.png');
  const [naturalSize, setNaturalSize] = useState<NaturalSize>({ width: 0, height: 0 });
  const [zoom, setZoom] = useState(1);
  const [rotation, setRotation] = useState(0);
  const [offset, setOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadingImage, setLoadingImage] = useState(false);

  const imgRef = useRef<HTMLImageElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const cameraInputRef = useRef<HTMLInputElement | null>(null);
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const dragStartRef = useRef<{ pointerX: number; pointerY: number; startX: number; startY: number } | null>(null);

  const clearObjectUrl = useCallback((url: string | null, owned: boolean) => {
    if (url && owned) {
      URL.revokeObjectURL(url);
    }
  }, []);

  // Load initial file or existing avatar URL whenever modal opens
  useEffect(() => {
    if (!open) return;
    setError(null);
    setSaving(false);
    setZoom(1);
    setRotation(0);
    setOffset({ x: 0, y: 0 });
    setNaturalSize({ width: 0, height: 0 });

    let cancelled = false;
    let createdUrl: string | null = null;

    if (initialFile) {
      void (async () => {
        setLoadingImage(true);
        const ok = await validateAndBuildObjectUrl(initialFile);
        if (cancelled) {
          if (ok?.url) URL.revokeObjectURL(ok.url);
          return;
        }
        setLoadingImage(false);
        if (ok) {
          createdUrl = ok.url;
          setSourceName(ok.name);
          setImageSrc(ok.url);
          setIsObjectUrl(true);
        }
      })();
    } else if (initialImageUrl) {
      setLoadingImage(true);
      setSourceName('profile-photo.png');
      setImageSrc(initialImageUrl);
      setIsObjectUrl(false);
    } else {
      setImageSrc(null);
      setIsObjectUrl(false);
    }

    return () => {
      cancelled = true;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [open, initialFile, initialImageUrl]);

  // Revoke object URL on unmount or when replaced
  useEffect(() => {
    return () => {
      clearObjectUrl(imageSrc, isObjectUrl);
    };
  }, [imageSrc, isObjectUrl, clearObjectUrl]);

  // Focus dialog close button on open and handle Escape key
  useEffect(() => {
    if (!open) return;
    const prevFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeBtnRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      prevFocused?.focus();
    };
  }, [open, saving, onClose]);

  async function validateAndBuildObjectUrl(file: File): Promise<{ url: string; name: string } | null> {
    if (!ALLOWED_MIME_TYPES.has(file.type)) {
      setError('Only PNG, JPG, and WebP images are supported.');
      return null;
    }
    if (file.size === 0 || file.size > MAX_SOURCE_BYTES) {
      setError('Please choose an image smaller than 10 MB.');
      return null;
    }
    const validHeader = await hasValidImageHeader(file);
    if (!validHeader) {
      setError('This file does not appear to be a valid PNG, JPG, or WebP image.');
      return null;
    }
    const url = URL.createObjectURL(file);
    const cleanBase = file.name.replace(/\.[^.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || 'profile-photo';
    return { url, name: `${cleanBase}.png` };
  }

  const loadFile = useCallback(
    async (file: File) => {
      setError(null);
      setLoadingImage(true);
      const next = await validateAndBuildObjectUrl(file);
      setLoadingImage(false);
      if (!next) return;
      setImageSrc((prev) => {
        clearObjectUrl(prev, isObjectUrl);
        return next.url;
      });
      setIsObjectUrl(true);
      setSourceName(next.name);
      setZoom(1);
      setRotation(0);
      setOffset({ x: 0, y: 0 });
      setNaturalSize({ width: 0, height: 0 });
    },
    [clearObjectUrl, isObjectUrl]
  );

  // Support Ctrl/Cmd+V image paste while the dialog is open
  useEffect(() => {
    if (!open) return;
    const handlePaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of items) {
        if (item.type.startsWith('image/')) {
          const blob = item.getAsFile();
          if (blob) {
            e.preventDefault();
            void loadFile(blob);
            return;
          }
        }
      }
    };
    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  }, [open, loadFile]);

  const handlePasteButton = async () => {
    setError(null);
    if (!navigator.clipboard || typeof navigator.clipboard.read !== 'function') {
      setError('Press Ctrl+V (or Cmd+V) to paste an image directly.');
      return;
    }
    try {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const imgType = item.types.find((t) => ALLOWED_MIME_TYPES.has(t));
        if (imgType) {
          const blob = await item.getType(imgType);
          const ext = imgType === 'image/jpeg' ? 'jpg' : imgType === 'image/webp' ? 'webp' : 'png';
          await loadFile(new File([blob], `pasted-photo.${ext}`, { type: imgType }));
          return;
        }
      }
      setError('No PNG, JPG, or WebP image found on your clipboard.');
    } catch {
      setError('Clipboard access was blocked. Press Ctrl+V (or Cmd+V) to paste an image.');
    }
  };

  const applyZoom = useCallback(
    (nextZoom: number) => {
      const clampedZoom = clamp(Number(nextZoom.toFixed(2)), 1, 3);
      setZoom(clampedZoom);
      setOffset((prev) => clampOffset(prev, naturalSize, rotation, clampedZoom, VIEWPORT_SIZE));
    },
    [naturalSize, rotation]
  );

  const handleRotate = () => {
    const nextRot = (rotation + 90) % 360;
    setRotation(nextRot);
    setOffset((prev) => clampOffset(prev, naturalSize, nextRot, zoom, VIEWPORT_SIZE));
  };

  const handleReset = () => {
    setZoom(1);
    setRotation(0);
    setOffset({ x: 0, y: 0 });
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!imageSrc || naturalSize.width === 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setDragging(true);
    dragStartRef.current = {
      pointerX: e.clientX,
      pointerY: e.clientY,
      startX: offset.x,
      startY: offset.y,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragStartRef.current || naturalSize.width === 0) return;
    const dx = e.clientX - dragStartRef.current.pointerX;
    const dy = e.clientY - dragStartRef.current.pointerY;
    setOffset(
      clampOffset(
        { x: dragStartRef.current.startX + dx, y: dragStartRef.current.startY + dy },
        naturalSize,
        rotation,
        zoom,
        VIEWPORT_SIZE
      )
    );
  };

  const handlePointerEnd = () => {
    setDragging(false);
    dragStartRef.current = null;
  };

  const handleViewportWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    if (!imageSrc || naturalSize.width === 0) return;
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.08 : -0.08;
    applyZoom(zoom + delta);
  };

  const handleViewportKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!imageSrc || naturalSize.width === 0) return;
    const step = e.shiftKey ? 16 : 6;
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setOffset((p) => clampOffset({ x: p.x - step, y: p.y }, naturalSize, rotation, zoom, VIEWPORT_SIZE));
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      setOffset((p) => clampOffset({ x: p.x + step, y: p.y }, naturalSize, rotation, zoom, VIEWPORT_SIZE));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setOffset((p) => clampOffset({ x: p.x, y: p.y - step }, naturalSize, rotation, zoom, VIEWPORT_SIZE));
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setOffset((p) => clampOffset({ x: p.x, y: p.y + step }, naturalSize, rotation, zoom, VIEWPORT_SIZE));
    } else if (e.key === '+' || e.key === '=') {
      e.preventDefault();
      applyZoom(zoom + 0.1);
    } else if (e.key === '-' || e.key === '_') {
      e.preventDefault();
      applyZoom(zoom - 0.1);
    } else if (e.key.toLowerCase() === 'r') {
      e.preventDefault();
      handleReset();
    }
  };

  const handleSave = async () => {
    const img = imgRef.current;
    if (!img || !imageSrc || naturalSize.width === 0) return;
    setError(null);
    setSaving(true);
    try {
      const canvas = document.createElement('canvas');
      canvas.width = EXPORT_SIZE;
      canvas.height = EXPORT_SIZE;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        throw new Error('Could not prepare the image editor.');
      }

      const ratio = EXPORT_SIZE / VIEWPORT_SIZE;
      const coverScale = getCoverScale(naturalSize, rotation, VIEWPORT_SIZE);
      const totalScale = coverScale * zoom * ratio;

      ctx.fillStyle = '#070C0C';
      ctx.fillRect(0, 0, EXPORT_SIZE, EXPORT_SIZE);

      ctx.save();
      ctx.translate(EXPORT_SIZE / 2 + offset.x * ratio, EXPORT_SIZE / 2 + offset.y * ratio);
      ctx.rotate((rotation * Math.PI) / 180);
      ctx.scale(totalScale, totalScale);
      ctx.drawImage(img, -naturalSize.width / 2, -naturalSize.height / 2, naturalSize.width, naturalSize.height);
      ctx.restore();

      let mimeType: 'image/png' | 'image/jpeg' = 'image/png';
      let fileName = sourceName.replace(/\.[^.]+$/, '') + '.png';
      let dataUrl = canvas.toDataURL('image/png');

      if (estimateBase64Bytes(dataUrl) > MAX_EXPORT_BYTES) {
        mimeType = 'image/jpeg';
        fileName = sourceName.replace(/\.[^.]+$/, '') + '.jpg';
        dataUrl = canvas.toDataURL('image/jpeg', 0.9);
      }
      if (estimateBase64Bytes(dataUrl) > MAX_EXPORT_BYTES) {
        dataUrl = canvas.toDataURL('image/jpeg', 0.78);
      }

      await onSave({ fileName, mimeType, contentBase64: dataUrl });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save profile photo.');
    } finally {
      setSaving(false);
    }
  };

  if (!open) return null;

  const coverScale = getCoverScale(naturalSize, rotation, VIEWPORT_SIZE);
  const drawWidth = naturalSize.width * coverScale * zoom;
  const drawHeight = naturalSize.height * coverScale * zoom;

  const previewTransformStyle = (size: number): React.CSSProperties => {
    const k = size / VIEWPORT_SIZE;
    return {
      width: `${drawWidth * k}px`,
      height: `${drawHeight * k}px`,
      maxWidth: 'none',
      maxHeight: 'none',
      transform: `translate(-50%, -50%) translate(${offset.x * k}px, ${offset.y * k}px) rotate(${rotation}deg)`,
    };
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="avatar-crop-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving) onClose();
      }}
    >
      <div className="w-full max-w-lg rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 id="avatar-crop-title" className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Add &amp; Adjust Profile Photo
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Drag, zoom, or rotate so your photo fits nicely inside the circular frame.
            </p>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            disabled={saving}
            onClick={onClose}
            aria-label="Close photo editor"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300"
            >
              {error}
            </div>
          )}

          {/* Dropzone / Interactive Crop Frame */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              const file = e.dataTransfer.files?.[0];
              if (file) void loadFile(file);
            }}
            className={`rounded-2xl border-2 border-dashed transition-colors p-4 flex flex-col items-center gap-4 ${
              dragOver
                ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/40'
                : 'border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/40'
            }`}
          >
            {imageSrc ? (
              <div className="flex flex-col sm:flex-row items-center justify-center gap-5 w-full">
                {/* Circular Adjust Viewport */}
                <div className="flex flex-col items-center gap-2">
                  <div
                    ref={viewportRef}
                    tabIndex={0}
                    role="application"
                    aria-label="Photo framing area. Drag with mouse or touch, or use arrow keys to reposition and plus or minus keys to zoom."
                    onPointerDown={handlePointerDown}
                    onPointerMove={handlePointerMove}
                    onPointerUp={handlePointerEnd}
                    onPointerCancel={handlePointerEnd}
                    onWheel={handleViewportWheel}
                    onKeyDown={handleViewportKeyDown}
                    className={`relative rounded-full overflow-hidden select-none touch-none border-4 border-white dark:border-slate-800 shadow-lg ring-2 ring-blue-600/60 focus:outline-none focus:ring-4 focus:ring-blue-500 bg-slate-900 ${
                      dragging ? 'cursor-grabbing' : 'cursor-grab'
                    }`}
                    style={{ width: `${VIEWPORT_SIZE}px`, height: `${VIEWPORT_SIZE}px` }}
                  >
                    {loadingImage && (
                      <div className="absolute inset-0 flex items-center justify-center bg-slate-900/70 z-10">
                        <Loader2 className="w-6 h-6 text-white animate-spin" />
                      </div>
                    )}
                    <img
                      ref={imgRef}
                      src={imageSrc}
                      alt={`Preview for ${userName}`}
                      draggable={false}
                      onLoad={(e) => {
                        const el = e.currentTarget;
                        setLoadingImage(false);
                        setNaturalSize({ width: el.naturalWidth, height: el.naturalHeight });
                        setOffset({ x: 0, y: 0 });
                      }}
                      onError={() => {
                        setLoadingImage(false);
                        setError('Could not load this image. Please try a different PNG, JPG, or WebP file.');
                      }}
                      className="absolute left-1/2 top-1/2 pointer-events-none select-none"
                      style={
                        naturalSize.width > 0
                          ? previewTransformStyle(VIEWPORT_SIZE)
                          : { opacity: 0, width: 1, height: 1 }
                      }
                    />
                  </div>
                  <p className="text-[11px] text-slate-500 flex items-center gap-1">
                    <Move className="w-3 h-3" /> Drag or use arrow keys to center
                  </p>
                </div>

                {/* Live Frame Size Previews */}
                <div className="flex sm:flex-col items-center gap-4 text-center">
                  <div className="flex flex-col items-center gap-1">
                    <div className="relative w-14 h-14 rounded-full overflow-hidden border border-slate-300 dark:border-slate-700 bg-slate-900 shadow-sm">
                      {naturalSize.width > 0 && (
                        <img
                          src={imageSrc}
                          alt=""
                          aria-hidden="true"
                          draggable={false}
                          className="absolute left-1/2 top-1/2 pointer-events-none"
                          style={previewTransformStyle(56)}
                        />
                      )}
                    </div>
                    <span className="text-[10px] text-slate-500">Profile</span>
                  </div>
                  <div className="flex flex-col items-center gap-1">
                    <div className="relative w-9 h-9 rounded-full overflow-hidden border border-slate-300 dark:border-slate-700 bg-slate-900 shadow-sm">
                      {naturalSize.width > 0 && (
                        <img
                          src={imageSrc}
                          alt=""
                          aria-hidden="true"
                          draggable={false}
                          className="absolute left-1/2 top-1/2 pointer-events-none"
                          style={previewTransformStyle(36)}
                        />
                      )}
                    </div>
                    <span className="text-[10px] text-slate-500">Sidebar</span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-6 text-center space-y-2">
                <div className="w-16 h-16 mx-auto rounded-full bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-300 flex items-center justify-center">
                  <Upload className="w-7 h-7" />
                </div>
                <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                  Drop a photo here to preview it in the frame
                </p>
                <p className="text-xs text-slate-500">PNG, JPG, or WebP. Automatically resized to fit cleanly.</p>
              </div>
            )}

            {/* Source Picker Actions */}
            <div className="flex flex-wrap items-center justify-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>{imageSrc ? 'Choose different photo' : 'Choose photo'}</span>
              </button>
              <button
                type="button"
                onClick={() => cameraInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Camera className="w-3.5 h-3.5" />
                <span>Take photo</span>
              </button>
              <button
                type="button"
                onClick={() => void handlePasteButton()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <ClipboardPaste className="w-3.5 h-3.5" />
                <span>Paste</span>
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void loadFile(file);
                }}
              />
              <input
                ref={cameraInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                capture="user"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void loadFile(file);
                }}
              />
            </div>
          </div>

          {/* Zoom / Rotate / Reset Controls */}
          {imageSrc && naturalSize.width > 0 && (
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => applyZoom(zoom - 0.1)}
                  aria-label="Zoom out"
                  className="p-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <ZoomOut className="w-4 h-4" />
                </button>
                <label htmlFor="avatar-zoom-slider" className="sr-only">
                  Zoom level
                </label>
                <input
                  id="avatar-zoom-slider"
                  type="range"
                  min={1}
                  max={3}
                  step={0.01}
                  value={zoom}
                  onChange={(e) => applyZoom(Number(e.target.value))}
                  className="flex-1 accent-blue-700 cursor-pointer"
                />
                <button
                  type="button"
                  onClick={() => applyZoom(zoom + 0.1)}
                  aria-label="Zoom in"
                  className="p-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <ZoomIn className="w-4 h-4" />
                </button>
                <span className="w-11 text-end font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                  {zoom.toFixed(1)}×
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={handleRotate}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <RotateCw className="w-3.5 h-3.5" />
                  <span>Rotate 90°</span>
                </button>
                <button
                  type="button"
                  onClick={handleReset}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset frame</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 text-xs">
          <button
            type="button"
            disabled={saving}
            onClick={onClose}
            className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={saving || !imageSrc || naturalSize.width === 0}
            onClick={() => void handleSave()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 font-medium disabled:opacity-50"
          >
            {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{saving ? 'Saving...' : 'Save photo'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
