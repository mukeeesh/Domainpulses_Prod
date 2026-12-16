import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { X, ZoomIn, ZoomOut, RotateCcw, Maximize2 } from 'lucide-react';
import { useApp } from '@/lib/theme';
import { formatTimestampShort } from '@/lib/format';

export interface FullScreenScreenshotModalProps {
  url: string;
  domainName: string;
  screenshotType: string;
  timestamp?: string | null;
  onClose: () => void;
}

export function FullScreenScreenshotModal({
  url,
  domainName,
  screenshotType,
  timestamp,
  onClose,
}: FullScreenScreenshotModalProps) {
  const { timeZone } = useApp();
  const [zoom, setZoom] = useState(1);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const handleZoomIn = () => setZoom((z) => Math.min(z + 0.25, 3));
  const handleZoomOut = () => setZoom((z) => Math.max(z - 0.25, 0.5));
  const handleResetZoom = () => setZoom(1);

  if (typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`${screenshotType} for ${domainName}`}
      className="fixed inset-0 z-[200] flex flex-col bg-slate-950/95 p-2 sm:p-4 backdrop-blur-md animate-fade-in"
      onClick={onClose}
    >
      {/* Top Header Bar */}
      <div
        className="flex items-center justify-between border-b border-slate-800 bg-slate-900/90 px-4 py-3 rounded-t-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="min-w-0 pr-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-bold text-white">{domainName}</span>
            <span className="inline-flex items-center rounded-md bg-primary-500/15 px-2 py-0.5 text-xs font-semibold text-primary-300">
              {screenshotType}
            </span>
          </div>
          <p className="mt-0.5 font-mono text-[11px] text-slate-400">
            {timestamp
              ? `Captured ${formatTimestampShort(timestamp, timeZone)} ${timeZone.id}`
              : 'Capture timestamp unavailable'}
          </p>
        </div>

        {/* Controls */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <div className="hidden sm:flex items-center rounded-lg border border-slate-700 bg-slate-800 p-0.5">
            <button
              type="button"
              onClick={handleZoomOut}
              className="p-1.5 text-slate-300 hover:text-white"
              title="Zoom out"
            >
              <ZoomOut className="h-4 w-4" />
            </button>
            <span className="px-2 text-xs font-mono text-slate-300">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={handleZoomIn}
              className="p-1.5 text-slate-300 hover:text-white"
              title="Zoom in"
            >
              <ZoomIn className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={handleResetZoom}
              className="p-1.5 text-slate-400 hover:text-white"
              title="Reset zoom"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700 hover:text-white"
            title="Close (Esc)"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
      </div>

      {/* Screenshot Viewer Content (Preserves Aspect Ratio, Scrollable) */}
      <div
        className="flex-1 overflow-auto bg-slate-950 p-2 sm:p-6 flex items-center justify-center rounded-b-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="transition-transform duration-150 ease-out origin-top flex items-center justify-center"
          style={{ transform: `scale(${zoom})` }}
        >
          <img
            src={url}
            alt={`${screenshotType} for ${domainName}`}
            className="max-h-[82vh] w-auto max-w-full rounded-lg object-contain shadow-2xl border border-slate-800"
          />
        </div>
      </div>
    </div>,
    document.body,
  );
}

export function ViewFullScreenButton({
  onClick,
  className = '',
}: {
  onClick: (e: React.MouseEvent) => void;
  className?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs font-semibold text-slate-200 transition-colors hover:bg-slate-700 hover:text-white ${className}`}
      title="View Full Screen"
    >
      <Maximize2 className="h-3.5 w-3.5" />
      <span>View Full Screen</span>
    </button>
  );
}
