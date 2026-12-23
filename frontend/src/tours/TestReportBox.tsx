import { X } from 'lucide-react';
import { useLayoutEffect, useRef } from 'react';
import type { RefObject } from 'react';
import { createPortal } from 'react-dom';
import { Button } from '../components/ui/Button';
import { useModalSurface } from '../lib/useModalSurface';

/**
 * The test report in a box, for a browser that refuses the clipboard. A
 * browser has no clipboard on a plain-http address. The box opens with the
 * whole text selected, so one key press copies it.
 *
 * It renders in a portal on the body, like the glossary: the backdrop filter
 * of the top bar would hold a fixed child inside the bar.
 */
export function TestReportBox({
  text,
  onClose,
  returnFocusRef,
}: {
  text: string;
  onClose: () => void;
  returnFocusRef: RefObject<HTMLElement | null>;
}) {
  const boxRef = useRef<HTMLDivElement>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  useModalSurface({ open: true, onClose, containerRef: boxRef, initialFocusRef: textRef, returnFocusRef });
  // A layout effect: the text is selected in the commit that draws the box.
  useLayoutEffect(() => textRef.current?.select(), []);
  return createPortal(
    <>
      <div onClick={onClose} className="fixed inset-0 z-[60] bg-bg/[0.55] backdrop-blur-[2px]" />
      <div
        ref={boxRef}
        role="dialog"
        aria-modal="true"
        aria-label="Test report"
        tabIndex={-1}
        className="fixed left-1/2 top-1/2 z-[61] max-h-[calc(100vh-32px)] -translate-x-1/2 -translate-y-1/2 animate-fadeUp overflow-y-auto rounded-panel border border-border-input bg-surface-card shadow-palette outline-none"
        style={{ width: 'min(560px,92vw)' }}
      >
        <div className="flex items-center gap-2 border-b border-border-2 px-4 py-2">
          <h2 className="flex-1 text-body font-semibold text-text">Test report</h2>
          <Button variant="quiet" aria-label="Close the test report" icon={<X size={14} />} onClick={onClose} />
        </div>
        <div className="px-4 py-3">
          <p className="text-body text-text-2">
            The browser did not copy the test report. Select the text and copy it.
          </p>
          <textarea
            ref={textRef}
            readOnly
            aria-label="Text of the test report"
            value={text}
            rows={14}
            onFocus={(e) => e.currentTarget.select()}
            className="input-base mt-3 font-mono"
          />
        </div>
      </div>
    </>,
    document.body,
  );
}
