import { ExternalLink } from 'lucide-react';
import { useEffect, useId, useRef } from 'react';
import { createPortal } from 'react-dom';
import { Button } from '../components/ui/Button';
import { useDemoCopy } from '../lib/demoCopy';
import { useModalSurface } from '../lib/useModalSurface';
import { MAIN_CONTENT_ID } from '../shell/AppShell';
import { INTRO_CARD_LINK, INTRO_CARD_TEXT } from './content';

/** The page can show the card before it knows which demo this is. */
const DEMO_SENTENCE = { closed: 'demo', open: 'demoCopies', unknown: 'demoSample' } as const;

interface Props {
  /** The demo adds one sentence, and its button opens the example attack. */
  demo: boolean;
  /** The button in the demo: close the card and open the example attack. */
  onExample: () => void;
  /** The button outside the demo: close the card. Escape and a press on the
   *  dim do the same, in the demo too. */
  onClose: () => void;
  /** Where the focus goes on close. With none, it goes to the page. */
  returnFocus?: HTMLElement | null;
}

/**
 * The first-visit card: what soc-ai does and what the model may do (review 2,
 * finding 6, G1). TourProvider shows it once, on the first visit, in place of
 * the automatic tours. "About soc-ai" in the Help menu shows it again.
 *
 * - One button. A press on the dim closes the card and stays on the page. A
 *   phone has no Escape key, and the one button of the demo opens another page
 *   (walk 2026-12-22, card-2). A drag that starts on the card, such as a
 *   selection of its text, does not close it.
 * - A modal dialog: the focus moves to the card, Tab stays inside, Escape
 *   closes it, and the focus then goes to the page.
 * - The frame draws no focus ring. It takes the focus by script and it is no
 *   tab stop, so the ring told a keyboard user nothing. It showed after a page
 *   load only. The link and the button keep the ring.
 * - No shortcut of the console acts while the card is open. The key c opened
 *   Ask soc-ai under the dim (walk 2026-12-22, card-1). Escape and Tab stay,
 *   and so do the keys of the browser.
 * - The provider loads this file on first need, so it stays out of the entry
 *   chunk (src/lib/entryBudget.ts).
 */
export function IntroCard({ demo, onExample, onClose, returnFocus = null }: Props) {
  const { mode } = useDemoCopy();
  const cardRef = useRef<HTMLDivElement>(null);
  const pageRef = useRef<HTMLElement | null>(returnFocus ?? document.getElementById(MAIN_CONTENT_ID));
  const pressedDim = useRef(false);
  const titleId = useId();
  const bodyId = useId();
  useModalSurface({ open: true, onClose, containerRef: cardRef, initialFocusRef: cardRef, returnFocusRef: pageRef });

  // The capture phase on window comes before each key layer of the page and of
  // the shell. The page chords listen there too, and they stop at a modal
  // dialog by themselves. The default action stays, so Enter presses the
  // button and the browser keeps its own keys.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' && e.key !== 'Tab') e.stopImmediatePropagation();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, []);

  const [before, after] = INTRO_CARD_TEXT.sentences.join(' ').split(INTRO_CARD_LINK.text);

  return createPortal(
    <div
      data-testid="intro-card-dim"
      className="fixed inset-0 z-[58] flex items-center justify-center p-3"
      style={{ background: 'rgb(var(--bg) / 0.62)' }}
      onMouseDown={(e) => {
        pressedDim.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (pressedDim.current && e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={cardRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={bodyId}
        tabIndex={-1}
        data-testid="intro-card"
        className="max-h-[calc(100vh-24px)] w-[440px] max-w-full overflow-y-auto rounded-panel border border-border-input bg-surface-card p-5 shadow-dropdown outline-none"
      >
        <h2 id={titleId} className="text-body font-semibold text-text">
          {INTRO_CARD_TEXT.title}
        </h2>
        <div id={bodyId} className="mt-3 space-y-2 text-body leading-[1.6] text-text-2">
          <p>
            {before}
            <a
              href={INTRO_CARD_LINK.href}
              target="_blank"
              rel="noopener noreferrer"
              className="text-accent hover:underline"
            >
              {INTRO_CARD_LINK.text}
              <ExternalLink size={12} aria-hidden className="ml-1 inline align-baseline" />
            </a>
            {after}
          </p>
          {demo && <p data-testid="intro-card-demo">{INTRO_CARD_TEXT[DEMO_SENTENCE[mode]]}</p>}
        </div>
        <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
          <Button size="md" variant="primary" onClick={demo ? onExample : onClose}>
            {demo ? INTRO_CARD_TEXT.example : INTRO_CARD_TEXT.close}
          </Button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
