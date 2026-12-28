import { useEffect, useState, type CSSProperties, type MouseEvent as ReactMouseEvent, type RefObject } from 'react';

// The height of a card after a press that makes it shorter (AL-19). "Confirm
// dismiss" gave its place to a receipt of one line, the blocks under the card
// moved up, and a write button of the next block stood under the pointer.

/** The press that holds the height. `place` is the box of the pressed button,
 *  or null for a press from the keyboard or from a touch. */
interface Held {
  height: number;
  place: DOMRect | null;
}

/**
 * Keep the height of a card from the press until the analyst leaves the card.
 *
 * Call `hold` with the click before the state that changes the card, and put
 * `style` on the card. A press of the mouse ends when the pointer moves outside
 * the card and outside the place of the button: the card itself can move under a
 * pointer that rests. A press from the keyboard or from a touch ends when the
 * focus leaves the card, so the caller keeps the focus on the card. `failed`
 * ends each hold.
 */
export function useHeldHeight(
  cardRef: RefObject<HTMLElement>,
  failed: boolean,
): { style: CSSProperties | undefined; hold: (e: ReactMouseEvent<HTMLElement>) => void } {
  const [held, setHeld] = useState<Held | null>(null);

  useEffect(() => {
    if (!held) return;
    const card = cardRef.current;
    const release = () => setHeld(null);
    if (failed || !card) {
      release();
      return;
    }
    const inCard = (el: EventTarget | null) => el instanceof Node && card.contains(el);
    const { place } = held;
    if (!place) {
      const onFocusOut = (e: FocusEvent) => {
        if (!inCard(e.relatedTarget)) release();
      };
      card.addEventListener('focusout', onFocusOut);
      return () => card.removeEventListener('focusout', onFocusOut);
    }
    const onMove = (e: PointerEvent) => {
      const onPlace =
        e.clientX >= place.left && e.clientX <= place.right && e.clientY >= place.top && e.clientY <= place.bottom;
      if (!onPlace && !inCard(e.target)) release();
    };
    document.addEventListener('pointermove', onMove);
    return () => document.removeEventListener('pointermove', onMove);
  }, [held, failed, cardRef]);

  return {
    style: held ? { minHeight: held.height } : undefined,
    hold: (e) => {
      const card = cardRef.current;
      if (!card) return;
      // A click from the keyboard has the detail 0.
      const touch = (e.nativeEvent as Partial<PointerEvent>).pointerType === 'touch';
      setHeld({
        height: card.getBoundingClientRect().height,
        place: e.detail > 0 && !touch ? e.currentTarget.getBoundingClientRect() : null,
      });
    },
  };
}
