// The Escape that closes a dialog belongs to the dialog. The focus moves into
// the dialog one task after it opens, so a fast Escape has the page as its
// target. On Alerts that key closed the shortcut sheet and cleared the
// selection too.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useRef, useState } from 'react';
import { expect, it, vi } from 'vitest';
import { SelectionBarFrame } from '../components/SelectionBar';
import { useModalSurface } from './useModalSurface';

function Sheet({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useModalSurface({ open: true, onClose, containerRef: ref });
  return (
    <div ref={ref} role="dialog" aria-modal="true" aria-label="Sheet">
      <button type="button">Close</button>
    </div>
  );
}

function Page({ onClear }: { onClear: () => void }) {
  const [open, setOpen] = useState(true);
  return (
    <>
      <SelectionBarFrame testId="bar" onEscape={onClear}>
        <button type="button">Clear</button>
      </SelectionBarFrame>
      {open && <Sheet onClose={() => setOpen(false)} />}
    </>
  );
}

const nextTask = () => act(async () => void (await new Promise((r) => setTimeout(r, 0))));

it('closes the dialog and keeps the selection when Escape comes before the focus', async () => {
  const onClear = vi.fn();
  render(<Page onClear={onClear} />);
  expect(document.body).toHaveFocus();
  fireEvent.keyDown(document.body, { key: 'Escape' });
  await nextTask();
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(onClear).not.toHaveBeenCalled();
  // NEGATIVE CONTROL: with no dialog, the next Escape clears the selection.
  fireEvent.keyDown(document.body, { key: 'Escape' });
  await nextTask();
  expect(onClear).toHaveBeenCalledTimes(1);
});
