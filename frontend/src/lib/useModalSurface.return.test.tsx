// The focus after a dialog closes (campaigns-investigations:obs-2). The press
// "Open one case" writes, and the decision bar then draws no such button. The
// dialog gave the focus to that button, which had left the page, so the focus
// fell on the body and the next Tab started at the top of the page.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useRef, useState } from 'react';
import { expect, it } from 'vitest';
import { useModalSurface } from './useModalSurface';

function Dialog({ open, onClose, onWrite }: { open: boolean; onClose: () => void; onWrite: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useModalSurface({ open, onClose, containerRef: ref });
  if (!open) return null;
  return (
    <div ref={ref} role="dialog" aria-modal="true" aria-label="Case">
      <button type="button" onClick={onWrite}>
        Write
      </button>
    </div>
  );
}

/** `after`: what the write does to the opener. `row` also removes the nearest
 *  container of the opener. */
function Page({ after }: { after: 'gone' | 'disabled' | 'row' }) {
  const [open, setOpen] = useState(false);
  const [written, setWritten] = useState(false);
  const gone = written && after !== 'disabled';
  const opener = !gone && (
    <button type="button" disabled={written} onClick={() => setOpen(true)}>
      Open
    </button>
  );
  return (
    <>
      <div tabIndex={-1} data-testid="outer">
        {!(written && after === 'row') && (
          <div tabIndex={-1} data-testid="inner">
            {opener}
          </div>
        )}
      </div>
      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        onWrite={() => {
          setWritten(true);
          setOpen(false);
        }}
      />
    </>
  );
}

const nextTask = () => act(async () => void (await new Promise((r) => setTimeout(r, 0))));

async function openIt() {
  const opener = screen.getByRole('button', { name: 'Open' });
  opener.focus();
  fireEvent.click(opener);
  await nextTask();
  expect(screen.getByRole('button', { name: 'Write' })).toHaveFocus();
}

it.each([
  ['gone', 'inner'],
  ['disabled', 'inner'],
  ['row', 'outer'],
] as const)('gives the focus to the nearest container: opener %s, focus on %s', async (after, id) => {
  render(<Page after={after} />);
  await openIt();
  fireEvent.click(screen.getByRole('button', { name: 'Write' }));
  await nextTask();
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByTestId(id)).toHaveFocus();
});

it('NEGATIVE CONTROL: Escape gives the focus back to the opener', async () => {
  render(<Page after="gone" />);
  await openIt();
  fireEvent.keyDown(window, { key: 'Escape' });
  await nextTask();
  expect(screen.getByRole('button', { name: 'Open' })).toHaveFocus();
});
