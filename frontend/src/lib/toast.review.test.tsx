import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { useEffect } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { TOAST_RESERVE_GAP_PX, ToastProvider, ToastReserve, useToast } from './toast';

function Trigger({ opts }: { opts: Parameters<ReturnType<typeof useToast>['toast']>[0] }) {
  const { toast } = useToast();
  return (
    <button type="button" onClick={() => toast(opts)}>
      go
    </button>
  );
}

describe('toast (2026-07-31 visual pass)', () => {
  it('shows a toast and removes it on dismiss', () => {
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'acknowledged 12 alerts', tone: 'success' }} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('go'));
    expect(screen.queryByText('acknowledged 12 alerts')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Dismiss notification'));
    expect(screen.queryByText('acknowledged 12 alerts')).toBeNull();
  });

  it('auto-dismisses a non-error toast after its duration, errors persist', () => {
    vi.useFakeTimers();
    try {
      render(
        <ToastProvider>
          <Trigger opts={{ message: 'triage complete', tone: 'info' }} />
          <Trigger opts={{ message: 'gateway error', tone: 'danger' }} />
        </ToastProvider>,
      );
      const [info, danger] = screen.getAllByText('go');
      act(() => fireEvent.click(info));
      expect(screen.queryByText('triage complete')).toBeTruthy();
      act(() => vi.advanceTimersByTime(6000));
      expect(screen.queryByText('triage complete')).toBeNull(); // info auto-dismissed
      act(() => fireEvent.click(danger));
      act(() => vi.advanceTimersByTime(60000));
      expect(screen.queryByText('gateway error')).toBeTruthy(); // danger persists
    } finally {
      vi.useRealTimers();
    }
  });
});

// Design system "calm instrument" (2026-12-05, finding queue-2): two stacked
// toasts of seven lines covered the next row of Needs you. The toast now sits
// at the bottom right, is at most 360 px wide, and a new toast replaces the
// old one.
describe('toast placement (design system 2026-12-05, queue-2)', () => {
  it('docks at the bottom right, 360 px wide at most', () => {
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'Acknowledged 1 event.', tone: 'success' }} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('go'));
    const region = screen.getByRole('region', { name: 'Notifications' });
    expect(region.getAttribute('data-placement')).toBe('bottom-right');
    expect(region.className).toContain('right-4');
    expect(region.className).toContain('w-[360px]');
    expect(region.className).not.toContain('left-1/2');
  });

  // Review 2026-12-12, round 3: the button "Open Status" stood beside the
  // text, so the text took about 175 px of the 360 px and a failed
  // acknowledge wrapped to 11 lines. The action goes under the text.
  it('puts the action under the text, so the text takes the full width', () => {
    const onClick = vi.fn();
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'The acknowledge failed.', tone: 'danger', action: { label: 'Open Status', onClick } }} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('go'));
    const body = screen.getByTestId('toast-body');
    expect(body).toHaveTextContent('The acknowledge failed.');
    const action = within(body).getByRole('button', { name: 'Open Status' });
    fireEvent.click(action);
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('The acknowledge failed.')).toBeNull();
  });

  it('is never stacked: a new toast replaces the old one', () => {
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'triage complete', tone: 'info' }} />
        <Trigger opts={{ message: 'acknowledged 3 alerts', tone: 'success' }} />
      </ToastProvider>,
    );
    const [info, success] = screen.getAllByText('go');
    fireEvent.click(info);
    expect(screen.getAllByRole('status')).toHaveLength(1);
    fireEvent.click(success);
    // NEGATIVE CONTROL: the second toast shows, and the first is gone.
    const shown = screen.getAllByRole('status');
    expect(shown).toHaveLength(1);
    expect(shown[0].textContent).toContain('acknowledged 3 alerts');
    expect(screen.queryByText('triage complete')).toBeNull();
  });
});

// Review 2026-12-05, F2: a later info or success toast replaced an open
// danger toast, so the message of a failed write was lost. A lower tone now
// waits until the danger toast closes.
describe('a danger toast stays (review 2026-12-05, F2)', () => {
  it('keeps the danger text on screen when an info toast arrives after it', () => {
    vi.useFakeTimers();
    try {
      render(
        <ToastProvider>
          <Trigger opts={{ message: '1 alert was not acknowledged.', tone: 'danger' }} />
          <Trigger opts={{ message: 'Acknowledged 11 alerts.', tone: 'success' }} />
        </ToastProvider>,
      );
      const [danger, success] = screen.getAllByText('go');
      act(() => fireEvent.click(danger));
      act(() => fireEvent.click(success));
      // NEGATIVE CONTROL: the danger text is still on screen, alone.
      expect(screen.getAllByRole('status')).toHaveLength(1);
      expect(screen.queryByText('1 alert was not acknowledged.')).toBeTruthy();
      expect(screen.queryByText('Acknowledged 11 alerts.')).toBeNull();
      act(() => vi.advanceTimersByTime(60000));
      expect(screen.queryByText('1 alert was not acknowledged.')).toBeTruthy();
      // The held toast shows when the analyst closes the danger toast, and
      // it gets its full time from then.
      act(() => fireEvent.click(screen.getByLabelText('Dismiss notification')));
      expect(screen.queryByText('Acknowledged 11 alerts.')).toBeTruthy();
      act(() => vi.advanceTimersByTime(5000));
      expect(screen.queryByText('Acknowledged 11 alerts.')).toBeTruthy();
      act(() => vi.advanceTimersByTime(1000));
      expect(screen.queryByText('Acknowledged 11 alerts.')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('lets a new danger toast replace an older danger toast', () => {
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'gateway error', tone: 'danger' }} />
        <Trigger opts={{ message: 'escalate failed', tone: 'danger' }} />
      </ToastProvider>,
    );
    const [first, second] = screen.getAllByText('go');
    fireEvent.click(first);
    fireEvent.click(second);
    expect(screen.getAllByRole('status')).toHaveLength(1);
    expect(screen.queryByText('escalate failed')).toBeTruthy();
    expect(screen.queryByText('gateway error')).toBeNull();
  });
});

// Review 2026-12-05, F1: the toast at the bottom right covered the Send
// button of the Ask soc-ai panel. While the panel is open, the region docks
// at the left of the panel.
describe('toast beside the Ask panel (review 2026-12-05, F1)', () => {
  function Reserve({ on }: { on: boolean }) {
    const { reserveRight } = useToast();
    useEffect(() => {
      if (!on) return;
      reserveRight(true);
      return () => reserveRight(false);
    }, [on, reserveRight]);
    return null;
  }

  it('docks at the left of the open panel and back at the corner when it closes', () => {
    const { rerender } = render(
      <ToastProvider>
        <Reserve on />
        <Trigger opts={{ message: 'Hunt started.', tone: 'info', duration: 0 }} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('go'));
    const region = screen.getByRole('region', { name: 'Notifications' });
    expect(region.hasAttribute('data-beside-ask')).toBe(true);
    expect(region.className).toContain('right-[calc(440px+1rem)]');
    expect(region.className).not.toMatch(/(^|\s)right-4(\s|$)/);
    rerender(
      <ToastProvider>
        <Reserve on={false} />
        <Trigger opts={{ message: 'Hunt started.', tone: 'info', duration: 0 }} />
      </ToastProvider>,
    );
    const after = screen.getByRole('region', { name: 'Notifications' });
    expect(after.hasAttribute('data-beside-ask')).toBe(false);
    expect(after.className).toMatch(/(^|\s)right-4(\s|$)/);
  });
});

// Browser walk 2026-11-23, Q1: the toast had a tone wash of 8 to 10 percent
// as its only background. The row under it showed through, and the case id
// of an escalate was unreadable. The toast has a solid surface. The tone is
// in the icon alone, so no colour lies over the text.
describe('toast surface (walk 2026-11-23, Q1)', () => {
  it('has a solid surface and no inline colour', () => {
    render(
      <ToastProvider>
        <Trigger opts={{ message: 'soc-ai created case 1234ABCD.', tone: 'success', duration: 0 }} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText('go'));
    const toast = screen.getByRole('status');
    // The surface is the opaque color of a card, from the class.
    expect(toast.className).toContain('bg-surface-card');
    // No inline background: it would put a see-through color over the class.
    expect(toast.style.backgroundColor).toBe('');
    expect(toast.style.getPropertyValue('background')).toBe('');
    expect(toast.style.backgroundImage).toBe('');
    // NEGATIVE CONTROL: the tone stays, on the toast and in its icon.
    expect(toast.getAttribute('data-tone')).toBe('success');
    expect(toast.querySelector('.text-success')).not.toBeNull();
  });
});

// Walk 2026-12-13, check 1d: the red toast of a failed escalation was 150 px
// high and covered the row actions of two Alerts rows, at 1440 by 900 and at
// 1280 by 720. A danger toast does not close by itself, so the actions stayed
// hidden until the analyst closed it. While such a toast is on screen, the
// shell now reserves a band of its height under the page, and the page ends
// above the toast.
describe('a toast that does not close by itself keeps clear of the page (walk 2026-12-13, 1d)', () => {
  function Shell({ opts }: { opts: Parameters<ReturnType<typeof useToast>['toast']>[0] }) {
    return (
      <ToastProvider>
        <div data-testid="column">
          <main data-testid="page" />
          <ToastReserve />
        </div>
        <Trigger opts={opts} />
      </ToastProvider>
    );
  }

  it('reserves a band of the height of the toast and its gaps, and frees it on dismiss', () => {
    const height = vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(150);
    try {
      render(<Shell opts={{ message: 'The escalation of 4 alerts failed.', tone: 'danger' }} />);
      const band = screen.getByTestId('toast-reserve');
      expect(screen.getByTestId('page').nextElementSibling).toBe(band);
      expect(band).not.toHaveAttribute('data-reserved');
      expect(band.style.height).toBe('0px');
      fireEvent.click(screen.getByText('go'));
      expect(band).toHaveAttribute('data-reserved');
      // 150 px of toast, 16 px under it and 8 px above it.
      expect(band.style.height).toBe(`${150 + TOAST_RESERVE_GAP_PX}px`);
      expect(TOAST_RESERVE_GAP_PX).toBe(24);
      fireEvent.click(screen.getByLabelText('Dismiss notification'));
      expect(band).not.toHaveAttribute('data-reserved');
      expect(band.style.height).toBe('0px');
    } finally {
      height.mockRestore();
    }
  });

  it('reserves no band for a toast that closes by itself', () => {
    // NEGATIVE CONTROL: a success toast leaves after 6 s, and a band that
    // came and went with it moved the end of the page each time.
    render(<Shell opts={{ message: 'Acknowledged 3 alerts.', tone: 'success' }} />);
    fireEvent.click(screen.getByText('go'));
    expect(screen.getByRole('status')).toBeInTheDocument();
    expect(screen.getByTestId('toast-reserve')).not.toHaveAttribute('data-reserved');
  });

  it('reserves a band for any toast that the caller keeps on screen', () => {
    render(<Shell opts={{ message: 'The write did not return in 90 s.', tone: 'info', duration: 0 }} />);
    fireEvent.click(screen.getByText('go'));
    expect(screen.getByTestId('toast-reserve')).toHaveAttribute('data-reserved');
  });
});

// Panel 1.6.2, O12: the message of a bulk press stayed for minutes and followed
// the analyst to other pages. A toast with an action now has 10 s, a warning
// stays, and the clock waits while a hand is on the toast.
describe('the time of a toast (panel 1.6.2, O12)', () => {
  const undo = { label: 'Undo', onClick: () => {} };
  const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms));
  const show = (...all: Parameters<ReturnType<typeof useToast>['toast']>[0][]) => {
    render(
      <ToastProvider>
        {all.map((opts) => (
          <Trigger key={opts.message} opts={opts} />
        ))}
      </ToastProvider>,
    );
    return screen.getAllByText('go');
  };

  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  it('gives a toast with an action 10 s', () => {
    fireEvent.click(show({ message: 'Archived 2 items.', tone: 'success', action: undo })[0]);
    pass(9_000);
    expect(screen.queryByRole('status')).not.toBeNull();
    pass(1_000);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('keeps a warning until a person closes it', () => {
    fireEvent.click(show({ message: 'Archived 1 item. 1 item failed.', tone: 'warn', action: undo })[0]);
    pass(60_000);
    expect(screen.queryByRole('status')).not.toBeNull();
  });

  it('holds the clock while the pointer is on the toast', () => {
    fireEvent.click(show({ message: 'Archived 2 items.', tone: 'success', action: undo })[0]);
    pass(9_000);
    fireEvent.pointerEnter(screen.getByRole('status'));
    pass(60_000);
    expect(screen.queryByRole('status')).not.toBeNull();
    // The leave starts the clock again, with its full time.
    fireEvent.pointerLeave(screen.getByRole('status'));
    pass(9_000);
    expect(screen.queryByRole('status')).not.toBeNull();
    pass(1_000);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('holds the clock while the focus is on the toast, also when the pointer leaves', () => {
    fireEvent.click(show({ message: 'Archived 2 items.', tone: 'success', action: undo })[0]);
    const button = screen.getByRole('button', { name: 'Undo' });
    act(() => button.focus());
    fireEvent.pointerEnter(screen.getByRole('status'));
    fireEvent.pointerLeave(screen.getByRole('status'));
    pass(60_000);
    expect(screen.queryByRole('status')).not.toBeNull();
    act(() => button.blur());
    pass(10_000);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('NEGATIVE CONTROL: a toast closed under the pointer does not hold the next one', () => {
    const [first, second] = show(
      { message: 'Archived 2 items.', tone: 'success', action: undo },
      { message: 'Hunt started.', tone: 'info' },
    );
    fireEvent.click(first);
    fireEvent.pointerEnter(screen.getByRole('status'));
    fireEvent.click(screen.getByLabelText('Dismiss notification'));
    fireEvent.click(second);
    expect(screen.queryByText('Hunt started.')).not.toBeNull();
    pass(6_000);
    expect(screen.queryByText('Hunt started.')).toBeNull();
  });
});
