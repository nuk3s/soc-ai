import { act, fireEvent, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { ToastProvider, useToast } from './toast';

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
