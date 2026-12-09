// The name of a page in the top bar uses two lines at most (review
// 2026-12-06, shell S1). At 1100 px with the second clock, a rule name of 87
// characters used four lines, and the bar of 52 px cut the first line and
// the last. A longer name falls back to the short form of the page, the id,
// and the hover text holds the name.
import { act, render, screen, waitFor } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getWorkspaces: vi.fn(),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
}));

import { getHealth, getNotifications, getWorkspaces } from '../lib/api';
import { ChatProvider, useChat } from '../lib/chatScope';
import { CRUMB_NAME_LINES, usesMoreLines } from './crumbFit';
import { ShellProvider, useShell } from './ShellContext';
import { Topbar } from './Topbar';

const ID = '01M2XMP6GRB7SNHP6HHE91R3EZ';
const NAME = 'ET WEB_SPECIFIC_APPS Geoserver Unsafe jxpath Evaluation RCE Attempt M5 (CVE-2024-36401)';

/** The line count that the layout gives the name of the page. */
let nameLines = 1;

/** The box of an element: the name of the page is `nameLines` lines of 20 px. */
function layout() {
  const realStyle = window.getComputedStyle.bind(window);
  vi.spyOn(window, 'getComputedStyle').mockImplementation((el: Element, pseudo?: string | null) => {
    const style = realStyle(el, pseudo);
    if ((el as HTMLElement).dataset?.testid !== 'topbar-crumb2') return style;
    return new Proxy(style, {
      get: (target, prop) => (prop === 'lineHeight' ? '20px' : Reflect.get(target, prop)),
    });
  });
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    const height = this.dataset.testid === 'topbar-crumb2' ? nameLines * 20 : 20;
    return { x: 0, y: 0, top: 0, left: 0, right: 100, bottom: height, width: 100, height, toJSON: () => ({}) } as DOMRect;
  });
}

/** The investigation page: it names its record in the shell. */
function NamesThePage({ name }: { name: string }) {
  const { setCrumbName } = useShell();
  useEffect(() => {
    setCrumbName({ key: ID, name, title: ID });
    return () => setCrumbName(null);
  }, [setCrumbName, name]);
  return null;
}

function mount(name = NAME) {
  return render(
    <MemoryRouter initialEntries={[`/hosts/${ID}`]}>
      <ShellProvider>
        <Topbar />
        <NamesThePage name={name} />
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  nameLines = 1;
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  });
  layout();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('usesMoreLines', () => {
  it('counts the lines by the line height', () => {
    const el = document.createElement('span');
    el.dataset.testid = 'topbar-crumb2';
    nameLines = 3;
    expect(usesMoreLines(el, CRUMB_NAME_LINES)).toBe(true);
    nameLines = 2;
    expect(usesMoreLines(el, CRUMB_NAME_LINES)).toBe(false);
  });

  it('states no overflow when the runtime gives no line height', () => {
    // Any other element has the line height of the runtime: none here.
    const el = document.createElement('span');
    expect(usesMoreLines(el, CRUMB_NAME_LINES)).toBe(false);
  });
});

describe('the name of the page in the top bar', () => {
  it('shows a name that uses two lines, with the id in the hover text', async () => {
    nameLines = 2;
    mount();
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(NAME));
    expect(screen.getByTestId('topbar-crumb2').getAttribute('title')).toBe(ID);
    expect(screen.getByTestId('topbar-breadcrumb').className).toContain('min-w-0');
  });

  it('falls back to the id for a name that uses three lines, with the name in the hover text', async () => {
    nameLines = 3;
    mount();
    // The page sets the name after its first render. Wait for the hover text
    // to hold it: the name reached the bar, and the bar measured it.
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').getAttribute('title')).toBe(NAME));
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.textContent).toBe(ID);
    // The id stays on one line and the box does not shrink under it.
    expect(crumb.className).toContain('whitespace-nowrap');
    expect(screen.getByTestId('topbar-breadcrumb').className).toContain('flex-none');
  });

  it('measures a new name again', async () => {
    nameLines = 3;
    const { rerender } = mount();
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(ID));
    nameLines = 1;
    await act(async () => {
      rerender(
        <MemoryRouter initialEntries={[`/hosts/${ID}`]}>
          <ShellProvider>
            <Topbar />
            <NamesThePage name="Security Onion - SOC Login Failure" />
          </ShellProvider>
        </MemoryRouter>,
      );
    });
    await waitFor(() =>
      expect(screen.getByTestId('topbar-crumb2').textContent).toBe('Security Onion - SOC Login Failure'),
    );
  });

  // Review 2026-12-06, shell-r3. The name was measured again on a change of
  // a flag for a long health label. From "1 degraded" to "2 down, 1
  // degraded" the flag stayed true, and a name that took a third line stayed.
  it('measures the name again when the words of the health label change', async () => {
    const slow = { ok: false, kind: 'slow', detail: 'slow' };
    const down = { ok: false, detail: 'down' };
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: slow,
      so: { ok: true, detail: 'ok' },
      pcap: null,
    } as never);
    nameLines = 2;
    mount();
    await waitFor(() => expect(screen.getByText('1 degraded')).toBeTruthy());
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(NAME));
    // The longer label takes room, and the name now uses three lines.
    vi.mocked(getHealth).mockResolvedValue({ es: down, llm: slow, so: down, pcap: null } as never);
    nameLines = 3;
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await waitFor(() => expect(screen.getByText('2 down, 1 degraded')).toBeTruthy());
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(ID));
  });
});

// Walk 3 (2026-12-06, shell-x2): with Ask soc-ai open the name stood three
// times in one screen: the bar, the h1 and the scope line of the panel. The
// bar shows the short form while the panel is open.
function AskToggle() {
  const chat = useChat();
  return (
    <button type="button" onClick={() => (chat?.open ? chat.closeChat() : chat?.openChat({ general: true }))}>
      toggle ask
    </button>
  );
}

describe('the name of the page with Ask soc-ai open', () => {
  it('shows the short form while the panel is open, and the name after it closes', async () => {
    nameLines = 1;
    render(
      <MemoryRouter initialEntries={[`/hosts/${ID}`]}>
        <ShellProvider>
          <ChatProvider generalEnabled>
            <Topbar />
            <NamesThePage name={NAME} />
            <AskToggle />
          </ChatProvider>
        </ShellProvider>
      </MemoryRouter>,
    );
    // NEGATIVE CONTROL: with the panel shut the bar shows the name.
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(NAME));
    act(() => screen.getByRole('button', { name: 'toggle ask' }).click());
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(ID));
    expect(screen.getByTestId('topbar-crumb2').getAttribute('title')).toBe(NAME);
    act(() => screen.getByRole('button', { name: 'toggle ask' }).click());
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(NAME));
  });
});
