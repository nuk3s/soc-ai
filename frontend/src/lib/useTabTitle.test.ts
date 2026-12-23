// R3-D15: hunt and lead tabs all read the one title of index.html.
import { render, renderHook } from '@testing-library/react';
import { createElement, Fragment } from 'react';
import { describe, expect, it } from 'vitest';

import { tabTitle, useTabTitle } from './useTabTitle';

describe('useTabTitle', () => {
  it('names the page, and restores the title on unmount', () => {
    document.title = 'soc-ai';
    const view = renderHook(({ name }) => useTabTitle(name), { initialProps: { name: 'Lead 5' } });
    expect(document.title).toBe('Lead 5 · soc-ai');
    view.rerender({ name: 'Lead 6' });
    expect(document.title).toBe('Lead 6 · soc-ai');
    view.unmount();
    expect(document.title).toBe('soc-ai');
  });

  it('leaves the title alone while the name is unknown', () => {
    document.title = 'before';
    renderHook(() => useTabTitle(null));
    expect(document.title).toBe('before');
    expect(tabTitle('  ')).toBe('');
  });

  // The shell and the page are siblings: the shell is first in the tree. A
  // sign-out unmounts both, and the sign-in page sets no title.
  const Title = ({ name }: { name: string }) => {
    useTabTitle(name);
    return null;
  };
  const tree = (shell: string, page: string | null) =>
    createElement(
      Fragment,
      null,
      createElement(Title, { key: 'shell', name: shell }),
      page === null ? null : createElement(Title, { key: 'page', name: page }),
    );

  it('restores the default title when the shell and the page unmount together', () => {
    document.title = 'soc-ai';
    const view = render(tree('Hosts', 'web-01'));
    expect(document.title).toBe('web-01 · soc-ai');
    view.unmount();
    expect(document.title).toBe('soc-ai');
  });

  it('shows the title of the shell when the page alone unmounts', () => {
    document.title = 'soc-ai';
    const view = render(tree('Hosts', 'web-01'));
    view.rerender(tree('Alerts', null));
    expect(document.title).toBe('Alerts · soc-ai');
  });

  it('keeps the title of the page when the title of the shell changes', () => {
    document.title = 'soc-ai';
    const view = render(tree('Hosts', 'web-01'));
    view.rerender(tree('Entity', 'web-01'));
    expect(document.title).toBe('web-01 · soc-ai');
  });
});
