// The View menu of a list toolbar (P-14): the density, the sort and Save view
// stand in one menu, and each choice stays reachable by keyboard.
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ListToolbar, type ListToolbarProps } from './ListToolbar';

const show = (o: Partial<ListToolbarProps> = {}) =>
  render(
    <>
      <ListToolbar
        presets={[{ id: 'all', label: 'All', active: true }]}
        onPreset={vi.fn()}
        viewMenu={<button aria-pressed>Compact</button>}
        onSaveView={vi.fn()}
        {...o}
      />
      <button>After</button>
    </>,
  );
const trigger = () => screen.getByRole('button', { name: 'View' });
const menu = () => screen.queryByRole('dialog', { name: 'View' });

describe('the View menu', () => {
  it('holds the choices and Save view, and the row holds none of them', async () => {
    show();
    expect(screen.queryByRole('button', { name: 'Compact' })).toBeNull();
    expect(screen.queryByRole('button', { name: /Save view/ })).toBeNull();
    expect(trigger()).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(trigger());
    expect(trigger()).toHaveAttribute('aria-expanded', 'true');
    expect(menu()).toContainElement(screen.getByRole('button', { name: 'Compact' }));
    expect(menu()).toContainElement(screen.getByRole('button', { name: /Save view/ }));
  });

  it('opens and closes from the keyboard, and Escape gives the focus back', async () => {
    show();
    act(() => trigger().focus());
    await userEvent.keyboard('{Enter}');
    await userEvent.tab();
    expect(screen.getByRole('button', { name: 'Compact' })).toHaveFocus();
    await userEvent.keyboard('{Escape}');
    expect(menu()).toBeNull();
    expect(trigger()).toHaveFocus();
  });

  it('closes when Tab leaves it', async () => {
    show({ onSaveView: undefined });
    act(() => trigger().focus());
    await userEvent.keyboard('{Enter}');
    await userEvent.tab();
    await userEvent.tab();
    expect(screen.getByRole('button', { name: 'After' })).toHaveFocus();
    expect(menu()).toBeNull();
  });

  it('saves a view from the menu and closes', async () => {
    const onSaveView = vi.fn().mockResolvedValue(undefined);
    show({ onSaveView });
    await userEvent.click(trigger());
    await userEvent.click(screen.getByRole('button', { name: /Save view/ }));
    await userEvent.type(screen.getByLabelText('Name this view'), 'Night{Enter}');
    expect(onSaveView).toHaveBeenCalledWith('Night');
    await waitFor(() => expect(menu()).toBeNull());
    expect(trigger()).toHaveFocus();
  });

  it('keeps the name after a refused save, with the reason beside it', async () => {
    show({ onSaveView: vi.fn().mockRejectedValue(new Error('no')), viewError: 'You have too many views.' });
    await userEvent.click(trigger());
    await userEvent.click(screen.getByRole('button', { name: /Save view/ }));
    await userEvent.type(screen.getByLabelText('Name this view'), 'Night{Enter}');
    expect(screen.getByLabelText('Name this view')).toHaveValue('Night');
    expect(menu()).toHaveTextContent('You have too many views.');
  });

  it('Escape in the name ends the name, and the next Escape closes the menu', async () => {
    show();
    await userEvent.click(trigger());
    await userEvent.click(screen.getByRole('button', { name: /Save view/ }));
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByLabelText('Name this view')).toBeNull();
    expect(menu()).not.toBeNull();
    await userEvent.keyboard('{Escape}');
    expect(menu()).toBeNull();
  });

  it('NEGATIVE CONTROL: a list with no view menu keeps Save view in the row', () => {
    show({ viewMenu: undefined });
    expect(screen.queryByRole('button', { name: 'View' })).toBeNull();
    expect(screen.getByRole('button', { name: /Save view/ })).toBeTruthy();
  });
});
