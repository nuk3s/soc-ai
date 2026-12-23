import { Suspense, lazy, type ComponentProps } from 'react';

// The dialog loads on its first open, so it stays out of the first download of
// the console (lib/entryBudget.ts).
const Dialog = lazy(() => import('./ChangePasswordModal').then((m) => ({ default: m.ChangePasswordModal })));

/** The password dialog of the shell. It renders nothing while it is closed. */
export function LazyChangePasswordModal(props: ComponentProps<typeof Dialog>) {
  if (!props.open) return null;
  return (
    <Suspense fallback={null}>
      <Dialog {...props} />
    </Suspense>
  );
}
