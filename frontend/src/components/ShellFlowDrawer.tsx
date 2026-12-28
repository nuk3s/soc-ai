import { Suspense, useCallback, useRef } from 'react';
import { useLocation, useSearchParams } from 'react-router-dom';
import { lazyWithReload, PartFailed } from '../lib/lazyWithReload';
import { useModalSurface } from '../lib/useModalSurface';
import { Button } from './ui/Button';

/** The state of a drawer whose file did not load. A box over the page: in the
 *  row of the shell it took the width of the page, and nothing closed it. */
function DrawerFailed({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useModalSurface({ open: true, onClose, containerRef: ref });
  return (
    <>
      <div onClick={onClose} className="fixed inset-0 z-40 bg-bg/60" />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label="How this flows"
        tabIndex={-1}
        className="fixed right-4 top-16 z-[41] flex w-[420px] max-w-[92vw] flex-col items-center gap-2 rounded-panel border border-border-2 bg-surface-1 p-4 shadow-drawer outline-none"
      >
        <PartFailed />
        <Button variant="quiet" onClick={onClose}>
          Close
        </Button>
      </div>
    </>
  );
}

// The shell mounts this on every page. The drawer and its sentences load on
// the first open, so they stay out of the entry chunk (lib/entryBudget.ts).
const HowThisFlowsDrawer = lazyWithReload(
  () => import('./HowThisFlows').then((m) => ({ default: m.HowThisFlowsDrawer })),
  DrawerFailed,
);

/** The address parameter that opens the drawer. */
export const FLOW_PARAM = 'flow';

/** The page that mounts its own drawer. The shell copy stays off there. */
const HUNTS_PATH = '/hunts';

/**
 * The drawer at the shell level. It opens from `?flow=1` on any page and
 * closes by taking the parameter out of the address, with no new history
 * entry, so the page under it keeps its place.
 */
export function ShellFlowDrawer() {
  const [params, setParams] = useSearchParams();
  const { pathname } = useLocation();
  const open = params.get(FLOW_PARAM) === '1' && pathname !== HUNTS_PATH;
  const close = useCallback(() => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete(FLOW_PARAM);
        return next;
      },
      { replace: true },
    );
  }, [setParams]);
  if (!open) return null;
  return (
    <Suspense fallback={null}>
      <HowThisFlowsDrawer open onClose={close} />
    </Suspense>
  );
}
