// New hunt in the demo with private copies. A script gives no true answer to a
// free objective, so the drawer lists the questions of the sample hunts that an
// analyst started, and each one opens its own hunt.
import { Link } from 'react-router-dom';
import { getHunts } from '../lib/api';
import { STARTED_HUNT } from '../lib/demo';
import { useAsync } from '../lib/useAsync';
import { Drawer } from './Drawer';
import { PressError } from './PressError';
import { LoadingInline } from './States';
import { Button } from './ui/Button';

export function DemoHuntQuestions({ onClose }: { onClose: () => void }) {
  const { data, error } = useAsync(() => getHunts({ kind: 'chat' }), []);
  const hunts = (data ?? []).filter((h) => h.status === 'complete');
  return (
    <Drawer
      open
      onClose={onClose}
      header={
        <div className="flex min-w-0 flex-1 items-center justify-between gap-2.5">
          <span className="text-body font-semibold">New hunt</span>
          <Button variant="quiet" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      <div className="p-4 text-body">
        <p className="text-text-2">
          The demo has a sample hunt for each question below. A live deployment also takes your own objective.
        </p>
        {!data && !error && <LoadingInline>Reading the questions</LoadingInline>}
        {error && <PressError alert text={error.message} className="mt-3 text-body text-danger" />}
        {data && hunts.length === 0 && <p className="mt-3 text-dim">The demo has no question now.</p>}
        <ul className="mt-3 space-y-2">
          {hunts.map((h) => (
            <li key={h.id}>
              <Link
                to={`/hunts/${h.id}`}
                state={STARTED_HUNT.state}
                className="block rounded-control border border-border-strong bg-surface-3 px-3 py-2 text-left text-text-2 transition-colors duration-120 ease-out hover:border-faint hover:text-text"
              >
                {h.objective}
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </Drawer>
  );
}
