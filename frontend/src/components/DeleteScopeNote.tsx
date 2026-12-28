import { DELETE_NOTE, DELETE_SCOPE_UNREAD, deleteScopeWords, getDeleteScope } from '../lib/deleteScope';
import { useAsync } from '../lib/useAsync';

/** The sentences of the confirm of a delete: the verdict and who set it, the
 *  case that stays, then what the delete removes. The verdict leads, because
 *  the record of the person goes with the investigation (panel, F6). The
 *  confirm works before the read lands and after it fails. */
export function DeleteScopeNote({ invId, id, className }: { invId: string; id: string; className?: string }) {
  const { data, error } = useAsync(() => getDeleteScope(invId), [invId]);
  const facts = data ? deleteScopeWords(data) : error ? DELETE_SCOPE_UNREAD : '';
  return (
    <div id={id} data-testid="delete-confirm-note" className={className}>
      {facts && <span className="break-words font-semibold">{facts}</span>} {DELETE_NOTE}
    </div>
  );
}
