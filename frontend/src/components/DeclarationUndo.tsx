import { useState } from 'react';
import { clearDossierOverride, setDossierOverride } from '../lib/api';
import { fieldLabel, valueText } from '../lib/hostDossier';
import type { Dossier, DossierField, DossierFieldName } from '../lib/types';
import { useSession } from '../shell/Session';
import { Receipt } from './ui/Receipt';

// ---------------------------------------------------------------------------
// Undo for one declaration on the host page.
//
// The way back from a declaration was two clicks into a long Remove button
// inside the Edit form (dogfood 2026-10-19, R4-I4). After a declaration
// saves, the page states what changed and offers Undo until the operator
// closes the note or makes the next change.
// ---------------------------------------------------------------------------

/** One field a write changed: its state before and after. */
export interface DeclarationChange {
  ip: string;
  field: DossierFieldName;
  before: DossierField;
  after: DossierField;
}

function sameDeclaration(a: DossierField, b: DossierField): boolean {
  if (a.overridden !== b.overridden) return false;
  if (!a.overridden) return true;
  return (
    (a.value ?? null) === (b.value ?? null) &&
    JSON.stringify(a.value_json ?? null) === JSON.stringify(b.value_json ?? null) &&
    (a.operator_note ?? null) === (b.operator_note ?? null)
  );
}

/** The one declaration a write changed, or null when it changed none or
 *  more than one. A write on another address changes no field here. */
export function declarationChange(before: Dossier | null, after: Dossier): DeclarationChange | null {
  if (!before || before.ip !== after.ip) return null;
  const changed: DeclarationChange[] = [];
  for (const next of after.fields) {
    const prior = before.fields.find((f) => f.field === next.field);
    if (prior && !sameDeclaration(prior, next)) {
      changed.push({ ip: after.ip, field: next.field, before: prior, after: next });
    }
  }
  return changed.length === 1 ? changed[0] : null;
}

/** "Role declared: domain controller." or "Role declaration removed." */
export function declarationNote(change: DeclarationChange): string {
  const label = fieldLabel(change.field);
  if (!change.after.overridden) return `${label} declaration removed.`;
  const value = valueText(change.field, change.after.value, change.after.value_json);
  return value ? `${label} declared: ${value}.` : `${label} declared.`;
}

/** The write that puts the field back the way it was. */
export function undoDeclaration(change: DeclarationChange): Promise<Dossier> {
  const prior = change.before;
  if (!prior.overridden) return clearDossierOverride(change.ip, change.field);
  return setDossierOverride(change.ip, {
    field: change.field,
    ...(prior.value != null && prior.value.trim() !== '' ? { value: prior.value } : {}),
    ...(prior.value_json != null ? { value_json: prior.value_json } : {}),
    ...(prior.operator_note ? { note: prior.operator_note } : {}),
  });
}

/** The line of the receipt with an author: "declared the role: domain
 *  controller." or "gave the role back to soc-ai." The author leads it, in
 *  the Receipt. */
function receiptLine(change: DeclarationChange): string {
  const label = fieldLabel(change.field).toLowerCase();
  if (!change.after.overridden) return `gave the ${label} back to soc-ai.`;
  const value = valueText(change.field, change.after.value, change.after.value_json);
  return value ? `declared the ${label}: ${value}.` : `declared the ${label}.`;
}

/** The words of the undo button: the write that it makes. */
export function undoLabel(change: DeclarationChange): string {
  const label = fieldLabel(change.field).toLowerCase();
  if (!change.before.overridden) return `Undo: remove the declared ${label}`;
  const prior = valueText(change.field, change.before.value, change.before.value_json);
  return prior ? `Undo: put back the ${label} ${prior}` : `Undo: put back the earlier ${label}`;
}

/**
 * The closure of a declaration: one Receipt line with who, what and the UTC
 * time, and a quiet button that names the write of the undo. The note read
 * only "Role declared: workstation." with an unlabeled Undo in an accent
 * frame, about 400 px under the control that the analyst pressed (review
 * 2026-12-06, objects-r7). The page renders it under the header.
 */
export function DeclarationUndo({
  change,
  onUndone,
}: {
  change: DeclarationChange;
  /** The host after the Undo write. */
  onUndone: (next: Dossier) => void;
}) {
  const after = change.after;
  // The receipt names who wrote and when. A removal leaves no author on the
  // field, so the line read "Role declaration removed." with no who and no
  // when (lead item L-O1). The write is the one that this session made a
  // moment ago: the session names the author, and the time of the write is
  // the time of the receipt.
  const { me } = useSession();
  const [madeAt] = useState(() => new Date().toISOString());
  const who = after.overridden ? (after.operator_actor ?? null) : (me?.username?.trim() || null);
  const at = after.overridden ? after.operator_set_at : madeAt;
  const undo = () =>
    undoDeclaration(change)
      .then(onUndone)
      .catch((e: unknown) => {
        const msg = e instanceof Error ? e.message : 'The Undo did not save. Try again.';
        throw new Error(/^403\b/.test(msg) ? 'Only an admin can change this.' : msg);
      });
  // The plain receipt shape: one line with no frame and no close button. It
  // stood in a bordered box with a close control, and a panel holds no
  // bordered box (lead item L-O1). The next declaration replaces it.
  return (
    <div data-testid="declaration-undo" role="status" className="mb-3 px-1">
      <Receipt
        who={who ?? undefined}
        at={at}
        undo={{ label: undoLabel(change), onUndo: undo, testId: 'declaration-undo-button' }}
      >
        {who ? receiptLine(change) : declarationNote(change)}
      </Receipt>
    </div>
  );
}
