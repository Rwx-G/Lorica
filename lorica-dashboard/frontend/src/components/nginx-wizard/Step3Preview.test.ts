import { render } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';

import { parseNginxConfig } from '../../lib/nginx-parser';
import { backendDraftAddress, importNginxStreams, linkedBackendKeys, type NginxStreamImport } from '../../lib/nginx-stream-import';
import referenceConfig from '../../../../../tests-e2e-docker/test-runner/l4/nginx-stream-reference.conf?raw';
import { editedDraft, streamsReady, type StreamEdit } from './stream-preview';
import Step3Preview from './Step3Preview.svelte';

/** The preview of the import of the Story 12.17 reference configuration, with the operator's edits applied as the wizard applies them. */
function renderPreview(imported: NginxStreamImport, streamEdits: Record<string, StreamEdit>) {
  const streamDrafts = imported.streams.map((d) => editedDraft(d, streamEdits[d.request.name]));
  return render(Step3Preview, {
    props: {
      importRoutes: [],
      streamDrafts,
      streamBackends: imported.backends,
      streamEdits,
      certificates: [],
      attachmentsChecked: imported.attachmentsChecked,
      applyBlocked: !streamsReady(streamDrafts, streamEdits),
      previewTab: 0,
      applying: false,
      onEditStream: () => {},
      onChooseCertificate: () => {},
      onBack: () => {},
      onApply: () => {},
    },
  });
}

function applyButton(container: HTMLElement): HTMLButtonElement {
  return [...container.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Apply import') as HTMLButtonElement;
}

describe('Step3Preview on the reference nginx stream configuration', () => {
  const imported = importNginxStreams(parseNginxConfig(referenceConfig.replace(/\r\n/g, '\n')), { existingStreamNames: [], certificates: [] });

  it('shows one card per stream, each with the backends it links', () => {
    const { container } = renderPreview(imported, {});
    const cards = [...container.querySelectorAll('.stream-import-card')];
    expect(imported.streams.length).toBeGreaterThan(0);
    expect(cards.map((card) => card.querySelector('.stream-import-include code')?.textContent)).toEqual(imported.streams.map((d) => d.request.name));
    for (const [i, draft] of imported.streams.entries()) {
      const shown = [...cards[i].querySelectorAll('.backend-addr')].map((a) => a.textContent);
      expect(shown, draft.request.name).toEqual(linkedBackendKeys(draft.request).map(backendDraftAddress));
      expect(shown.length, draft.request.name).toBeGreaterThan(0);
    }
    expect(container.querySelector('.stream-import-blocker')).toBeNull();
    expect(applyButton(container)).not.toBeDisabled();
  });

  it('keeps Apply off while a kept stream is blocked, and on once it is left out', () => {
    const udp = imported.streams.find((d) => d.request.protocol === 'udp');
    expect(udp).toBeDefined();
    // The allowlist emptied: the UDP stream on an exposed address needs one, or a cap.
    const blocked = renderPreview(imported, { [udp!.request.name]: { include: true, source_allow_cidrs: [] } });
    expect(blocked.container.querySelectorAll('.stream-import-card .badge-error')).toHaveLength(1);
    expect(applyButton(blocked.container)).toBeDisabled();
    blocked.unmount();

    const leftOut = renderPreview(imported, { [udp!.request.name]: { include: false, source_allow_cidrs: [] } });
    expect(applyButton(leftOut.container)).not.toBeDisabled();
  });
});
