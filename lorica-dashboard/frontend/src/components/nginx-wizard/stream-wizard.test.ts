import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, it, expect, vi } from 'vitest';

import { convertToLoricaRoutes, parseNginxConfig } from '../../lib/nginx-parser';
import { importNginxStreams } from '../../lib/nginx-stream-import';
import { streamDirectiveEntry } from '../../lib/nginx-stream-map';
import { STREAM_BADGES } from '../../lib/streams';
import { httpImportPlan } from './import-pipeline';
import Step2Analysis from './Step2Analysis.svelte';
import StreamPreviewCard from './StreamPreviewCard.svelte';
import type { BackendCheck } from './types';

const CONFIG = `http {
    server {
        listen 80;
        server_name a.example.com;
        location / {
            proxy_pass http://10.0.0.8:8080;
        }
    }
}
stream {
    server {
        listen 5432;
        proxy_pass 10.0.0.5:5432;
    }
}
`;

function annotationOf(container: HTMLElement, needle: string): string {
  const line = [...container.querySelectorAll('.resolved-line')].find((l) => l.textContent?.includes(needle));
  return line?.querySelector('.resolved-annotation')?.textContent ?? '';
}

describe('Step2Analysis with streams', () => {
  it('annotates a stream line from the stream map, never with its HTTP meaning', () => {
    const parseResult = parseNginxConfig(CONFIG);
    const streamImport = importNginxStreams(parseResult, { existingStreamNames: [], certificates: [] });
    const { container } = render(Step2Analysis, {
      props: {
        configText: CONFIG,
        parseResult,
        importRoutes: convertToLoricaRoutes(parseResult),
        streamImport,
        unresolvedIncludes: [],
        certEntries: [],
        backendChecks: [],
        tlsSkipVerifyAddressesPreview: new Set<string>(),
        tlsAddressesPreview: new Set<string>(),
        hasBlockingErrors: false,
        onReparse: () => {},
        onBackendPlanChange: () => {},
        onBack: () => {},
        onContinue: () => {},
      },
    });
    const streamListen = streamDirectiveEntry('server', 'listen')?.note ?? '';
    expect(annotationOf(container, 'listen 5432')).toBe(streamListen);
    expect(annotationOf(container, 'listen 80')).not.toBe(streamListen);
    expect(screen.getByText('1 stream(s) to import')).toBeInTheDocument();
  });

  it('reports a change of the backends to create once the check holds it, for the streams to be planned again', async () => {
    const parseResult = parseNginxConfig(CONFIG);
    const backendChecks: BackendCheck[] = [{ address: '10.0.0.8:8080', exists: false, willCreate: true }];
    const seen: boolean[] = [];
    render(Step2Analysis, {
      props: {
        configText: CONFIG,
        parseResult,
        importRoutes: convertToLoricaRoutes(parseResult),
        streamImport: null,
        unresolvedIncludes: [],
        certEntries: [],
        backendChecks,
        tlsSkipVerifyAddressesPreview: new Set<string>(),
        tlsAddressesPreview: new Set<string>(),
        hasBlockingErrors: false,
        onReparse: () => {},
        onBackendPlanChange: () => seen.push(backendChecks[0].willCreate),
        onBack: () => {},
        onContinue: () => {},
      },
    });
    await fireEvent.click(screen.getByRole('checkbox'));
    expect(seen).toEqual([false]);
  });
});

describe('StreamPreviewCard', () => {
  it('asks to acknowledge a local backend, and reports the answer', async () => {
    const parsed = parseNginxConfig('stream {\n    server {\n        listen 9000;\n        proxy_pass 127.0.0.1:9000;\n    }\n}\n');
    const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates: [] });
    const onEdit = vi.fn();
    render(StreamPreviewCard, {
      props: {
        draft: imported.streams[0],
        edit: { include: true },
        backends: imported.backends,
        certificates: [],
        onEdit,
        onChooseCertificate: () => {},
      },
    });
    expect(screen.getByText('blocked')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('checkbox', { name: /allow_local_backend/ }));
    expect(onEdit).toHaveBeenCalledWith({ allow_local_backend: true });
  });

  it('shows a backend the stream shares with an imported route as such', () => {
    const parsed = parseNginxConfig(CONFIG.replace('10.0.0.5:5432', '10.0.0.8:8080'));
    const routes = convertToLoricaRoutes(parsed);
    const http = httpImportPlan(routes, [{ address: '10.0.0.8:8080', exists: false, willCreate: true }]);
    const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates: [], http });
    render(StreamPreviewCard, {
      props: { draft: imported.streams[0], edit: { include: true }, backends: imported.backends, certificates: [], onEdit: () => {}, onChooseCertificate: () => {} },
    });
    expect(screen.getByText('Created for an imported route')).toBeInTheDocument();
    expect(screen.queryByText('Will be created')).toBeNull();
  });

  it('offers the certificates a path matches first, and reports the choice', async () => {
    const parsed = parseNginxConfig(
      'stream {\n    server {\n        listen 443 ssl;\n        ssl_certificate /etc/ssl/other.example.com.crt;\n        proxy_pass 10.0.0.9:443;\n    }\n}\n',
    );
    const certificates = [
      { id: 'c1', domain: 'a.example.com', san_domains: [] },
      { id: 'c2', domain: 'b.example.com', san_domains: [] },
    ];
    const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates });
    const onChooseCertificate = vi.fn();
    render(StreamPreviewCard, {
      props: { draft: imported.streams[0], edit: { include: true }, backends: imported.backends, certificates, onEdit: () => {}, onChooseCertificate },
    });
    await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'c2' } });
    expect(onChooseCertificate).toHaveBeenCalledWith('/etc/ssl/other.example.com.crt', 'c2');
  });

  it('shows one choice per certificate line, though two lines name one file', () => {
    const parsed = parseNginxConfig(
      'stream {\n    server {\n        listen 8443 ssl;\n        ssl_certificate /etc/ssl/app.example.com.pem;\n        proxy_ssl on;\n        proxy_ssl_certificate /etc/ssl/app.example.com.pem;\n        proxy_pass 10.0.0.9:443;\n    }\n}\n',
    );
    const certificates = [{ id: 'c1', domain: 'app.example.com', san_domains: [] }];
    const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates });
    expect(imported.streams[0].certificates).toHaveLength(2);
    render(StreamPreviewCard, {
      props: { draft: imported.streams[0], edit: { include: true }, backends: imported.backends, certificates, onEdit: () => {}, onChooseCertificate: () => {} },
    });
    expect(screen.getAllByRole('combobox')).toHaveLength(2);
  });

  it.each([
    ['proxy_ssl on, nginx verifying nothing by default', '        proxy_ssl on;\n', true],
    ['proxy_ssl_verify on', '        proxy_ssl on;\n        proxy_ssl_verify on;\n', false],
    ['no upstream TLS', '', false],
  ])('badges a stream that does not verify its backends (%s)', (_, tls, badged) => {
    const parsed = parseNginxConfig(`stream {\n    server {\n        listen 9000;\n${tls}        proxy_pass 10.0.0.90:9443;\n    }\n}\n`);
    const imported = importNginxStreams(parsed, { existingStreamNames: [], certificates: [] });
    render(StreamPreviewCard, {
      props: { draft: imported.streams[0], edit: { include: true }, backends: imported.backends, certificates: [], onEdit: () => {}, onChooseCertificate: () => {} },
    });
    const badge = screen.queryByText(STREAM_BADGES.unverified_upstream.label);
    if (badged) expect(badge).toHaveAttribute('title', STREAM_BADGES.unverified_upstream.help);
    else expect(badge).toBeNull();
  });
});
