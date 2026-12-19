import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { api, type BackendResponse } from '../lib/api';
import NginxImportWizard from './NginxImportWizard.svelte';

/** A stream configuration whose upstream, map names and a server setting come from three include files. */
const CONFIG = `stream {
    include /etc/nginx/stream/upstreams.conf;
    map $ssl_preread_server_name $u {
        include /etc/nginx/stream/names.map;
    }
    server {
        listen 443;
        ssl_preread on;
        include /etc/nginx/stream/common.conf;
        proxy_pass $u;
    }
}
`;

const INCLUDED: Record<string, string> = {
  '/etc/nginx/stream/upstreams.conf': 'upstream app {\n    server 10.0.0.7:8443;\n}',
  '/etc/nginx/stream/names.map': 'app.example.com app;',
  '/etc/nginx/stream/common.conf': 'proxy_connect_timeout 5s;',
};

/** What the API answers the wizard reads before step 2, a list left out answering an error. */
function mockApi(backends: BackendResponse[], unread: 'streams' | 'routes' | null = null) {
  vi.spyOn(api, 'listBackends').mockResolvedValue({ data: { backends } } as never);
  vi.spyOn(api, 'listStreams').mockResolvedValue((unread === 'streams' ? { error: 'unavailable' } : { data: { streams: [] } }) as never);
  vi.spyOn(api, 'listRoutes').mockResolvedValue((unread === 'routes' ? { error: 'unavailable' } : { data: { routes: [] } }) as never);
  vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [] } } as never);
}

async function parse(container: HTMLElement, config: string) {
  await fireEvent.input(container.querySelector('.config-textarea')!, { target: { value: config } });
  await fireEvent.click(screen.getByText('Parse & Analyze'));
  await screen.findByText('Analysis results');
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('NginxImportWizard: includes in stream blocks', () => {
  it('asks for each stream include, and the pasted files make the stream', async () => {
    mockApi([]);
    const { container } = render(NginxImportWizard, { props: { open: true, onclose: () => {}, onimported: () => {} } });
    await parse(container, CONFIG);

    const asked = [...container.querySelectorAll('.include-label code')].map((c) => c.textContent);
    expect(asked).toEqual(Object.keys(INCLUDED));
    expect(screen.getByText('Continue')).toBeDisabled();

    for (const [i, path] of asked.entries()) {
      await fireEvent.input(container.querySelector(`#nginx-import-include-${i}`)!, { target: { value: INCLUDED[path!] } });
    }
    await fireEvent.click(screen.getByText('Re-parse'));
    await waitFor(() => expect(screen.queryByText('Unresolved includes')).not.toBeInTheDocument());
    expect(screen.getByText('Continue')).not.toBeDisabled();

    await fireEvent.click(screen.getByText('Continue'));
    await screen.findByText('Stream preview');
    expect(screen.getByText('rule app: app.example.com')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.7:8443')).toBeInTheDocument();
    expect(container.querySelector('.stream-import-settings')?.textContent).toContain('connect_timeout_ms 5000');
  });
});

describe('NginxImportWizard: stored lists the API did not answer', () => {
  const BACKEND = { id: '<BACKEND_ID>', address: '10.0.0.5:5432', weight: 100, health_check_enabled: false, health_check: { kind: 'tcp_connect' } } as BackendResponse;
  const PG = 'stream {\n    server {\n        listen 5432;\n        proxy_pass 10.0.0.5:5432;\n    }\n}\n';

  it.each(['streams', 'routes'] as const)('with the %s unread, a stream on a stored backend is blocked and Apply is off', async (unread) => {
    mockApi([BACKEND], unread);
    const { container } = render(NginxImportWizard, { props: { open: true, onclose: () => {}, onimported: () => {} } });
    await parse(container, PG);
    await fireEvent.click(screen.getByText('Continue'));
    await screen.findByText('Stream preview');
    expect(screen.getByText(/could not be read/, { selector: '.stream-import-list .stream-import-blocker' })).toBeInTheDocument();
    expect(screen.getByText('Will be created')).toBeInTheDocument();
    expect(screen.getByText('Apply import')).toBeDisabled();
  });

  it('with every list read, the same stream reuses the stored backend and can be applied', async () => {
    mockApi([BACKEND]);
    const { container } = render(NginxImportWizard, { props: { open: true, onclose: () => {}, onimported: () => {} } });
    await parse(container, PG);
    await fireEvent.click(screen.getByText('Continue'));
    await screen.findByText('Stream preview');
    expect(screen.getByText('Exists in Lorica')).toBeInTheDocument();
    expect(container.querySelector('.stream-import-list .stream-import-blocker')).toBeNull();
    expect(screen.getByText('Apply import')).not.toBeDisabled();
  });
});
