import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { api, type BackendResponse } from '../lib/api';
import type { ImportCertificate } from '../lib/nginx-stream-import';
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
function mockApi(backends: BackendResponse[], unread: 'backends' | 'streams' | 'routes' | null = null, certificates: ImportCertificate[] = []) {
  vi.spyOn(api, 'listBackends').mockResolvedValue((unread === 'backends' ? { error: 'unavailable' } : { data: { backends } }) as never);
  vi.spyOn(api, 'listStreams').mockResolvedValue((unread === 'streams' ? { error: 'unavailable' } : { data: { streams: [] } }) as never);
  vi.spyOn(api, 'listRoutes').mockResolvedValue((unread === 'routes' ? { error: 'unavailable' } : { data: { routes: [] } }) as never);
  vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates } } as never);
}

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

function wizard() {
  return render(NginxImportWizard, { props: { open: true, onclose: () => {}, onimported: () => {} } });
}

async function toPreview() {
  await fireEvent.click(screen.getByText('Continue'));
  await screen.findByText('Stream preview');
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
    // Includes inside stream {} hold back only the streams reading them.
    expect(screen.getByText('Continue')).not.toBeDisabled();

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

describe('NginxImportWizard: what the analysis counts', () => {
  it('counts the blocks of http and stream together', async () => {
    mockApi([]);
    const { container } = wizard();
    await parse(
      container,
      `stream {
    upstream db { server 192.0.2.10:5432; }
    server { listen 15432; proxy_pass db; }
}
http {
    upstream web { server 192.0.2.11:8080; }
    server { listen 80; server_name www.example.com; location / { proxy_pass http://web; } }
}
`,
    );
    const counted = [...container.querySelectorAll('.summary-row span')].map((s) => s.textContent);
    expect(counted).toEqual(['2 server block(s)', '2 upstream block(s)', '1 route(s) to import', '1 stream(s) to import']);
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
    expect(screen.getAllByText(/could not be read/, { selector: '.stream-import-list .stream-import-blocker' }).length).toBeGreaterThan(0);
    expect(screen.getByText('Will be created')).toBeInTheDocument();
    expect(screen.getByText('Apply import')).toBeDisabled();
  });

  it('with the backends unread, a stream linking one is held back, not told none exists', async () => {
    mockApi([BACKEND], 'backends');
    const { container } = wizard();
    await parse(container, PG);
    await toPreview();
    expect(screen.getByText(/stored backends could not be read/, { selector: '.stream-import-list .stream-import-blocker' })).toBeInTheDocument();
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

describe('NginxImportWizard: an include inside stream {} holds back the streams only', () => {
  const HTTP_AND_STREAM = `http {
    server {
        listen 80;
        server_name www.example.com;
        location / {
            proxy_pass http://10.0.0.20:8080;
        }
    }
}
stream {
    include /etc/nginx/stream/limits.conf;
    server {
        listen 9000;
        proxy_pass 10.0.0.21:9000;
    }
}
`;

  it('the HTTP side goes on; the stream waits for the file, or is left out', async () => {
    mockApi([]);
    const { container } = wizard();
    await parse(container, HTTP_AND_STREAM);
    expect(screen.getByText('Continue')).not.toBeDisabled();
    await toPreview();
    expect(screen.getByText(/reads include \/etc\/nginx\/stream\/limits\.conf/, { selector: '.stream-import-blocker' })).toBeInTheDocument();
    expect(screen.getByText('Apply import')).toBeDisabled();
    await fireEvent.click(container.querySelector('.stream-import-include input[type="checkbox"]')!);
    expect(screen.getByText('Apply import')).not.toBeDisabled();
  });

  it('an include the HTTP side reads still blocks Continue', async () => {
    mockApi([]);
    const { container } = wizard();
    await parse(container, HTTP_AND_STREAM.replace('        server_name www.example.com;\n', '        server_name www.example.com;\n        include /etc/nginx/snippets/site.conf;\n'));
    expect(screen.getByText('Continue')).toBeDisabled();
  });
});

describe('NginxImportWizard: answers belong to the configuration they were given for', () => {
  const dns = (backend: string) => `stream {\n    server {\n        listen 53 udp;\n        proxy_pass ${backend}:53;\n    }\n}\n`;

  it('a different configuration starts the answers over, though its stream bears the same name', async () => {
    mockApi([]);
    const { container } = wizard();
    await parse(container, dns('10.0.0.53'));
    await toPreview();
    expect(screen.getByText('Apply import')).toBeDisabled();
    await fireEvent.change(screen.getByPlaceholderText('192.0.2.0/24, 2001:db8::/32'), { target: { value: '192.0.2.0/24' } });
    expect(screen.getByText('Apply import')).not.toBeDisabled();

    await fireEvent.click(screen.getByText('Back'));
    await screen.findByText('Analysis results');
    await fireEvent.click(screen.getByText('Back'));
    await parse(container, dns('10.0.0.54'));
    await toPreview();
    expect(screen.getByText('Apply import')).toBeDisabled();
    expect(screen.getByText(/exposed address/, { selector: '.stream-import-blocker' })).toBeInTheDocument();
  });

  it('a certificate chosen on the same configuration keeps the other answers', async () => {
    mockApi([], null, [{ id: 'c1', domain: 'app.example.com', san_domains: [] }]);
    const { container } = wizard();
    await parse(
      container,
      'stream {\n    server {\n        listen 8443 ssl;\n        ssl_certificate /etc/ssl/other.pem;\n        ssl_verify_client on;\n        proxy_pass 10.0.0.90:8080;\n    }\n}\n',
    );
    await toPreview();
    await fireEvent.change(screen.getByPlaceholderText('-----BEGIN CERTIFICATE-----'), { target: { value: PEM } });
    expect(screen.getByText('Apply import')).toBeDisabled();
    await fireEvent.change(container.querySelector('.stream-import-field select')!, { target: { value: 'c1' } });
    await waitFor(() => expect(screen.getByText('Apply import')).not.toBeDisabled());
    expect((screen.getByPlaceholderText('-----BEGIN CERTIFICATE-----') as HTMLTextAreaElement).value).toBe(PEM);
  });
});

describe('NginxImportWizard: the text shown is the text parsed', () => {
  it('after Back with pasted include content, each annotation stays on its line', async () => {
    mockApi([]);
    const { container } = wizard();
    await parse(container, CONFIG);
    for (const [i, path] of Object.keys(INCLUDED).entries()) {
      await fireEvent.input(container.querySelector(`#nginx-import-include-${i}`)!, { target: { value: INCLUDED[path] } });
    }
    await fireEvent.click(screen.getByText('Back'));
    await fireEvent.click(screen.getByText('Parse & Analyze'));
    await screen.findByText('Analysis results');
    const lines = [...container.querySelectorAll('.resolved-line')].map((line) => ({
      text: line.querySelector('.resolved-text')?.textContent ?? '',
      annotation: line.querySelector('.resolved-annotation')?.textContent ?? '',
    }));
    expect(lines.find((l) => l.text.includes('proxy_connect_timeout'))?.annotation).toBe('connect_timeout_ms');
    expect(lines.find((l) => l.text.includes('listen 443'))?.annotation).toBe('one Lorica stream per listen line');
    expect(lines.find((l) => l.text.includes('server 10.0.0.7:8443'))?.annotation).toBe('a backend linked to the stream');
  });
});
