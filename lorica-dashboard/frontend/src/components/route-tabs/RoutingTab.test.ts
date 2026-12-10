import { render, screen, waitFor, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth, type Role } from '../../lib/auth';
import { clusterStatus, type ClusterStatus } from '../../lib/cluster';
import { api, type AdcsAuthorityState, type CertificateResponse } from '../../lib/api';
import { ROUTE_DEFAULTS, type RouteFormState } from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import { testAuthority, testAuthorityState, testCertificate } from '../../test-adcs-fixtures';
import RoutingTab from './RoutingTab.svelte';

function as(role: Role): void {
  auth.set({ status: 'authenticated', username: role, role });
}

function routeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
  return reactive({
    ...ROUTE_DEFAULTS,
    backend_ids: [],
    hostname: 'app.corp.example.org',
    hostname_aliases: 'www.app.corp.example.org, *.corp.example.org',
    ...overrides,
  });
}

function served(state: AdcsAuthorityState = testAuthorityState()) {
  return vi.spyOn(api, 'getAdcsAuthority').mockResolvedValue({ data: state });
}

async function rendered(form: RouteFormState, certificates: CertificateResponse[] = []) {
  render(RoutingTab, { props: { form, backends: [], certificates } });
  // Let the mount-time authority read settle before asserting absence.
  await new Promise((resolve) => setTimeout(resolve, 0));
}

beforeEach(() => {
  vi.restoreAllMocks();
  as('operator');
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('RoutingTab AD CS offer', () => {
  it('names the uncovered hostnames, wildcard aliases dropped', async () => {
    served();
    await rendered(routeForm());
    const offer = await screen.findByTestId('adcs-route-offer');
    expect(offer).toHaveTextContent('app.corp.example.org, www.app.corp.example.org.');
    expect(offer).not.toHaveTextContent('*.corp.example.org');
  });

  it('counts every stored certificate, not only the selected one', async () => {
    served();
    await rendered(routeForm({ hostname_aliases: '' }), [
      testCertificate('other.corp.example.org', ['app.corp.example.org']),
    ]);
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('is not offered when no authority is configured', async () => {
    served(testAuthorityState({ authority: null }));
    await rendered(routeForm());
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('is not offered while the authority is in the failed state', async () => {
    served(testAuthorityState({ authority: testAuthority({ failed_since: '2026-10-20T08:00:00Z' }) }));
    await rendered(routeForm());
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('is not offered on a follower, by the API flag', async () => {
    served(testAuthorityState({ follower: true }));
    await rendered(routeForm());
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('is not offered on a follower, by the cluster role, and reads nothing', async () => {
    clusterStatus.set({ role: 'follower' } as ClusterStatus);
    const get = served();
    await rendered(routeForm());
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
    expect(get).not.toHaveBeenCalled();
  });

  it('is not offered to a Viewer, and reads nothing', async () => {
    as('viewer');
    const get = served();
    await rendered(routeForm());
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
    expect(get).not.toHaveBeenCalled();
  });

  it('is not offered for an IP hostname, which needs an uploaded certificate with an IP SAN', async () => {
    served();
    await rendered(routeForm({ hostname: '192.0.2.10', hostname_aliases: '' }));
    const notice = await screen.findByTestId('adcs-route-ip-notice');
    expect(notice).toHaveTextContent('192.0.2.10');
    expect(notice).toHaveTextContent('IP address SAN');
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('offers the DNS names alone beside an IP hostname, and names the address apart', async () => {
    served();
    await rendered(routeForm({ hostname: '[2001:db8::1]', hostname_aliases: 'app.corp.example.org' }));
    const offer = await screen.findByTestId('adcs-route-offer');
    expect(offer).toHaveTextContent('this hostname: app.corp.example.org.');
    expect(offer).not.toHaveTextContent('2001:db8::1');
    expect(screen.getByTestId('adcs-route-ip-notice')).toHaveTextContent('[2001:db8::1]');
  });

  it('says nothing about an IP hostname a stored certificate carries', async () => {
    served();
    await rendered(routeForm({ hostname: '192.0.2.10', hostname_aliases: '' }), [
      testCertificate('ip.corp.example.org', [], { san_ips: ['192.0.2.10'] }),
    ]);
    expect(screen.queryByTestId('adcs-route-ip-notice')).not.toBeInTheDocument();
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });
});

// Issue #53: the selected certificate covers an IP hostname by its IP
// address SANs, which the tab must pass on to the coverage check.
describe('RoutingTab certificate coverage warning', () => {
  const ipCertificate = () =>
    testCertificate('ip.corp.example.org', [], { id: 'cert-ip', san_ips: ['192.0.2.10'] });

  it('names only the hostname the selected certificate leaves out, an IP SAN covering the address', async () => {
    served();
    await rendered(
      routeForm({ hostname: '192.0.2.10', hostname_aliases: 'other.corp.example.org', certificate_id: 'cert-ip' }),
      [ipCertificate()],
    );
    const warning = await screen.findByTestId('cert-uncovered-warning');
    expect(warning).toHaveTextContent('Certificate does not cover this hostname: other.corp.example.org.');
    expect(warning).not.toHaveTextContent('this hostname: 192.0.2.10');
  });

  it('says nothing when the IP SAN covers the IP hostname', async () => {
    served();
    await rendered(routeForm({ hostname: '192.0.2.10', hostname_aliases: '', certificate_id: 'cert-ip' }), [
      ipCertificate(),
    ]);
    expect((document.getElementById('certificate') as HTMLSelectElement).value).toBe('cert-ip');
    expect(screen.queryByTestId('cert-uncovered-warning')).not.toBeInTheDocument();
  });

  it('names an IP hostname the certificate does not carry, listing its IP SANs', async () => {
    served();
    await rendered(routeForm({ hostname: '192.0.2.11', hostname_aliases: '', certificate_id: 'cert-ip' }), [
      ipCertificate(),
    ]);
    const warning = await screen.findByTestId('cert-uncovered-warning');
    expect(warning).toHaveTextContent('this hostname: 192.0.2.11.');
    expect(warning).toHaveTextContent('Cert SAN list: 192.0.2.10.');
  });
});

describe('RoutingTab AD CS issuance', () => {
  it('confirms the uncovered names, then selects the issued certificate', async () => {
    served();
    const issued = testCertificate('app.corp.example.org', ['app.corp.example.org', 'www.app.corp.example.org'], {
      id: 'cert-issued',
      source: 'adcs',
    });
    const issue = vi.spyOn(api, 'issueAdcsCertificate').mockResolvedValue({ data: issued });
    const list = vi.spyOn(api, 'listCertificates').mockResolvedValue({ data: { certificates: [issued] } });
    const form = routeForm();
    await rendered(form);

    await fireEvent.click(await screen.findByRole('button', { name: 'Issue from AD CS' }));
    const sans = screen.getByTestId('adcs-confirm-sans').querySelectorAll('li');
    expect([...sans].map((li) => li.textContent)).toEqual(['app.corp.example.org', 'www.app.corp.example.org']);
    expect(issue).not.toHaveBeenCalled();

    await fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
    await waitFor(() => expect(form.certificate_id).toBe('cert-issued'));
    expect(issue.mock.calls[0][0]).toEqual({
      sans: ['app.corp.example.org', 'www.app.corp.example.org'],
      auto_renew: true,
    });
    expect(list).toHaveBeenCalled();
    await waitFor(() =>
      expect((document.getElementById('certificate') as HTMLSelectElement).value).toBe('cert-issued'),
    );
    expect(screen.getByTestId('adcs-route-outcome')).toHaveTextContent('once saved');
    expect(screen.getByTestId('adcs-route-outcome')).toHaveTextContent(
      'Subject as issued by the authority: CN=app.corp.example.org,O=Example Corp,C=FR',
    );
    expect(screen.queryByTestId('adcs-route-offer')).not.toBeInTheDocument();
  });

  it('keeps the selection resolvable when the list re-read fails', async () => {
    served();
    const issued = testCertificate('app.corp.example.org', [], { id: 'cert-issued', source: 'adcs' });
    vi.spyOn(api, 'issueAdcsCertificate').mockResolvedValue({ data: issued });
    vi.spyOn(api, 'listCertificates').mockResolvedValue({
      error: { code: 'network_error', message: 'Unable to reach the server.' },
    });
    const form = routeForm({ hostname_aliases: '' });
    await rendered(form);
    await fireEvent.click(await screen.findByRole('button', { name: 'Issue from AD CS' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
    await waitFor(() =>
      expect((document.getElementById('certificate') as HTMLSelectElement).value).toBe('cert-issued'),
    );
  });

  it('shows a pending answer inline and leaves the selection alone', async () => {
    served();
    vi.spyOn(api, 'issueAdcsCertificate').mockResolvedValue({
      data: { outcome: 'pending', request_id: '4711', message: 'Taken under submission' },
    });
    const form = routeForm();
    await rendered(form);
    await fireEvent.click(await screen.findByRole('button', { name: 'Issue from AD CS' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
    await waitFor(() => expect(screen.getByTestId('adcs-route-outcome')).toHaveTextContent('4711'));
    expect(form.certificate_id).toBe('');
  });

  it('shows a refusal verbatim inline', async () => {
    served();
    const message = 'names outside the allowed suffixes: www.app.corp.example.org';
    vi.spyOn(api, 'issueAdcsCertificate').mockResolvedValue({
      error: { code: 'adcs_san_refused', message, status: 422 },
    });
    await rendered(routeForm());
    await fireEvent.click(await screen.findByRole('button', { name: 'Issue from AD CS' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
    await waitFor(() => expect(screen.getByTestId('adcs-route-outcome')).toHaveTextContent(message));
  });
});

describe('RoutingTab AD CS template (D17)', () => {
  it('offers the allowed templates, the default preselected, and sends the one chosen', async () => {
    served(
      testAuthorityState({
        authority: testAuthority({ allowed_templates: ['LoricaWebServer', 'LoricaEcdsa'] }),
      }),
    );
    const issue = vi.spyOn(api, 'issueAdcsCertificate').mockResolvedValue({
      data: { outcome: 'pending', request_id: '4711', message: 'Taken under submission' },
    });
    await rendered(routeForm());
    await screen.findByRole('button', { name: 'Issue from AD CS' });
    const select = screen.getByLabelText('Template') as HTMLSelectElement;
    expect(Array.from(select.options).map((option) => option.value)).toEqual(['LoricaWebServer', 'LoricaEcdsa']);
    expect(select.value).toBe('LoricaWebServer');

    await fireEvent.change(select, { target: { value: 'LoricaEcdsa' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Issue from AD CS' }));
    expect(screen.getByTestId('adcs-confirm-template')).toHaveTextContent('LoricaEcdsa');
    await fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
    await waitFor(() => expect(issue).toHaveBeenCalledOnce());
    expect(issue.mock.calls[0][0].template).toBe('LoricaEcdsa');
  });
});

describe('RoutingTab evaluation order wording', () => {
  // The proxy lets a matching path rule's backends replace the pool a
  // header rule picked, and runs the splits when a matching header rule
  // lists no backend (`proxy_wiring/filters.rs`).
  it('does not claim a header rule overrides every later routing step', async () => {
    await rendered(routeForm());
    const text = document.body.textContent ?? '';
    for (const claim of ['short-circuits everything else', 'overrides every other', 'always win']) {
      expect(text, claim).not.toContain(claim);
    }
    expect(screen.getByTestId('canary-intro')).toHaveTextContent('one that lists none leaves it to them');
  });

  it('says Save refuses splits over 100% rather than clamping them', async () => {
    await rendered(
      routeForm({
        traffic_splits: [
          { name: 'a', weight_percent: 60, backend_ids: ['b1'] },
          { name: 'b', weight_percent: 50, backend_ids: ['b1'] },
        ],
      }),
    );
    const text = document.body.textContent ?? '';
    expect(text).toContain('Save refuses it');
    expect(text).not.toContain('clamped');
  });
});

describe('RoutingTab header rules', () => {
  it('flags a rule with a value but no header name, which Save refuses', async () => {
    served();
    await rendered(
      routeForm({ header_rules: [{ header_name: '', match_type: 'exact', value: 'beta', backend_ids: [] }] }),
    );
    expect(screen.getByText(/Header name: required once a value or a backend is set/)).toBeInTheDocument();
  });

  it('does not flag a rule left as added', async () => {
    served();
    await rendered(routeForm({ header_rules: [{ header_name: '', match_type: 'exact', value: '', backend_ids: [] }] }));
    expect(screen.queryByText(/Header name:/)).toBeNull();
  });
});
