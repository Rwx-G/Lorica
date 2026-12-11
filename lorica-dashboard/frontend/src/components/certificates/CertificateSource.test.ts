import { render, screen } from '@testing-library/svelte';
import { describe, it, expect, vi, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import type { CertificateResponse } from '../../lib/api';
import { testCertificate } from '../../test-adcs-fixtures';
import CertificateList from './CertificateList.svelte';
import CertificateDetail from './CertificateDetail.svelte';

describe('certificate source on the list', () => {
  it('shows one badge per source, read from `source`', () => {
    render(CertificateList, {
      props: {
        certificates: [
          testCertificate('acme.corp.example.org', [], { source: 'acme', is_acme: true }),
          testCertificate('adcs.corp.example.org', [], { source: 'adcs', adcs_template: 'LoricaWebServer' }),
          testCertificate('manual.corp.example.org'),
        ],
        routes: [],
        streams: [],
        warningDays: 30,
        criticalDays: 7,
        renewingId: '',
        adcsRenewable: false,
        adcsRevertable: false,
        onView: vi.fn(),
        onEdit: vi.fn(),
        onRenew: vi.fn(),
        onDelete: vi.fn(),
        onDownload: vi.fn(),
        onRevert: vi.fn(),
      },
    });
    const row = (domain: string) => screen.getByRole('button', { name: domain }).closest('td');
    expect(row('acme.corp.example.org')).toHaveTextContent('ACME');
    expect(row('adcs.corp.example.org')).toHaveTextContent('AD CS');
    expect(row('manual.corp.example.org')).toHaveTextContent('Manual');
  });
});

describe('AD CS renew action on the list', () => {
  afterEach(() => auth.set({ status: 'unauthenticated' }));

  function list(adcsRenewable: boolean, certificates: CertificateResponse[]) {
    const onRenew = vi.fn();
    render(CertificateList, {
      props: {
        certificates,
        routes: [],
        streams: [],
        warningDays: 30,
        criticalDays: 7,
        renewingId: '',
        adcsRenewable,
        adcsRevertable: false,
        onView: vi.fn(),
        onEdit: vi.fn(),
        onRenew,
        onDelete: vi.fn(),
        onDownload: vi.fn(),
        onRevert: vi.fn(),
      },
    });
    return onRenew;
  }

  it('offers it on an AD CS certificate when the page allows it', () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    const adcs = testCertificate('adcs.corp.example.org', [], { source: 'adcs' });
    const onRenew = list(true, [adcs, testCertificate('manual.corp.example.org')]);
    const buttons = screen.getAllByRole('button', { name: 'Renew adcs.corp.example.org from AD CS' });
    expect(buttons).toHaveLength(1);
    buttons[0].click();
    expect(onRenew).toHaveBeenCalledWith(adcs);
  });

  it('hides it when the page does not allow it, keeping the ACME one', () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    list(false, [
      testCertificate('adcs.corp.example.org', [], { source: 'adcs' }),
      testCertificate('acme.corp.example.org', [], { source: 'acme', is_acme: true }),
    ]);
    expect(screen.queryByRole('button', { name: 'Renew adcs.corp.example.org from AD CS' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Renew acme.corp.example.org' })).toBeInTheDocument();
  });

  it('hides it from a Viewer', () => {
    auth.set({ status: 'authenticated', username: 'viewer', role: 'viewer' });
    list(true, [testCertificate('adcs.corp.example.org', [], { source: 'adcs' })]);
    expect(screen.queryByRole('button', { name: 'Renew adcs.corp.example.org from AD CS' })).not.toBeInTheDocument();
  });
});

describe('certificate source on the detail view', () => {
  it('shows the AD CS fields for an AD CS certificate', () => {
    render(CertificateDetail, {
      props: {
        detailCert: {
          ...testCertificate('adcs.corp.example.org', [], {
            source: 'adcs',
            acme_auto_renew: true,
            adcs_authority_id: 'adcs-1',
            adcs_template: 'LoricaWebServer',
            adcs_template_oid: '1.3.6.1.4.1.311.21.8.1.2.3',
            adcs_request_id: '4711',
          }),
          cert_pem: '-----BEGIN CERTIFICATE-----',
          associated_routes: [],
        },
        detailLoading: false,
        routes: [],
        streams: [],
        warningDays: 30,
        criticalDays: 7,
        onClose: vi.fn(),
      },
    });
    expect(screen.getByTestId('cert-detail-source')).toHaveTextContent('AD CS (auto-renew)');
    expect(screen.getByText('LoricaWebServer')).toBeInTheDocument();
    expect(screen.getByText('1.3.6.1.4.1.311.21.8.1.2.3')).toBeInTheDocument();
    expect(screen.getByText('4711')).toBeInTheDocument();
    expect(screen.getByTestId('cert-detail-subject')).toHaveTextContent('CN=adcs.corp.example.org,O=Example Corp,C=FR');
  });

  it('says so when the subject is unreadable', () => {
    render(CertificateDetail, {
      props: {
        detailCert: { ...testCertificate('manual.corp.example.org', [], { subject: '' }), cert_pem: '', associated_routes: [] },
        detailLoading: false,
        routes: [],
        streams: [],
        warningDays: 30,
        criticalDays: 7,
        onClose: vi.fn(),
      },
    });
    expect(screen.getByTestId('cert-detail-subject')).toHaveTextContent('not readable');
  });

  it('shows no AD CS fields for a manual certificate', () => {
    render(CertificateDetail, {
      props: {
        detailCert: { ...testCertificate('manual.corp.example.org'), cert_pem: '', associated_routes: [] },
        detailLoading: false,
        routes: [],
        streams: [],
        warningDays: 30,
        criticalDays: 7,
        onClose: vi.fn(),
      },
    });
    expect(screen.getByTestId('cert-detail-source')).toHaveTextContent('Manual');
    expect(screen.queryByText('AD CS template')).not.toBeInTheDocument();
    expect(screen.queryByTestId('cert-detail-acme-contact')).not.toBeInTheDocument();
  });

  it('shows the ACME contact of an ACME certificate, or that it has none', () => {
    const detail = (acme_contact_email?: string) => ({
      ...testCertificate('acme.example.com', [], { source: 'acme', is_acme: true, acme_method: 'http01', acme_contact_email }),
      cert_pem: '',
      associated_routes: [],
    });
    const props = {
      detailLoading: false,
      routes: [],
      streams: [],
      warningDays: 30,
      criticalDays: 7,
      onClose: vi.fn(),
    };
    const { unmount } = render(CertificateDetail, { props: { ...props, detailCert: detail('admin@example.com') } });
    expect(screen.getByTestId('cert-detail-acme-contact')).toHaveTextContent('admin@example.com');
    unmount();
    render(CertificateDetail, { props: { ...props, detailCert: detail() } });
    expect(screen.getByTestId('cert-detail-acme-contact')).toHaveTextContent('none');
  });

  it('shows the last renewal attempt with its error class, and no row before the first', () => {
    const props = {
      detailLoading: false,
      routes: [],
      streams: [],
      warningDays: 30,
      criticalDays: 7,
      onClose: vi.fn(),
    };
    const base = { ...testCertificate('acme.example.com', [], { source: 'acme', is_acme: true }), cert_pem: '', associated_routes: [] };
    const { unmount } = render(CertificateDetail, {
      props: {
        ...props,
        detailCert: { ...base, last_renewal: { attempted_at: '2026-12-11T10:00:00Z', outcome: 'failed', error_class: 'rate_limited' } },
      },
    });
    const row = screen.getByTestId('cert-detail-last-renewal');
    expect(row).toHaveTextContent('failed');
    expect(row).toHaveTextContent('rate_limited');
    unmount();
    render(CertificateDetail, { props: { ...props, detailCert: base } });
    expect(screen.queryByTestId('cert-detail-last-renewal')).not.toBeInTheDocument();
  });
});
