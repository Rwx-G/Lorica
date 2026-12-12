import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api } from '../../lib/api';
import { testCertificate } from '../../test-adcs-fixtures';
import CertificateAcmeForm from './CertificateAcmeForm.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
});

function renderForm(onClose: () => void = vi.fn()) {
  return render(CertificateAcmeForm, {
    props: { dnsProviders: [], onClose, onReload: vi.fn().mockResolvedValue(undefined) },
  });
}

async function startManualFlow(onClose: () => void = vi.fn()): Promise<void> {
  vi.spyOn(api, 'provisionAcmeDnsManual').mockResolvedValue({
    data: {
      status: 'pending_dns',
      domain: 'shop.example.com',
      txt_record_name: '_acme-challenge.shop.example.com',
      txt_record_value: 'v1',
      txt_records: [{ domain: 'shop.example.com', name: '_acme-challenge.shop.example.com', value: 'v1' }],
      message: 'create it',
    },
  });
  renderForm(onClose);
  await fireEvent.input(screen.getByLabelText(/Domain\(s\)/), { target: { value: 'shop.example.com' } });
  await fireEvent.click(screen.getByLabelText('DNS-01 Manual (any provider)'));
  await fireEvent.click(screen.getByRole('button', { name: 'Get TXT Record' }));
  await screen.findByText(/Step 2 of 2/);
}

describe('CertificateAcmeForm manual DNS-01 propagation check (G5)', () => {
  it('asks the named server and lists each record found or missing', async () => {
    await startManualFlow();
    const check = vi.spyOn(api, 'checkAcmeDnsManual').mockResolvedValue({
      data: {
        all_found: false,
        records: [
          {
            domain: 'shop.example.com',
            record_name: '_acme-challenge.shop.example.com',
            expected_value: 'v1',
            found: false,
          },
        ],
      },
    });
    await fireEvent.input(screen.getByLabelText(/Check propagation/), { target: { value: 'ns1.example.net' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Check propagation' }));

    expect(check).toHaveBeenCalledWith({ domain: 'shop.example.com', dns_server: 'ns1.example.net' });
    await waitFor(() => expect(screen.getByTestId('dns-check-results')).toHaveTextContent('Not found yet'));
    expect(screen.getByText(/not visible yet/)).toBeInTheDocument();
  });

  it('says the confirm can go ahead once every record is visible', async () => {
    await startManualFlow();
    vi.spyOn(api, 'checkAcmeDnsManual').mockResolvedValue({
      data: {
        all_found: true,
        records: [
          {
            domain: 'shop.example.com',
            record_name: '_acme-challenge.shop.example.com',
            expected_value: 'v1',
            found: true,
          },
        ],
      },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Check propagation' }));
    await waitFor(() => expect(screen.getByText(/Every record is visible/)).toBeInTheDocument());
  });
});

describe('CertificateAcmeForm inline Route53 credentials', () => {
  it('names the AWS fields and requires the secret', async () => {
    const provision = vi.spyOn(api, 'provisionAcmeDns');
    renderForm();
    await fireEvent.input(screen.getByLabelText(/Domain\(s\)/), { target: { value: 'shop.example.com' } });
    await fireEvent.click(screen.getByLabelText('DNS-01 Automatic (Cloudflare, Route53, OVH, Alibaba Cloud DNS)'));
    await fireEvent.change(screen.getByLabelText('DNS Provider Type'), { target: { value: 'route53' } });

    expect(screen.getByLabelText(/AWS Access Key ID/)).toBeInTheDocument();
    expect(screen.getByLabelText(/Hosted Zone ID/)).toBeInTheDocument();
    expect(screen.getByTestId('inline-credentials-hint')).toHaveTextContent('saved as a DNS provider');

    await fireEvent.input(screen.getByLabelText(/Hosted Zone ID/), { target: { value: 'Z1' } });
    await fireEvent.input(screen.getByLabelText(/AWS Access Key ID/), { target: { value: 'AKIA1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Provision Certificate' }));
    expect(screen.getByText(/secret access key are required/)).toBeInTheDocument();
    expect(provision).not.toHaveBeenCalled();
  });
});

describe('CertificateAcmeForm inline Alibaba Cloud DNS credentials', () => {
  it('asks for the AccessKey pair alone and requires the secret', async () => {
    const provision = vi.spyOn(api, 'provisionAcmeDns');
    renderForm();
    await fireEvent.input(screen.getByLabelText(/Domain\(s\)/), { target: { value: 'shop.example.com' } });
    await fireEvent.click(screen.getByLabelText('DNS-01 Automatic (Cloudflare, Route53, OVH, Alibaba Cloud DNS)'));
    await fireEvent.change(screen.getByLabelText('DNS Provider Type'), { target: { value: 'aliyun' } });

    expect(screen.queryByLabelText(/Zone ID/)).not.toBeInTheDocument();

    await fireEvent.input(screen.getByLabelText(/AccessKey ID/), { target: { value: 'key-id' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Provision Certificate' }));
    expect(screen.getByText(/AccessKey Secret are required/)).toBeInTheDocument();
    expect(provision).not.toHaveBeenCalled();
  });
});

describe('CertificateAcmeForm leaving a pending manual DNS-01 challenge', () => {
  const abandonDialog = () => screen.queryByRole('dialog', { name: 'Abandon ACME Challenge' });

  it('asks before Back abandons it, and stays on the challenge when told no', async () => {
    await startManualFlow();
    await fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(abandonDialog()).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(abandonDialog()).toBeNull();
    expect(screen.getByText(/Step 2 of 2/)).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Abandon' }));
    expect(screen.queryByText(/Step 2 of 2/)).toBeNull();
    expect(screen.getByRole('button', { name: 'Get TXT Record' })).toBeInTheDocument();
  });

  it('asks before Escape closes the form over it', async () => {
    const onClose = vi.fn();
    await startManualFlow(onClose);
    await fireEvent.keyDown(screen.getByRole('dialog', { name: /Let's Encrypt/ }), { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    await fireEvent.click(screen.getByRole('button', { name: 'Abandon' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes on Escape at once while no challenge is pending', async () => {
    const onClose = vi.fn();
    renderForm(onClose);
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(abandonDialog()).toBeNull();
  });
});

describe('CertificateAcmeForm renewal of a manual DNS-01 certificate (C-6)', () => {
  function renderRenewal(issuer: string, acme_contact_email?: string) {
    const renewing = testCertificate('shop.example.com', [], {
      source: 'acme',
      is_acme: true,
      acme_method: 'dns01-manual',
      issuer,
      acme_contact_email,
    });
    render(CertificateAcmeForm, {
      props: { dnsProviders: [], renewing, onClose: vi.fn(), onReload: vi.fn().mockResolvedValue(undefined) },
    });
    return renewing;
  }

  it('orders from the directory and with the contact the certificate was issued with', async () => {
    const start = vi.spyOn(api, 'provisionAcmeDnsManual').mockResolvedValue({
      error: { code: 'acme_failed', message: 'stop here' },
    });
    const renewing = renderRenewal('CN=(staging) Private CA', 'admin@example.com');
    expect(screen.getByLabelText(/Use staging environment/)).toBeChecked();
    expect(screen.getByLabelText('Contact Email')).toHaveValue('admin@example.com');

    await fireEvent.click(screen.getByRole('button', { name: 'Get TXT Record' }));
    expect(start).toHaveBeenCalledWith(
      expect.objectContaining({ certificate_id: renewing.id, staging: true, contact_email: 'admin@example.com' }),
    );
  });

  it('starts from production and no contact for a certificate that has neither', () => {
    renderRenewal('CN=R11,O=Let\'s Encrypt,C=US');
    expect(screen.getByLabelText(/Use staging environment/)).not.toBeChecked();
    expect(screen.getByLabelText('Contact Email')).toHaveValue('');
  });
});
