import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api } from '../../lib/api';
import CertificateSelfSignedForm from './CertificateSelfSignedForm.svelte';
import CertificateUploadForm from './CertificateUploadForm.svelte';

const CERT = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';
const KEY = '-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----';

beforeEach(() => {
  vi.restoreAllMocks();
});

function props() {
  return { onClose: vi.fn(), onReload: vi.fn().mockResolvedValue(undefined) };
}

describe('CertificateUploadForm', () => {
  it('uploads an IPv6 certificate, the domain trimmed', async () => {
    const create = vi.spyOn(api, 'createCertificate').mockResolvedValue({ data: {} } as never);
    render(CertificateUploadForm, { props: props() });
    await fireEvent.input(screen.getByLabelText(/^Domain/), { target: { value: ' 2001:db8::1 ' } });
    await fireEvent.input(screen.getByLabelText(/^Certificate PEM/), { target: { value: CERT } });
    await fireEvent.input(screen.getByLabelText(/^Private Key PEM/), { target: { value: KEY } });
    await fireEvent.click(screen.getByRole('button', { name: 'Upload' }));

    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({ domain: '2001:db8::1', cert_pem: CERT, key_pem: KEY }),
    );
  });

  it('refuses a domain that is neither a name nor an address', async () => {
    const create = vi.spyOn(api, 'createCertificate');
    render(CertificateUploadForm, { props: props() });
    await fireEvent.input(screen.getByLabelText(/^Domain/), { target: { value: 'not a domain' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Upload' }));
    expect(screen.getByText('Invalid domain pattern')).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });
});

describe('CertificateSelfSignedForm', () => {
  it('sends the domain trimmed', async () => {
    const generate = vi.spyOn(api, 'generateSelfSigned').mockResolvedValue({ data: {} } as never);
    render(CertificateSelfSignedForm, { props: props() });
    await fireEvent.input(screen.getByLabelText(/^Domain/), { target: { value: '  localhost ' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => expect(generate).toHaveBeenCalledWith({ domain: 'localhost' }));
  });
});
