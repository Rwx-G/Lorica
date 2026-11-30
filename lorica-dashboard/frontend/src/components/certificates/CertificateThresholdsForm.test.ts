import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api } from '../../lib/api';
import CertificateThresholdsForm from './CertificateThresholdsForm.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
});

describe('CertificateThresholdsForm (G2)', () => {
  it('keeps the dialog open on a refused save and reports nothing as saved', async () => {
    vi.spyOn(api, 'updateSettings').mockResolvedValue({
      error: { code: 'forbidden', message: 'requires super_admin role' },
    });
    const onSaved = vi.fn();
    const onClose = vi.fn();
    render(CertificateThresholdsForm, { props: { warningDays: 30, criticalDays: 7, onSaved, onClose } });

    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('requires super_admin role'));
    expect(onSaved).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('reports the thresholds the server stored', async () => {
    const update = vi.spyOn(api, 'updateSettings').mockResolvedValue({ data: {} } as never);
    const onSaved = vi.fn();
    const onClose = vi.fn();
    render(CertificateThresholdsForm, { props: { warningDays: 30, criticalDays: 7, onSaved, onClose } });

    await fireEvent.input(screen.getByLabelText('Warning threshold (days)'), { target: { value: '45' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(45, 7));
    expect(update).toHaveBeenCalledWith({ cert_warning_days: 45, cert_critical_days: 7 });
    expect(onClose).toHaveBeenCalled();
  });
});
