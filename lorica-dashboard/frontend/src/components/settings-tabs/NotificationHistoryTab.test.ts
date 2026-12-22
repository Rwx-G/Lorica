import { render, screen } from '@testing-library/svelte';
import { describe, it, expect, vi } from 'vitest';

import NotificationHistoryTab from './NotificationHistoryTab.svelte';

function event(alertType: string, acknowledged = false) {
  return {
    alert_type: alertType,
    summary: `${alertType} summary`,
    timestamp: '2026-10-21T00:00:00Z',
    details: {},
    acknowledged,
  };
}

describe('NotificationHistoryTab', () => {
  it('shows the AD CS failures as red badges, like the other failures', () => {
    render(NotificationHistoryTab, {
      props: {
        notifHistory: [event('adcs_authority_failed'), event('cert_issuance_failed')],
        expanded: true,
        toggleSection: vi.fn(),
      },
    });

    for (const label of ['AD CS authority failed', 'Certificate issuance failed']) {
      expect(screen.getByText(label)).toHaveClass('badge-red');
    }
  });

  it('follows the generated tone and shows an unknown type raw, in blue', () => {
    render(NotificationHistoryTab, {
      props: {
        notifHistory: [event('cluster_config_refused'), event('cluster_drift'), event('future_alert')],
        expanded: true,
        toggleSection: vi.fn(),
      },
    });

    expect(screen.getByText('Cluster configuration refused')).toHaveClass('badge-red');
    expect(screen.getByText('Cluster drift')).toHaveClass('badge-orange');
    expect(screen.getByText('future_alert')).toHaveClass('badge-blue');
  });

  it('keeps an acknowledged alert in the list, muted and marked, and says who acknowledged', () => {
    render(NotificationHistoryTab, {
      props: {
        notifHistory: [event('stream_bind_failed'), event('backend_down', true)],
        acknowledgement: { up_to: '2026-10-21T00:00:00Z', acknowledged_by: 'user01', acknowledged_at: '2026-10-21T00:05:00Z' },
        expanded: true,
        toggleSection: vi.fn(),
      },
    });

    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).not.toHaveClass('acknowledged');
    expect(rows[0].textContent).not.toContain('acknowledged');
    expect(rows[1]).toHaveClass('acknowledged');
    expect(rows[1].textContent).toContain('acknowledged');
    expect(screen.getByText(/Problem alerts acknowledged up to .*, by user01/)).toBeInTheDocument();
  });

  it('states the acknowledgement without a name when the answer carries none, as a Viewer reads it', () => {
    render(NotificationHistoryTab, {
      props: {
        notifHistory: [event('backend_down', true)],
        acknowledgement: { up_to: '2026-10-21T00:00:00Z', acknowledged_at: '2026-10-21T00:05:00Z' },
        expanded: true,
        toggleSection: vi.fn(),
      },
    });

    const statement = screen.getByText(/Problem alerts acknowledged up to/);
    expect(statement.textContent).not.toContain(', by');
    expect(statement.textContent).not.toContain('undefined');
    expect(statement.textContent).toMatch(/ on .*\.\s*$/);
  });
});
