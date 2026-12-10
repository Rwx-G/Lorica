import { render, screen, waitFor, fireEvent, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { api, type AutomationTokenResponse } from '../../lib/api';
import { AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS, LIFETIME_CEILING_DAYS } from '../../lib/automation-token-limits';
import AutomationTokensTab, {
  ALL_SCOPES,
  carriesGrants,
  readMcpTier,
} from './AutomationTokensTab.svelte';
import {
  AUTOMATION_SCOPE_WIRE_STRINGS,
  GRANT_BOUNDED_SCOPES,
  MCP_TIER_VECTORS,
  type McpTierVector,
} from './automation-scopes.generated';

const FULL_TOKEN = '0123456789abcdef01234567.SGVsbG9Xb3JsZFNlY3JldFZhbHVlSGVyZTEyMzQ1Ng';

function token(overrides: Partial<AutomationTokenResponse> = {}): AutomationTokenResponse {
  return {
    public_id: '0123456789abcdef01234567',
    name: 'ci pipeline',
    scopes: ['environments:read', 'environments:write'],
    allowed_hostnames: ['*.preview.example.com'],
    allowed_backend_cidrs: ['10.0.0.0/8'],
    max_ttl_seconds: 604800,
    created_by: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    expires_at: '2027-01-01T00:00:00Z',
    last_used_at: null,
    revoked_at: null,
    ...overrides,
  };
}

function props() {
  return { expanded: true, toggleSection: vi.fn() };
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('AutomationTokensTab scope spelling', () => {
  // The wire strings are Rust's, and `automation-scopes.generated.ts`
  // is what `lorica-api/tests/automation_scope_fixture.rs` pins them
  // against. What is left to check on this side is that the form
  // actually renders one control per scope: `ALL_SCOPES` is derived
  // from the generated list, so the way this breaks is a template that
  // drops entries, not a list that disagrees.
  it('renders one checkbox per wire scope, labelled with the wire string', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() =>
      expect(screen.getByRole('button', { name: '+ New Token' })).toBeInTheDocument(),
    );
    await fireEvent.click(screen.getByRole('button', { name: '+ New Token' }));

    for (const wire of AUTOMATION_SCOPE_WIRE_STRINGS) {
      expect(screen.getByRole('checkbox', { name: wire })).toBeInTheDocument();
    }
    expect(screen.getAllByRole('checkbox')).toHaveLength(AUTOMATION_SCOPE_WIRE_STRINGS.length);
  });

  it('offers the reads before the writes, so the narrower token is the default reach', () => {
    const firstWrite = ALL_SCOPES.findIndex((scope) => scope.value.endsWith(':write'));
    const lastRead = ALL_SCOPES.map((scope) => scope.value).reduce(
      (last, value, index) => (value.endsWith(':write') ? last : index),
      -1,
    );
    expect(firstWrite).toBeGreaterThan(lastRead);
  });
});

describe('AutomationTokensTab listing', () => {
  it('shows the facts an operator retires a token on', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({
      data: { tokens: [token()] },
    });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByText('ci pipeline')).toBeInTheDocument());
    expect(screen.getByText('0123456789abcdef01234567')).toBeInTheDocument();
    expect(screen.getByText('environments:write')).toBeInTheDocument();
    expect(screen.getByText('*.preview.example.com')).toBeInTheDocument();
    // A token nobody has presented is the one to retire, so "never"
    // has to be rendered rather than left blank.
    expect(screen.getByText('never')).toBeInTheDocument();
  });

  it('shows the backend ranges and the environment TTL ceiling a token carries', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({
      data: { tokens: [token({ allowed_backend_cidrs: ['10.0.0.0/8', '192.0.2.0/24'], max_ttl_seconds: 3600 })] },
    });
    render(AutomationTokensTab, { props: props() });

    const row = (await screen.findByText('ci pipeline')).closest('tr') as HTMLElement;
    expect(within(row).getByText('10.0.0.0/8')).toBeInTheDocument();
    expect(within(row).getByText('192.0.2.0/24')).toBeInTheDocument();
    expect(within(row).getByText('1 h')).toBeInTheDocument();
  });

  it('says a bounded token with no backend range admits none', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({
      data: { tokens: [token({ allowed_backend_cidrs: [] })] },
    });
    render(AutomationTokensTab, { props: props() });
    expect(await screen.findByText('none admitted')).toBeInTheDocument();
  });

  it('renders the grants of a token that carries no bounded scope as not applicable', async () => {
    // Typed absence: no path a read or settings token reaches consults
    // a grant. A row minted before the rule may still store one, and
    // it is not that token's blast radius, so it is not shown.
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({
      data: {
        tokens: [
          token({
            name: 'mcp read',
            scopes: ['logs:read', 'waf:read'],
            allowed_hostnames: ['*.legacy.example.com'],
          }),
        ],
      },
    });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByText('mcp read')).toBeInTheDocument());
    expect(screen.getAllByText('not applicable')).toHaveLength(2);
    expect(screen.queryByText('*.legacy.example.com')).not.toBeInTheDocument();
  });

  it('badges a revoked token and offers no revoke action on it', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({
      data: { tokens: [token({ revoked_at: '2026-02-01T00:00:00Z' })] },
    });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByText('Revoked')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: /^Revoke / })).not.toBeInTheDocument();
  });
});

describe('AutomationTokensTab create-once display', () => {
  async function mintOne(): Promise<void> {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
    vi.spyOn(api, 'createAutomationToken').mockResolvedValue({
      data: { ...token(), token: FULL_TOKEN },
    });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() =>
      expect(screen.getByRole('button', { name: '+ New Token' })).toBeInTheDocument(),
    );
    await fireEvent.click(screen.getByRole('button', { name: '+ New Token' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'ci pipeline' } });
    await fireEvent.click(screen.getByRole('checkbox', { name: 'environments:write' }));
    await fireEvent.input(screen.getByLabelText(/^Allowed hostnames/), {
      target: { value: '*.preview.example.com' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(screen.getByTestId('minted-token')).toBeInTheDocument());
  }

  it('shows the full token once, with the warning that it will not come back', async () => {
    await mintOne();
    expect(screen.getByTestId('minted-token')).toHaveTextContent(FULL_TOKEN);
    expect(screen.getByRole('alert')).toHaveTextContent(
      /only time this token will be shown/i,
    );
  });

  it('does not send a token field back to the listing after the dialog is dismissed', async () => {
    // The secret is held only between the mint answer and the
    // dismissal. Once dismissed nothing on the page can produce it,
    // which is the invariant the server side guarantees and this side
    // must not quietly break by stashing it on the row.
    await mintOne();
    await fireEvent.click(screen.getByRole('button', { name: 'I have saved it' }));

    await waitFor(() => expect(screen.queryByTestId('minted-token')).not.toBeInTheDocument());
    expect(screen.queryByText(FULL_TOKEN)).not.toBeInTheDocument();
    // The row itself landed in the table, minus the secret.
    expect(screen.getByText('ci pipeline')).toBeInTheDocument();
  });

  it('copies the token to the clipboard on demand', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    await mintOne();
    await fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(FULL_TOKEN));
    expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });
});

describe('AutomationTokensTab grants', () => {
  async function openForm() {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
    const create = vi.spyOn(api, 'createAutomationToken').mockResolvedValue({
      data: { ...token(), token: FULL_TOKEN },
    });
    render(AutomationTokensTab, { props: props() });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: '+ New Token' })).toBeInTheDocument(),
    );
    await fireEvent.click(screen.getByRole('button', { name: '+ New Token' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'mcp' } });
    return create;
  }

  it('asks for no grant while no selected scope is bounded, and sends none', async () => {
    const create = await openForm();
    expect(screen.queryByLabelText(/^Allowed hostnames/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Allowed backend CIDRs/)).not.toBeInTheDocument();
    expect(screen.getByText(/not applicable/)).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    const body = create.mock.calls[0][0];
    expect(body).not.toHaveProperty('allowed_hostnames');
    expect(body).not.toHaveProperty('allowed_backend_cidrs');
  });

  it('asks for both grants once a bounded scope is selected, and sends them', async () => {
    const create = await openForm();
    for (const bounded of GRANT_BOUNDED_SCOPES) {
      expect(carriesGrants([bounded])).toBe(true);
    }
    await fireEvent.click(screen.getByRole('checkbox', { name: GRANT_BOUNDED_SCOPES[0] }));
    await fireEvent.input(screen.getByLabelText(/^Allowed hostnames/), {
      target: { value: 'app.example.com' },
    });
    await fireEvent.input(screen.getByLabelText(/^Allowed backend CIDRs/), {
      target: { value: '10.0.0.0/8' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    const body = create.mock.calls[0][0];
    expect(body.allowed_hostnames).toEqual(['app.example.com']);
    expect(body.allowed_backend_cidrs).toEqual(['10.0.0.0/8']);
  });

  it('treats every scope outside the bounded set as carrying no grant', () => {
    for (const scope of AUTOMATION_SCOPE_WIRE_STRINGS) {
      expect(carriesGrants([scope])).toBe(GRANT_BOUNDED_SCOPES.includes(scope));
    }
  });
});

describe('AutomationTokensTab MCP tier', () => {
  // `readMcpTier` is a second implementation of the policy crate's
  // `resolve`. The vectors are rendered from that function by
  // `lorica-api/tests/automation_scope_fixture.rs`; replaying every one
  // of them here is what holds the two to one rule.
  it('reads every vector the policy crate rendered exactly as lorica-mcp does', () => {
    expect(MCP_TIER_VECTORS.length).toBeGreaterThan(0);
    for (const vector of MCP_TIER_VECTORS) {
      expect(readMcpTier(vector.scopes), vector.scopes.join(', ')).toEqual({
        tier: vector.tier,
        anchoring: [...vector.anchoring],
        offending: [...vector.offending],
      });
    }
  });

  /** A vector the form can reproduce by ticking its scopes. */
  function vectorWhere(matches: (vector: McpTierVector) => boolean): McpTierVector {
    const found = MCP_TIER_VECTORS.find(matches);
    if (found === undefined) throw new Error('test setup: no such vector');
    return found;
  }

  async function openFormWith(scopes: readonly string[]) {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
    const create = vi.spyOn(api, 'createAutomationToken').mockResolvedValue({
      data: { ...token(), token: FULL_TOKEN },
    });
    render(AutomationTokensTab, { props: props() });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: '+ New Token' })).toBeInTheDocument(),
    );
    await fireEvent.click(screen.getByRole('button', { name: '+ New Token' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'mcp' } });
    for (const box of screen.getAllByRole('checkbox')) {
      if ((box as HTMLInputElement).checked) await fireEvent.click(box);
    }
    for (const scope of scopes) {
      await fireEvent.click(screen.getByRole('checkbox', { name: scope }));
    }
    return create;
  }

  it('names the tier a one-tier selection makes', async () => {
    const one = vectorWhere(
      (vector) => vector.scopes.length === 1 && vector.tier === 'admin',
    );
    await openFormWith(one.scopes);
    expect(screen.getByTestId('mcp-tier-hint')).toHaveTextContent('MCP tier: admin');
    expect(screen.queryByTestId('mcp-tier-warning')).not.toBeInTheDocument();
  });

  it('warns, naming the offending scopes, when the selection spans two tiers, and still mints', async () => {
    const spanning = vectorWhere(
      (vector) => vector.scopes.length === 2 && vector.offending.length > 0,
    );
    const create = await openFormWith(spanning.scopes);

    const warning = screen.getByTestId('mcp-tier-warning');
    expect(warning).toHaveTextContent(`the ${spanning.tier} tier`);
    for (const scope of spanning.offending) {
      expect(warning).toHaveTextContent(scope);
    }
    expect(warning).toHaveTextContent('cannot start lorica-mcp');
    expect(screen.queryByTestId('mcp-tier-hint')).not.toBeInTheDocument();

    // A warning and not a block: the automation plane serves such a
    // token, so the form still sends it.
    const createButton = screen.getByRole('button', { name: 'Create' });
    expect(createButton).not.toBeDisabled();
    await fireEvent.click(createButton);
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][0].scopes).toEqual([...spanning.scopes]);
  });

  it('says nothing about a tier while no scope is selected', async () => {
    await openFormWith([]);
    expect(screen.queryByTestId('mcp-tier-hint')).not.toBeInTheDocument();
    expect(screen.queryByTestId('mcp-tier-warning')).not.toBeInTheDocument();
  });
});

describe('AutomationTokensTab revoke', () => {
  it('asks for confirmation before revoking', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [token()] } });
    const revoke = vi.spyOn(api, 'revokeAutomationToken');
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByRole('button', { name: /^Revoke / })).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: /^Revoke / }));

    expect(screen.getByText('Revoke Automation Token')).toBeInTheDocument();
    expect(revoke).not.toHaveBeenCalled();
  });

  it('revokes only after the confirmation is accepted, and badges the row', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [token()] } });
    const revoke = vi.spyOn(api, 'revokeAutomationToken').mockResolvedValue({
      data: token({ revoked_at: '2026-02-01T00:00:00Z' }),
    });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByRole('button', { name: /^Revoke / })).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: /^Revoke / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));

    await waitFor(() =>
      expect(revoke).toHaveBeenCalledWith('0123456789abcdef01234567'),
    );
    await waitFor(() => expect(screen.getByText('Revoked')).toBeInTheDocument());
  });

  it('leaves the row untouched when the confirmation is cancelled', async () => {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [token()] } });
    const revoke = vi.spyOn(api, 'revokeAutomationToken');
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByRole('button', { name: /^Revoke / })).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: /^Revoke / }));
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    await waitFor(() =>
      expect(screen.queryByText('Revoke Automation Token')).not.toBeInTheDocument(),
    );
    expect(revoke).not.toHaveBeenCalled();
    expect(screen.queryByText('Revoked')).not.toBeInTheDocument();
  });
});

describe('AutomationTokensTab role gating', () => {
  it('offers no mutation below SuperAdmin', async () => {
    // The server refuses every verb on these paths below SuperAdmin.
    // The dashboard mirrors that rather than rendering a control the
    // node would answer with a 403.
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [token()] } });
    render(AutomationTokensTab, { props: props() });

    await waitFor(() => expect(screen.getByText('ci pipeline')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: '+ New Token' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Revoke / })).not.toBeInTheDocument();
  });
});

describe('AutomationTokensTab lifetime and TTL ceiling', () => {
  async function openForm() {
    vi.spyOn(api, 'listAutomationTokens').mockResolvedValue({ data: { tokens: [] } });
    const create = vi.spyOn(api, 'createAutomationToken').mockResolvedValue({
      data: { ...token(), token: FULL_TOKEN },
    });
    render(AutomationTokensTab, { props: props() });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: '+ New Token' })).toBeInTheDocument(),
    );
    await fireEvent.click(screen.getByRole('button', { name: '+ New Token' }));
    await fireEvent.input(screen.getByLabelText(/^Name/), { target: { value: 'nightly' } });
    return create;
  }

  it('mints with both number fields filled, sending them as numbers', async () => {
    // Bound to number inputs, these reached `create()` as numbers and
    // its `.trim()` threw after "Creating..." was set, so the button
    // stayed stuck and nothing was sent.
    const create = await openForm();
    await fireEvent.input(screen.getByLabelText('Lifetime (days)'), { target: { value: '30' } });
    await fireEvent.input(screen.getByLabelText('Environment TTL ceiling (seconds)'), {
      target: { value: '3600' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0][0]).toMatchObject({ lifetime_days: 30, max_ttl_seconds: 3600 });
    await waitFor(() => expect(screen.getByTestId('minted-token')).toBeInTheDocument());
  });

  it('shows the lifetime cap of a selected scope that has one, and the default otherwise', async () => {
    await openForm();
    const lifetime = screen.getByLabelText('Lifetime (days)');
    expect(lifetime).toHaveAttribute('placeholder', String(AUTOMATION_TOKEN_DEFAULT_LIFETIME_DAYS));
    expect(screen.queryByTestId('lifetime-ceiling')).toBeNull();
    for (const [scope, days] of Object.entries(LIFETIME_CEILING_DAYS)) {
      const box = screen.getByRole('checkbox', { name: scope });
      await fireEvent.click(box);
      expect(lifetime).toHaveAttribute('placeholder', String(days));
      expect(screen.getByTestId('lifetime-ceiling')).toHaveTextContent(`lives at most ${days} days`);
      await fireEvent.click(box);
      expect(screen.queryByTestId('lifetime-ceiling')).toBeNull();
    }
  });

  it('refuses a value that is not a whole number, without sending', async () => {
    const create = await openForm();
    await fireEvent.input(screen.getByLabelText('Lifetime (days)'), { target: { value: '3.5' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    expect(await screen.findByText(/take a whole number/)).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Create' })).toBeEnabled();
  });
});
