import { render, screen, fireEvent } from '@testing-library/svelte';
import { createRawSnippet, type ComponentProps } from 'svelte';
import { describe, it, expect, vi } from 'vitest';
import Modal from './Modal.svelte';
import ModalNesting from '../test-modal-nesting.svelte';

const body = createRawSnippet(() => ({
  render: () => '<div><label for="m-field">Name</label><input id="m-field" /><button>Save</button></div>',
}));

const footer = createRawSnippet(() => ({
  render: () => '<button>Done</button>',
}));

function renderModal(props: Partial<ComponentProps<typeof Modal>> = {}) {
  const onrequestclose = vi.fn();
  const result = render(Modal, { props: { title: 'Edit Backend', onrequestclose, children: body, ...props } });
  return { ...result, onrequestclose };
}

describe('Modal', () => {
  it('is a modal dialog named by its heading', () => {
    renderModal();
    const dialog = screen.getByRole('dialog', { name: 'Edit Backend' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    const heading = screen.getByRole('heading', { name: 'Edit Backend' });
    expect(dialog.getAttribute('aria-labelledby')).toBe(heading.id);
    expect(heading.id).not.toBe('');
  });

  it('gives each dialog its own title id', () => {
    render(ModalNesting, { props: { onouterclose: vi.fn(), oninnerclose: vi.fn() } });
    const ids = screen.getAllByRole('dialog').map((d) => d.getAttribute('aria-labelledby'));
    expect(new Set(ids).size).toBe(2);
    expect(screen.getByRole('dialog', { name: 'Inner' })).toBeInTheDocument();
  });

  it('asks to close on Escape', async () => {
    const { onrequestclose } = renderModal();
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    expect(onrequestclose).toHaveBeenCalledExactlyOnceWith('escape');
  });

  it('ignores Escape when told to', async () => {
    const { onrequestclose } = renderModal({ closeOnEscape: false });
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    expect(onrequestclose).not.toHaveBeenCalled();
  });

  it('passes other keys to its caller', async () => {
    const onkeydown = vi.fn();
    const { onrequestclose } = renderModal({ onkeydown });
    await fireEvent.keyDown(screen.getByRole('textbox'), { key: 'Enter' });
    expect(onkeydown).toHaveBeenCalledOnce();
    expect(onkeydown.mock.calls[0][0].key).toBe('Enter');
    expect(onrequestclose).not.toHaveBeenCalled();
  });

  it('asks to close on a backdrop click, not on a click inside', async () => {
    const { onrequestclose } = renderModal();
    await fireEvent.click(screen.getByRole('textbox'));
    await fireEvent.click(screen.getByRole('document'));
    expect(onrequestclose).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('dialog'));
    expect(onrequestclose).toHaveBeenCalledExactlyOnceWith('backdrop');
  });

  it('ignores the backdrop when told to', async () => {
    const { onrequestclose } = renderModal({ closeOnBackdrop: false });
    await fireEvent.click(screen.getByRole('dialog'));
    expect(onrequestclose).not.toHaveBeenCalled();
  });

  it('stays open when its caller vetoes the request', async () => {
    const { onrequestclose } = renderModal();
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await fireEvent.click(screen.getByRole('dialog'));
    expect(onrequestclose).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('dialog', { name: 'Edit Backend' })).toBeInTheDocument();
  });

  it('shows a close button only when it is given a label', async () => {
    renderModal();
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
    const { onrequestclose } = renderModal({ title: 'Help', closeLabel: 'Close help' });
    await fireEvent.click(screen.getByRole('button', { name: 'Close help' }));
    expect(onrequestclose).toHaveBeenCalledExactlyOnceWith('close-button');
  });

  it('renders a footer when it is given one', () => {
    renderModal({ footer });
    expect(screen.getByRole('button', { name: 'Done' })).toBeInTheDocument();
  });

  it('moves focus inside on open, keeps Tab inside, and gives it back on close', async () => {
    const opener = document.createElement('button');
    document.body.appendChild(opener);
    opener.focus();
    const { unmount } = renderModal({ footer });
    const field = screen.getByRole('textbox');
    const done = screen.getByRole('button', { name: 'Done' });
    expect(document.activeElement).toBe(field);
    await fireEvent.keyDown(done, { key: 'Tab' });
    expect(document.activeElement).toBe(field);
    unmount();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('keeps Escape for the innermost dialog', async () => {
    const onouterclose = vi.fn();
    const oninnerclose = vi.fn();
    render(ModalNesting, { props: { onouterclose, oninnerclose } });
    await fireEvent.keyDown(screen.getByRole('button', { name: 'Inner action' }), { key: 'Escape' });
    expect(oninnerclose).toHaveBeenCalledExactlyOnceWith('escape');
    expect(onouterclose).not.toHaveBeenCalled();
  });
});
