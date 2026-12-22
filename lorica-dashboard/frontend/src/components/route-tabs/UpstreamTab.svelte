<script lang="ts">
  import type { RouteFormState } from '../../lib/route-form';
  import { ROUTE_DEFAULTS, numberInputText } from '../../lib/route-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import FieldHelpButton from '../FieldHelpButton.svelte';
  import HelpModal from '../HelpModal.svelte';
  import { validateHttpMethodList } from '../../lib/validators';
  import { ROUTE_FIELD_BOUNDS } from '../../lib/route-bounds.generated';

  interface Props {
    form: RouteFormState;
    importedFields?: Set<string>;
  }

  let { form = $bindable(), importedFields }: Props = $props();

  // `required` fields are number-typed: a cleared input binds `null`,
  // which is no value. The optional ones are text, '' when unset.
  function numErr(raw: number | string | null, min: number, max: number, label: string, required = false): string | null {
    const str = numberInputText(raw).trim();
    if (str === '') return required ? `${label} is required` : null;
    const n = Number(str);
    if (!Number.isInteger(n) || n < min || n > max) {
      return `${label} must be an integer in ${min}..${max}`;
    }
    return null;
  }
  const { connect_timeout_s: connectBound, read_timeout_s: readBound, send_timeout_s: sendBound, retry_attempts: retryBound } = ROUTE_FIELD_BOUNDS;
  let connectErr = $state<string | null>(null);
  let readErr = $state<string | null>(null);
  let sendErr = $state<string | null>(null);
  let retryAttemptsErr = $state<string | null>(null);
  let retryMethodsErr = $state<string | null>(null);
  function checkConnect() { connectErr = numErr(form.connect_timeout_s, connectBound.min, connectBound.max, 'value', true); }
  function checkRead() { readErr = numErr(form.read_timeout_s, readBound.min, readBound.max, 'value', true); }
  function checkSend() { sendErr = numErr(form.send_timeout_s, sendBound.min, sendBound.max, 'value', true); }
  function checkRetryAttempts() { retryAttemptsErr = numErr(form.retry_attempts, retryBound.min, retryBound.max, 'value'); }
  function checkRetryMethods() { retryMethodsErr = validateHttpMethodList(form.retry_on_methods); }

  let activeHelp = $state<
    | null
    | 'section:timeouts'
    | 'section:retry'
    | 'connect_timeout_s'
    | 'read_timeout_s'
    | 'send_timeout_s'
    | 'retry_attempts'
    | 'retry_on_methods'
  >(null);

  function isModified(field: keyof RouteFormState): boolean {
    return ROUTE_DEFAULTS[field] !== form[field];
  }

  function isImported(field: string): boolean {
    return importedFields?.has(field) ?? false;
  }
</script>

<div class="tab-content">

  <!-- ============ Timeouts ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Timeouts"
      description="How long Lorica waits for the backend at each stage of the upstream call."
      accent="blue"
      onhelp={() => { activeHelp = 'section:timeouts'; }}
    />
    <div class="subsection-body">
      <div class="form-row form-row-3">
        <div class="form-group" class:modified={isModified('connect_timeout_s')}>
          <label for="connect-timeout">
            Connect (s)
            <FieldHelpButton fieldLabel="Connect timeout" onhelp={() => { activeHelp = 'connect_timeout_s'; }} />
          </label>
          {#if isImported('connect_timeout_s')}<span class="imported-badge">imported</span>{/if}
          <input id="connect-timeout" type="number" min={connectBound.min} max={connectBound.max} bind:value={form.connect_timeout_s} onblur={checkConnect} oninput={checkConnect} />
          {#if connectErr}<span class="field-error" role="alert">{connectErr}</span>{/if}
          <span class="hint">Max time to establish the TCP / TLS connection to a backend.</span>
        </div>
        <div class="form-group" class:modified={isModified('read_timeout_s')}>
          <label for="read-timeout">
            Read (s)
            <FieldHelpButton fieldLabel="Read timeout" onhelp={() => { activeHelp = 'read_timeout_s'; }} />
          </label>
          {#if isImported('read_timeout_s')}<span class="imported-badge">imported</span>{/if}
          <input id="read-timeout" type="number" min={readBound.min} max={readBound.max} bind:value={form.read_timeout_s} onblur={checkRead} oninput={checkRead} />
          {#if readErr}<span class="field-error" role="alert">{readErr}</span>{/if}
          <span class="hint">Max time between bytes received from the backend.</span>
        </div>
        <div class="form-group" class:modified={isModified('send_timeout_s')}>
          <label for="send-timeout">
            Send (s)
            <FieldHelpButton fieldLabel="Send timeout" onhelp={() => { activeHelp = 'send_timeout_s'; }} />
          </label>
          {#if isImported('send_timeout_s')}<span class="imported-badge">imported</span>{/if}
          <input id="send-timeout" type="number" min={sendBound.min} max={sendBound.max} bind:value={form.send_timeout_s} onblur={checkSend} oninput={checkSend} />
          {#if sendErr}<span class="field-error" role="alert">{sendErr}</span>{/if}
          <span class="hint">Max time between bytes sent to the backend, or taken by the client.</span>
        </div>
      </div>
    </div>
  </section>

  <!-- ============ Retry ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Retry"
      description="Try the upstream call again when the backend cannot be reached."
      accent="amber"
      onhelp={() => { activeHelp = 'section:retry'; }}
    />
    <div class="subsection-body">
      <div class="form-row">
        <div class="form-group" class:modified={isModified('retry_attempts')}>
          <label for="retry-attempts">
            Retry attempts
            <FieldHelpButton fieldLabel="Retry attempts" onhelp={() => { activeHelp = 'retry_attempts'; }} />
          </label>
          {#if isImported('retry_attempts')}<span class="imported-badge">imported</span>{/if}
          <input id="retry-attempts" type="number" min={retryBound.min} max={retryBound.max} bind:value={() => form.retry_attempts, (v) => { form.retry_attempts = numberInputText(v); }} placeholder="Default" onblur={checkRetryAttempts} oninput={checkRetryAttempts} />
          {#if retryAttemptsErr}<span class="field-error" role="alert">{retryAttemptsErr}</span>{/if}
          <span class="hint">Retries after the first attempt: 2 = up to 3 attempts. 0 = never retry. Empty = the proxy default.</span>
        </div>
        <div class="form-group" class:modified={isModified('retry_on_methods')}>
          <label for="retry-methods">
            Retry on methods
            <FieldHelpButton fieldLabel="Retry on methods" onhelp={() => { activeHelp = 'retry_on_methods'; }} />
          </label>
          <input id="retry-methods" type="text" bind:value={form.retry_on_methods} placeholder="GET, HEAD, OPTIONS" onblur={checkRetryMethods} oninput={checkRetryMethods} />
          {#if retryMethodsErr}<span class="field-error" role="alert">{retryMethodsErr}</span>{/if}
          <span class="hint">Comma-separated. A method not listed is never retried. Empty = every method.</span>
        </div>
      </div>
    </div>
  </section>
</div>

{#if activeHelp === 'section:timeouts'}
  <HelpModal title="Timeouts" onclose={() => { activeHelp = null; }}>
    <p>
      Three independent timeouts gate how long Lorica waits for a
      backend before giving up and returning 504 Gateway Timeout.
    </p>
    <ul>
      <li><strong>Connect</strong> - TCP + TLS handshake to reach the
        backend in the first place. Low single-digit seconds is typical.</li>
      <li><strong>Read</strong> - Gap between bytes received from the
        backend while streaming the response. Should cover your
        backend's 99th-percentile service time.</li>
      <li><strong>Send</strong> - Gap between bytes sent to the
        backend for large uploads, or taken by the client from the
        response. Lift this for routes handling file uploads.</li>
    </ul>
    <p>
      Per-route tuning matters: a slow internal API may legitimately
      need 60 s read timeout, while a fast health endpoint should stay
      at 5 s so failures fail fast.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:retry'}
  <HelpModal title="Retry" onclose={() => { activeHelp = null; }}>
    <p>
      When an attempt at the backend fails before it answered, Lorica
      can try again, up to <code>Retry attempts</code> more times. Each
      try picks a backend anew, so with several backends a retry can
      land on another one.
    </p>
    <p>
      A failed connection (refused, or past the connect timeout) is
      retried for every method <code>Retry on methods</code> lists: the
      backend received nothing. A kept-alive connection the backend
      closed before answering is retried only for an idempotent method
      (GET, HEAD, OPTIONS, PUT, DELETE), since the backend may already
      have run the request.
    </p>
    <p>
      A response is never retried, a 5xx included, nor is a read or send
      timeout once the request reached the backend.
    </p>
  </HelpModal>
{:else if activeHelp === 'connect_timeout_s'}
  <HelpModal title="Connect timeout" onclose={() => { activeHelp = null; }}>
    <p>
      Max duration for the TCP (and TLS if applicable) handshake to a
      backend. If the backend does not accept the connection within
      this window, Lorica moves on to the next backend or returns 504.
    </p>
    <p>
      Equivalent: <code>proxy_connect_timeout</code> (Nginx), <code>timeout
      connect</code> (HAProxy), <code>dialTimeout</code> (Traefik).
    </p>
    <p>
      Typical value: 5 s. Lower it (2 s) when your backends are
      always on the same network segment and any slow connect means
      the backend is unhealthy.
    </p>
  </HelpModal>
{:else if activeHelp === 'read_timeout_s'}
  <HelpModal title="Read timeout" onclose={() => { activeHelp = null; }}>
    <p>
      Max time between two consecutive bytes Lorica reads from the
      backend during the response stream. A slow response that trickles
      within this window is fine; a stalled response times out.
    </p>
    <p>
      Equivalent: <code>proxy_read_timeout</code> (Nginx), <code>timeout
      server</code> (HAProxy), <code>responseHeaderTimeout</code>
      (Traefik).
    </p>
    <p>
      Raise this for routes serving long-polling, server-sent events,
      or slow database-backed endpoints. Keep it low (5-10 s) for
      endpoints with sub-second SLO.
    </p>
  </HelpModal>
{:else if activeHelp === 'send_timeout_s'}
  <HelpModal title="Send timeout" onclose={() => { activeHelp = null; }}>
    <p>
      Max time between two consecutive bytes Lorica writes to the
      backend while forwarding the request body. Stalled uploads time
      out and return 504.
    </p>
    <p>
      It bounds the client's side of the response too: a client that
      takes nothing for this long is disconnected. One that keeps
      reading, however slowly, is not.
    </p>
    <p>
      Equivalent: <code>proxy_send_timeout</code> and
      <code>send_timeout</code> (Nginx).
    </p>
    <p>
      Raise this for routes that handle large file uploads over slow
      client connections. Default is fine for most routes.
    </p>
  </HelpModal>
{:else if activeHelp === 'retry_attempts'}
  <HelpModal title="Retry attempts" onclose={() => { activeHelp = null; }}>
    <p>
      Number of <strong>additional</strong> attempts after the first one
      fails. <code>2</code> means up to 3 attempts in all (1 original + 2
      retries).
    </p>
    <p>Retried:</p>
    <ul>
      <li>A connection to the backend that could not be opened (refused,
        or past the connect timeout).</li>
      <li>For an idempotent method, a kept-alive connection the backend
        closed before answering.</li>
    </ul>
    <p>
      Never retried: a response, 5xx included, and a read or send
      timeout once the request reached the backend. Only methods listed
      in <code>Retry on methods</code> are retried.
    </p>
    <p>
      <code>0</code> never retries. Empty leaves the proxy's default,
      which retries only a kept-alive connection closed before answering,
      for an idempotent method. Rarely useful above 2: beyond that,
      failures tend to be persistent.
    </p>
  </HelpModal>
{:else if activeHelp === 'retry_on_methods'}
  <HelpModal title="Retry on methods" onclose={() => { activeHelp = null; }}>
    <p>
      Comma-separated HTTP methods that may be retried. Prevents
      accidentally retrying a non-idempotent call (POST, PATCH) which
      could cause the server to process the same request twice.
    </p>
    <p>
      Typical values:
    </p>
    <ul>
      <li><em>(empty)</em> - every method.</li>
      <li><code>GET, HEAD, OPTIONS</code> - the safe read methods.</li>
      <li><code>GET, HEAD, PUT, DELETE</code> - adding PUT/DELETE is
        safe if your API is truly idempotent.</li>
      <li><code>GET, HEAD, OPTIONS, POST</code> - only if you are sure
        your POSTs are idempotent (with an <code>Idempotency-Key</code>
        header, for example).</li>
    </ul>
    <p>
      A method not listed is never retried. Even a listed non-idempotent
      method is retried only when its connection failed, before the
      backend received anything. If <code>Retry attempts</code> is empty
      or 0, this field is ignored.
    </p>
  </HelpModal>
{/if}

<style>
  .form-group:last-child { margin-bottom: 0.5rem; }

  .form-row-3 { grid-template-columns: 1fr 1fr 1fr; }
</style>
