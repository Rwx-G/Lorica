<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    type BackendResponse,
    type CreateBackendRequest,
    type HealthCheck,
    type HealthCheckPayload,
    type MatchAnchor,
    type RouteResponse,
    type StreamResponse,
    type TcpCheckTemplateName,
    type UdpCheckTemplateName,
    type UpdateBackendRequest,
  } from '../lib/api';
  import { validateBackendAddress } from '../lib/backend-address';
  import { validateHealthCheckPath } from '../lib/validators';
  import {
    BACKEND_HEALTH_CHECK_INTERVAL_S_MAX,
    BACKEND_HEALTH_CHECK_INTERVAL_S_MIN,
    BACKEND_WEIGHT_MAX,
    BACKEND_WEIGHT_MIN,
  } from '../lib/bench-limits.generated';
  import { backendUsage, udpStreamsOf, type BackendUsage } from '../lib/backend-usage';
  import {
    EXPECT_MAX_ALTERNATIVES,
    EXPECT_MAX_BYTES,
    PROBE_TIMEOUT_MS_DEFAULT,
    PROBE_TIMEOUT_MS_MAX,
    PROBE_TIMEOUT_MS_MIN,
    SEND_MAX_BYTES,
    TCP_CHECK_TEMPLATES,
    UDP_CHECK_TEMPLATES,
    type CheckTemplate,
  } from '../lib/health-check-templates.generated';
  import StatusBadge from '../components/StatusBadge.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import AutomationBadge from '../components/AutomationBadge.svelte';
  import { managedDeleteHint, managedEditHint } from '../lib/managed-by';
  import { HEALTH_PROBE_MIN_INTERVAL_S } from '../lib/health-probe';
  import { showToast } from '../lib/toast';
  import { canWrite } from '../lib/auth';
  import Icon from '../components/Icon.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { nextSort, sortedByKey, type SortKey } from '../lib/sort';
  import Modal from '../components/Modal.svelte';

  let backends: BackendResponse[] = $state([]);
  // The routes and streams each backend serves (Story 12.10 D-j), joined
  // here rather than carried by the backend view.
  let routes: RouteResponse[] = $state([]);
  let streams: StreamResponse[] = $state([]);
  const usage: Record<string, BackendUsage> = $derived(backendUsage(routes, streams));
  // Set when the routes or the streams could not be listed: the usage
  // above is then partial, and the delete dialog must not call a
  // backend unused.
  let usageUnknown = $state(false);
  let error = $state('');
  let loading = $state(true);

  let showForm = $state(false);
  let editingBackend = $state<BackendResponse | null>(null);
  let formAddress = $state('');
  let formName = $state('');
  let formGroupName = $state('');
  let formWeight = $state(100);
  let formHealthCheckEnabled = $state(true);
  // `null` on a create until the operator types one: the request then
  // omits the interval and the server stores its
  // `default_health_check_interval_s`, as it does for every other field
  // the form leaves empty.
  let formHealthCheckInterval: number | null = $state(null);
  let formHealthCheckKind = $state<HealthCheck['kind']>('tcp_connect');
  let formHealthCheckPath = $state('');

  // A template or a custom send/expect check (Story 12.7). The limits
  // below come from the generated module, so the form refuses what the
  // server would; the server stays the authority and its refusal is
  // shown as it comes.
  type PayloadEncoding = 'text' | 'hex';
  interface ExpectDraft { match: MatchAnchor; encoding: PayloadEncoding; value: string }
  let formTemplate: TcpCheckTemplateName = $state(TCP_CHECK_TEMPLATES[0].name);
  let formUdpTemplate: UdpCheckTemplateName = $state(UDP_CHECK_TEMPLATES[0].name);
  // `null` probes the traffic port (Story 12.14).
  let formHealthCheckPort: number | null = $state(null);
  // `null` leaves the probe timeout to the server default.
  let formProbeTimeout: number | null = $state(null);
  let formSendEncoding: PayloadEncoding = $state('text');
  let formSend = $state('');
  let formExpect: ExpectDraft[] = $state([newExpectDraft()]);

  function newExpectDraft(): ExpectDraft {
    return { match: 'prefix', encoding: 'text', value: '' };
  }

  let selectedTemplate: CheckTemplate | undefined = $derived(
    formHealthCheckKind === 'udp_template'
      ? UDP_CHECK_TEMPLATES.find((template) => template.name === formUdpTemplate)
      : TCP_CHECK_TEMPLATES.find((template) => template.name === formTemplate),
  );

  function probesOverUdp(kind: HealthCheck['kind']): boolean {
    return kind === 'udp_template' || kind === 'udp_send_expect';
  }

  function isTemplateKind(kind: HealthCheck['kind']): boolean {
    return kind === 'tcp_template' || kind === 'udp_template';
  }

  function isSendExpectKind(kind: HealthCheck['kind']): boolean {
    return kind === 'tcp_send_expect' || kind === 'udp_send_expect';
  }

  // The template the form offers for a UDP stream listening on a port
  // whose protocol the catalogue knows. Offered, never applied: the
  // operator picks it with one click.
  const UDP_TEMPLATE_BY_PORT: Partial<Record<number, UdpCheckTemplateName>> = { 53: 'dns' };
  let formTlsUpstream = $state(false);
  let formTlsSkipVerify = $state(false);
  let formTlsSni = $state('');
  let formH2Upstream = $state(false);
  let formError = $state('');
  let formSubmitting = $state(false);

  let addressError = $state('');

  let deletingBackend: BackendResponse | null = $state(null);

  // Search and sort state
  let searchQuery = $state('');
  let groupFilter = $state('');
  let sortColumn = $state('');
  let sortDirection: 'asc' | 'desc' = $state('asc');

  /** What each sortable column orders the backends by. */
  const BACKEND_SORT_KEYS: Partial<Record<string, (backend: BackendResponse) => SortKey>> = {
    name: (b) => (b.name ?? '').toLowerCase(),
    group: (b) => (b.group_name ?? '').toLowerCase(),
    address: (b) => b.address.toLowerCase(),
    health: (b) => b.health_status,
  };

  function toggleSort(col: string) {
    ({ column: sortColumn, direction: sortDirection } = nextSort(sortColumn, sortDirection, col));
  }

  let filteredBackends: BackendResponse[] = $derived.by(() => {
    let result = backends;
    if (searchQuery.trim()) {
      const q = searchQuery.trim().toLowerCase();
      result = result.filter((b) =>
        (b.name ?? '').toLowerCase().includes(q) ||
        (b.group_name ?? '').toLowerCase().includes(q) ||
        b.address.toLowerCase().includes(q)
      );
    }
    if (groupFilter === '_none') {
      result = result.filter((b) => !b.group_name);
    } else if (groupFilter !== '') {
      result = result.filter((b) => b.group_name === groupFilter);
    }
    const keyOf = BACKEND_SORT_KEYS[sortColumn];
    if (keyOf) result = sortedByKey(result, keyOf, sortDirection);
    return result;
  });

  const availableGroups: string[] = $derived(
    [...new Set(backends.map((b) => b.group_name).filter((g) => g !== ''))].sort(),
  );

  function validateAddress(value: string): string {
    const check = validateBackendAddress(value);
    return 'error' in check ? check.error : '';
  }

  const addressIsPortless: boolean = $derived.by(() => {
    const check = validateBackendAddress(formAddress);
    return 'portless' in check && !!check.portless;
  });

  /**
   * Why the form keeps active checks off, `''` when nothing does: a
   * portless address has no port to probe until it names a health check
   * port (Story 12.14). The server refuses it; the form says so before
   * the save.
   */
  const checksBlockedBy: string = $derived(
    addressIsPortless && formHealthCheckPort == null
      ? 'No port to probe: a portless backend serves port-range streams only. Set a health check port to check it.'
      : '',
  );

  $effect(() => {
    if (checksBlockedBy !== '') formHealthCheckEnabled = false;
  });

  /** The UDP streams the edited backend serves, none on a create. */
  const udpUsers: StreamResponse[] = $derived(editingBackend ? udpStreamsOf(usage[editingBackend.id]) : []);

  /** The routes and TCP streams the edited backend serves, by name. */
  const nonUdpUsers: string[] = $derived.by(() => {
    const u = editingBackend ? usage[editingBackend.id] : undefined;
    if (!u) return [];
    return [
      ...u.routes.map((r) => `route ${r.hostname}`),
      ...new Set(u.streams.filter((l) => l.stream.protocol !== 'udp').map((l) => `stream ${l.stream.name}`)),
    ];
  });

  /**
   * Why the chosen kind cannot probe what the backend serves, `''` when
   * it can: a backend of UDP streams takes a UDP kind, and one serving a
   * route or a TCP stream any other kind (Story 12.14). The server
   * refuses the save while checks are on; the form says so first.
   */
  const kindMismatch: string = $derived.by(() => {
    const udpKind = probesOverUdp(formHealthCheckKind);
    if (!udpKind && udpUsers.length > 0) {
      const names = [...new Set(udpUsers.map((s) => s.name))].join(', ');
      return `Serves UDP stream ${names}: its active check must be a UDP template or a UDP send/expect.`;
    }
    if (udpKind && nonUdpUsers.length > 0) {
      return `Serves ${nonUdpUsers.join(', ')} over TCP: a UDP check probes nothing it serves.`;
    }
    return '';
  });

  /**
   * The UDP template the catalogue offers for a UDP stream the edited
   * backend serves, when one of them listens on a port the catalogue
   * knows and the form does not carry that template already.
   */
  const suggestedUdpTemplate: { template: UdpCheckTemplateName; stream: string; port: number } | null = $derived.by(() => {
    for (const stream of udpUsers) {
      for (const [port, template] of Object.entries(UDP_TEMPLATE_BY_PORT)) {
        const listen = Number(port);
        if (template === undefined || listen < stream.port_first || listen > stream.port_last) continue;
        if (formHealthCheckKind === 'udp_template' && formUdpTemplate === template) return null;
        return { template, stream: stream.name, port: listen };
      }
    }
    return null;
  });

  function applySuggestedTemplate() {
    // Read once: applying the template clears the suggestion.
    const suggestion = suggestedUdpTemplate;
    if (!suggestion) return;
    formHealthCheckKind = 'udp_template';
    formUdpTemplate = suggestion.template;
    // A portless backend of a range has no traffic port to probe: the
    // port the stream listens on is the one the template speaks to.
    if (addressIsPortless && formHealthCheckPort == null) formHealthCheckPort = suggestion.port;
  }

  /** The kinds of user a backend has, a kind it has none of left out. */
  function usageTitle(u: BackendUsage): string {
    const routeCount = u.routes.length;
    const streamCount = new Set(u.streams.map((l) => l.stream.id)).size;
    const parts = [];
    if (routeCount > 0) parts.push(`${routeCount} route${routeCount === 1 ? '' : 's'}`);
    if (streamCount > 0) parts.push(`${streamCount} stream${streamCount === 1 ? '' : 's'}`);
    return parts.join(', ');
  }

  /** Each link of a stream to the backend, with how it links it. */
  function streamLinks(u: BackendUsage): { name: string; how: string }[] {
    return u.streams.map((l) => ({
      name: l.stream.name,
      how: [l.backup ? 'backup' : 'primary', l.rule ? `rule ${l.rule}` : '', l.stream.protocol.toUpperCase()]
        .filter((x) => x)
        .join(', '),
    }));
  }

  // The users of a backend open in a row of their own under it, from the
  // "Used by" column to the end of the table, so the list never widens
  // the columns.
  let usageExpanded: Record<string, boolean> = $state({});
  let headerRow: HTMLTableRowElement | undefined = $state();
  let usedByHeader: HTMLTableCellElement | undefined = $state();
  const columnsBeforeUsage = $derived(usedByHeader?.cellIndex ?? 0);
  const columnsFromUsage = $derived((headerRow?.cells.length ?? 1) - columnsBeforeUsage);

  function validate(): string {
    const addrErr = validateAddress(formAddress);
    if (addrErr) return addrErr;
    if (formWeight < BACKEND_WEIGHT_MIN || formWeight > BACKEND_WEIGHT_MAX) return `Weight must be between ${BACKEND_WEIGHT_MIN} and ${BACKEND_WEIGHT_MAX}`;
    if (formHealthCheckInterval != null && (formHealthCheckInterval < BACKEND_HEALTH_CHECK_INTERVAL_S_MIN || formHealthCheckInterval > BACKEND_HEALTH_CHECK_INTERVAL_S_MAX)) {
      return `Health check interval must be between ${BACKEND_HEALTH_CHECK_INTERVAL_S_MIN} and ${BACKEND_HEALTH_CHECK_INTERVAL_S_MAX} seconds`;
    }
    if (formHealthCheckKind === 'http') {
      if (!formHealthCheckPath.trim()) return 'An HTTP health check needs a path (e.g. /healthz)';
      const pathErr = validateHealthCheckPath(formHealthCheckPath);
      if (pathErr) return `Health check path ${pathErr}`;
    }
    if (formHealthCheckPort != null && (!Number.isInteger(formHealthCheckPort) || formHealthCheckPort < 1 || formHealthCheckPort > 65535)) {
      return 'Health check port must be an integer between 1 and 65535, or empty to probe the traffic port';
    }
    if (formHealthCheckEnabled && kindMismatch) return kindMismatch;
    if (isTemplateKind(formHealthCheckKind) || isSendExpectKind(formHealthCheckKind)) {
      return validateExchange();
    }
    return '';
  }

  /// The client-side mirror of the server's limits on a template or a
  /// custom check (`HealthCheck::validate` and the TLS refusal).
  function validateExchange(): string {
    if (formTlsUpstream && !probesOverUdp(formHealthCheckKind)) {
      return 'A template or a send/expect check speaks plaintext TCP: switch TLS upstream off, or use a TCP connect check';
    }
    if (formProbeTimeout != null && (formProbeTimeout < PROBE_TIMEOUT_MS_MIN || formProbeTimeout > PROBE_TIMEOUT_MS_MAX)) {
      return `Probe timeout must be between ${PROBE_TIMEOUT_MS_MIN} and ${PROBE_TIMEOUT_MS_MAX} ms`;
    }
    if (isTemplateKind(formHealthCheckKind)) return '';
    const udp = formHealthCheckKind === 'udp_send_expect';
    if (udp && formSend === '') return 'A UDP send/expect check needs a datagram to send: a UDP service that is sent nothing answers nothing';
    const sendError = payloadError('Send', formSendEncoding, formSend, SEND_MAX_BYTES, true);
    if (sendError) return sendError;
    if (formExpect.length === 0 && !udp) return 'A send/expect check needs at least one answer; a check that expects nothing is a TCP connect';
    if (formExpect.length > EXPECT_MAX_ALTERNATIVES) return `At most ${EXPECT_MAX_ALTERNATIVES} answers`;
    for (const [index, draft] of formExpect.entries()) {
      const error = payloadError(`Answer ${index + 1}`, draft.encoding, draft.value, EXPECT_MAX_BYTES, false);
      if (error) return error;
    }
    return '';
  }

  /// Why the payload typed as `value` in `encoding` is refused, or ''.
  /// An optional payload left empty is absent, never an empty one.
  function payloadError(label: string, encoding: PayloadEncoding, value: string, maxBytes: number, optional: boolean): string {
    if (value === '') return optional ? '' : `${label} is empty: an empty answer matches anything`;
    const bytes = payloadLength(encoding, value);
    if (bytes === null) {
      return encoding === 'hex'
        ? `${label} must be an even number of hexadecimal digits`
        : `${label} has an unknown escape: use \\r, \\n, \\t or \\\\, or switch to hex`;
    }
    if (bytes > maxBytes) return `${label} is ${bytes} bytes, above the limit of ${maxBytes}`;
    return '';
  }

  /// The decoded size of a payload, or `null` when it does not decode.
  function payloadLength(encoding: PayloadEncoding, value: string): number | null {
    if (encoding === 'hex') return /^([0-9a-fA-F]{2})+$/.test(value) ? value.length / 2 : null;
    const text = unescapeText(value);
    return text === null ? null : new TextEncoder().encode(text).length;
  }

  /// A text payload as the form shows it: the four escapes a text field
  /// cannot hold typed (`\r`, `\n`, `\t`) or would read ambiguously
  /// (`\\`). `unescapeText` is its inverse, so a stored payload loaded
  /// into the form saves back unchanged.
  function escapeText(raw: string): string {
    return raw.replace(/\\/g, '\\\\').replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/\t/g, '\\t');
  }

  function unescapeText(typed: string): string | null {
    let out = '';
    for (let i = 0; i < typed.length; i++) {
      const c = typed[i];
      if (c !== '\\') { out += c; continue; }
      i += 1;
      switch (typed[i]) {
        case 'r': out += '\r'; break;
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case '\\': out += '\\'; break;
        default: return null;
      }
    }
    return out;
  }

  function payloadOf(encoding: PayloadEncoding, value: string): HealthCheckPayload {
    return encoding === 'hex' ? { hex: value } : { text: unescapeText(value) ?? value };
  }

  function draftOf(payload: HealthCheckPayload): { encoding: PayloadEncoding; value: string } {
    return 'hex' in payload
      ? { encoding: 'hex', value: payload.hex }
      : { encoding: 'text', value: escapeText(payload.text) };
  }

  function withTimeout(): { timeout_ms?: number } {
    return formProbeTimeout == null ? {} : { timeout_ms: formProbeTimeout };
  }

  /// The check the form sends: the typed shape only, never the
  /// deprecated `health_check_path`.
  function formHealthCheck(): HealthCheck {
    switch (formHealthCheckKind) {
      case 'http':
        return { kind: 'http', path: formHealthCheckPath.trim() };
      case 'tcp_connect':
        return { kind: 'tcp_connect' };
      case 'tcp_template':
        return { kind: 'tcp_template', template: formTemplate, ...withTimeout() };
      case 'tcp_send_expect':
        return {
          kind: 'tcp_send_expect',
          ...(formSend === '' ? {} : { send: payloadOf(formSendEncoding, formSend) }),
          expect: formExpectSent(),
          ...withTimeout(),
        };
      case 'udp_template':
        return { kind: 'udp_template', template: formUdpTemplate, ...withTimeout() };
      case 'udp_send_expect':
        return {
          kind: 'udp_send_expect',
          send: payloadOf(formSendEncoding, formSend),
          expect: formExpectSent(),
          ...withTimeout(),
        };
    }
  }

  function formExpectSent() {
    return formExpect.map((draft) => ({ match: draft.match, bytes: payloadOf(draft.encoding, draft.value) }));
  }

  /// Load a stored check into the form's fields.
  function loadHealthCheck(check: HealthCheck) {
    formHealthCheckKind = check.kind;
    formHealthCheckPath = check.kind === 'http' ? check.path : '';
    formTemplate = TCP_CHECK_TEMPLATES[0].name;
    formUdpTemplate = UDP_CHECK_TEMPLATES[0].name;
    formProbeTimeout = null;
    formSendEncoding = 'text';
    formSend = '';
    formExpect = [newExpectDraft()];
    if (check.kind === 'tcp_template') {
      formTemplate = check.template;
      formProbeTimeout = check.timeout_ms ?? null;
    } else if (check.kind === 'udp_template') {
      formUdpTemplate = check.template;
      formProbeTimeout = check.timeout_ms ?? null;
    } else if (check.kind === 'tcp_send_expect' || check.kind === 'udp_send_expect') {
      if (check.send) {
        const send = draftOf(check.send);
        formSendEncoding = send.encoding;
        formSend = send.value;
      }
      formExpect = check.expect.map((answer) => ({ match: answer.match, ...draftOf(answer.bytes) }));
      formProbeTimeout = check.timeout_ms ?? null;
    }
  }

  function describeHealthCheck(check: HealthCheck): string {
    switch (check.kind) {
      case 'http':
        return `HTTP ${check.path}`;
      case 'tcp_connect':
        return 'TCP';
      case 'tcp_template':
        return `TCP ${check.template}`;
      case 'tcp_send_expect':
        return 'TCP send/expect';
      case 'udp_template':
        return `UDP ${check.template}`;
      case 'udp_send_expect':
        return 'UDP send/expect';
    }
  }

  function describeAnswers(template: CheckTemplate): string {
    return template.expect.map((answer) => `${answer.match} ${answer.bytes.shown}`).join(', or ');
  }

  function handleAddressBlur() {
    addressError = validateAddress(formAddress);
  }

  // Blur-time validators for the remaining backend-form fields. The
  // create/update routes also range-check these server-side, but the
  // dashboard should not let the operator blur out of the field still
  // thinking the value is OK.
  let weightError = $state('');
  let hcIntervalError = $state('');
  let hcPathError = $state('');
  function handleWeightBlur() {
    const n = Number(formWeight);
    if (!Number.isInteger(n) || n < BACKEND_WEIGHT_MIN || n > BACKEND_WEIGHT_MAX) {
      weightError = `Weight must be an integer in ${BACKEND_WEIGHT_MIN}..${BACKEND_WEIGHT_MAX}`;
    } else {
      weightError = '';
    }
  }
  function handleHcIntervalBlur() {
    if (formHealthCheckInterval == null) { hcIntervalError = ''; return; }
    const n = Number(formHealthCheckInterval);
    if (!Number.isInteger(n) || n < BACKEND_HEALTH_CHECK_INTERVAL_S_MIN || n > BACKEND_HEALTH_CHECK_INTERVAL_S_MAX) {
      hcIntervalError = `Interval must be an integer in ${BACKEND_HEALTH_CHECK_INTERVAL_S_MIN}..${BACKEND_HEALTH_CHECK_INTERVAL_S_MAX} s`;
    } else {
      hcIntervalError = '';
    }
  }
  function handleHcPathBlur() {
    hcPathError = formHealthCheckPath.trim() === '' ? '' : (validateHealthCheckPath(formHealthCheckPath) ?? '');
  }

  async function loadData() {
    loading = true;
    error = '';
    const [res, routesRes, streamsRes] = await Promise.all([
      api.listBackends(),
      api.listRoutes(),
      api.listStreams(),
    ]);
    if (res.error) {
      error = res.error.message;
    } else if (res.data) {
      backends = res.data.backends;
    }
    routes = routesRes.data?.routes ?? [];
    streams = streamsRes.data?.streams ?? [];
    usageUnknown = !!(routesRes.error || streamsRes.error);
    loading = false;
  }

  onMount(loadData);

  function openCreateForm() {
    editingBackend = null;
    formAddress = '';
    formName = '';
    formGroupName = '';
    formWeight = 100;
    formHealthCheckEnabled = true;
    formHealthCheckInterval = null;
    hcIntervalError = '';
    formHealthCheckPort = null;
    loadHealthCheck({ kind: 'tcp_connect' });
    hcPathError = '';
    formTlsUpstream = false;
    formTlsSkipVerify = false;
    formTlsSni = '';
    formH2Upstream = false;
    formError = '';
    addressError = '';
    showForm = true;
  }

  function openEditForm(b: BackendResponse) {
    // The button is disabled for a managed backend; this guard covers a
    // keyboard or scripted click that bypasses the attribute.
    if (b.managed_by) return;
    editingBackend = b;
    formAddress = b.address;
    formName = b.name ?? '';
    formGroupName = b.group_name ?? '';
    formWeight = b.weight;
    formHealthCheckEnabled = b.health_check_enabled;
    formHealthCheckInterval = b.health_check_interval_s;
    formHealthCheckPort = b.health_check_port;
    loadHealthCheck(b.health_check);
    hcPathError = '';
    formTlsUpstream = b.tls_upstream;
    formTlsSkipVerify = b.tls_skip_verify;
    formTlsSni = b.tls_sni ?? '';
    formH2Upstream = b.h2_upstream;
    formError = '';
    addressError = '';
    showForm = true;
  }

  async function handleSubmit() {
    const err = validate();
    if (err) {
      formError = err;
      return;
    }
    formSubmitting = true;
    formError = '';

    if (editingBackend) {
      // An emptied name or group is sent empty, which clears it; left
      // out, the server would keep the old one.
      const body: UpdateBackendRequest = {
        address: formAddress,
        name: formName,
        group_name: formGroupName,
        weight: formWeight,
        health_check_enabled: formHealthCheckEnabled,
        health_check_interval_s: formHealthCheckInterval ?? undefined,
        health_check: formHealthCheck(),
        // Emptied, the port is sent `null`, which clears it.
        health_check_port: formHealthCheckPort,
        tls_upstream: formTlsUpstream,
        tls_skip_verify: formTlsSkipVerify,
        tls_sni: formTlsSni,
        h2_upstream: formH2Upstream,
      };
      const res = await api.updateBackend(editingBackend.id, body);
      if (res.error) {
        formError = res.error.message;
        formSubmitting = false;
        return;
      }
      showToast('Backend updated', 'success');
    } else {
      const body: CreateBackendRequest = {
        address: formAddress,
        name: formName || undefined,
        group_name: formGroupName || undefined,
        weight: formWeight,
        health_check_enabled: formHealthCheckEnabled,
        health_check_interval_s: formHealthCheckInterval ?? undefined,
        health_check: formHealthCheck(),
        health_check_port: formHealthCheckPort ?? undefined,
        tls_upstream: formTlsUpstream,
        tls_skip_verify: formTlsSkipVerify,
        tls_sni: formTlsSni || undefined,
        h2_upstream: formH2Upstream,
      };
      const res = await api.createBackend(body);
      if (res.error) {
        formError = res.error.message;
        formSubmitting = false;
        return;
      }
      showToast('Backend created', 'success');
    }

    formSubmitting = false;
    showForm = false;
    await loadData();
  }

  function openDeleteDialog(b: BackendResponse) {
    // The button is disabled for a managed backend, and the API answers
    // 409 anyway; this guard covers a keyboard or scripted click.
    if (b.managed_by) return;
    deletingBackend = b;
  }

  function deleteBackendMessage(b: BackendResponse): string {
    const u = usage[b.id];
    const parts = [`Delete backend ${b.address}?`];
    if (u && u.routes.length > 0) {
      parts.push(`Routes ${u.routes.map((r) => r.hostname).join(', ')} lose it from their pool.`);
    }
    const streamNames = [...new Set((u?.streams ?? []).map((l) => l.stream.name))];
    if (streamNames.length > 0) {
      parts.push(
        `Streams ${streamNames.join(', ')} lose it: their connections to it drain for the drain timeout (Settings), then close.`,
      );
    }
    if (usageUnknown) {
      parts.push('The routes and streams could not all be listed: check what uses it before deleting.');
    } else if (parts.length === 1) {
      parts.push('No route or stream uses it.');
    }
    return parts.join(' ');
  }

  async function handleDelete() {
    if (!deletingBackend) return;
    const res = await api.deleteBackend(deletingBackend.id);
    if (res.error) {
      error = res.error.message;
    } else if (res.data?.lifecycle_state === 'closing') {
      showToast('Backend draining: it takes no new traffic and is removed once its connections end', 'success');
    } else {
      showToast('Backend deleted', 'success');
    }
    deletingBackend = null;
    await loadData();
  }

  function handleKeydown(e: KeyboardEvent) {
    if (showForm && e.key === 'Escape') showForm = false;
    if (showForm && e.key === 'Enter' && !formSubmitting) handleSubmit();
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="backends-page">
  <div class="page-header">
    <h1>Backends</h1>
    {#if $canWrite}
      <button class="btn btn-primary" onclick={openCreateForm}>+ New Backend</button>
    {/if}
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if loading}
    <p class="loading">Loading backends...</p>
  {:else if backends.length === 0}
    <div class="empty-state">
      <p>No backends configured yet.</p>
      {#if $canWrite}
        <button class="btn btn-primary" onclick={openCreateForm}>Create your first backend</button>
      {/if}
    </div>
  {:else}
    <div class="filter-bar">
      <input type="text" class="search-input" bind:value={searchQuery} placeholder="Search by name, group, or address..." aria-label="Search backends" />
      {#if availableGroups.length > 0}
        <select class="group-filter" bind:value={groupFilter} aria-label="Filter by group">
          <option value="">All groups</option>
          <option value="_none">Ungrouped</option>
          {#each availableGroups as g (g)}
            <option value={g}>{g}</option>
          {/each}
        </select>
      {/if}
    </div>
    <div class="table-wrapper">
      <table>
        <thead>
          <tr bind:this={headerRow}>
            <SortHeader column="name" label="Name" {sortColumn} {sortDirection} onsort={toggleSort} />
            <SortHeader column="group" label="Group" {sortColumn} {sortDirection} onsort={toggleSort} />
            <SortHeader column="address" label="Address" {sortColumn} {sortDirection} onsort={toggleSort} />
            <SortHeader column="health" label="Health" {sortColumn} {sortDirection} onsort={toggleSort} />
            <th>Weight</th>
            <th>Health Check</th>
            <th>TLS</th>
            <th bind:this={usedByHeader}>Used by</th>
            <th>Connections</th>
            <th>EWMA</th>
            <th class="col-actions">Actions</th>
          </tr>
        </thead>
        {#each filteredBackends as b (b.id)}
          {@const u = usage[b.id]}
          {@const expanded = !!usageExpanded[b.id]}
          <tbody class="backend-group">
            <tr>
              <td>
                {b.name || '-'}
                {#if b.managed_by}
                  <AutomationBadge managedBy={b.managed_by} />
                {/if}
              </td>
              <td>{b.group_name || '-'}</td>
              <td class="mono">{b.address}</td>
              <td>
                <StatusBadge status={b.health_status as 'healthy' | 'degraded' | 'down' | 'unknown'} />
                {#if b.lifecycle_state === 'closing'}
                  <span class="badge-lifecycle" title="Deleted: takes no new traffic and is removed once its connections end">Draining</span>
                {:else if b.lifecycle_state === 'closed'}
                  <span class="badge-lifecycle" title="Out of rotation">Closed</span>
                {/if}
              </td>
              <td>{b.weight}</td>
              <td>
                {#if b.health_check_enabled}
                  <span class="badge-on">{describeHealthCheck(b.health_check)}</span>
                  {#if b.health_check_port != null}
                    <span class="text-muted small"> on port {b.health_check_port}</span>
                  {/if}
                  <span class="text-muted small"> / {b.health_check_interval_s}s</span>
                {:else}
                  <span class="text-muted">Disabled</span>
                {/if}
              </td>
              <td>
                {#if b.tls_upstream}
                  <span class="badge-on">TLS</span>
                {:else}
                  <span class="text-muted">Plain</span>
                {/if}
                {#if b.h2_upstream}
                  <span class="badge-on">H2</span>
                {/if}
              </td>
              <td class="used-by">
                {#if u}
                  <button
                    type="button"
                    class="usage-toggle"
                    aria-expanded={expanded}
                    aria-controls="usage-{b.id}"
                    aria-label="Used by {b.name || b.address}: {usageTitle(u)}"
                    onclick={() => (usageExpanded[b.id] = !expanded)}
                  >
                    <span class="chevron" class:open={expanded}><Icon name="chevron-right" size={12} strokeWidth={2.5} /></span>
                    {usageTitle(u)}
                  </button>
                {:else}
                  <span class="text-muted">-</span>
                {/if}
              </td>
              <td class="mono">{b.active_connections}</td>
              <td class="mono">{b.ewma_score_us > 0 ? `${(b.ewma_score_us / 1000).toFixed(1)}ms` : '-'}</td>
              <td class="col-actions">
                <div class="row-actions">
                  {#if $canWrite}
                    <button
                      class="btn-icon"
                      onclick={() => openEditForm(b)}
                      title={b.managed_by ? managedEditHint(b.managed_by) : 'Edit'}
                      aria-label="Edit {b.name || b.address}"
                      disabled={!!b.managed_by}
                    >
                      <Icon name="edit" />
                    </button>
                    <button
                      class="btn-icon btn-icon-danger"
                      onclick={() => openDeleteDialog(b)}
                      title={b.managed_by ? managedDeleteHint(b.managed_by) : 'Delete'}
                      aria-label="Delete {b.name || b.address}"
                      disabled={!!b.managed_by}
                    >
                      <Icon name="trash" />
                    </button>
                  {/if}
                </div>
              </td>
            </tr>
            {#if u}
              <tr class="usage-row">
                {#if columnsBeforeUsage > 0}
                  <td colspan={columnsBeforeUsage}></td>
                {/if}
                <td colspan={columnsFromUsage}>
                  <div id="usage-{b.id}" class="usage-panel" class:open={expanded} inert={!expanded} data-testid="usage-panel">
                    <div class="usage-clip">
                      <div class="usage-content">
                        {#if u.routes.length > 0}
                          <div class="usage-group">
                            <span class="usage-label">Routes</span>
                            <ul>
                              {#each u.routes as r (r.id)}
                                <li><a href="#/routes">{r.hostname}</a></li>
                              {/each}
                            </ul>
                          </div>
                        {/if}
                        {#if u.streams.length > 0}
                          <div class="usage-group">
                            <span class="usage-label">Streams</span>
                            <ul>
                              {#each streamLinks(u) as link, i (i)}
                                <li><a href="#/streams">{link.name}</a> <span class="text-muted">{link.how}</span></li>
                              {/each}
                            </ul>
                          </div>
                        {/if}
                      </div>
                    </div>
                  </div>
                </td>
              </tr>
            {/if}
          </tbody>
        {/each}
      </table>
    </div>
  {/if}

  {#if deletingBackend}
    <ConfirmDialog
      title="Delete Backend"
      message={deleteBackendMessage(deletingBackend)}
      confirmLabel="Delete"
      onconfirm={handleDelete}
      oncancel={() => (deletingBackend = null)}
    />
  {/if}

  {#if showForm}
    <Modal title={editingBackend ? 'Edit Backend' : 'New Backend'} onrequestclose={() => (showForm = false)}>
      {#if formError}
        <div class="form-error">{formError}</div>
      {/if}

      <div class="form-row">
        <div class="form-group">
          <label for="backend-name">Name</label>
          <input id="backend-name" type="text" bind:value={formName} placeholder="e.g. web-server-01, wazuh-node" />
        </div>
        <div class="form-group">
          <label for="backend-group">Group</label>
          <input id="backend-group" type="text" bind:value={formGroupName} placeholder="e.g. kubernetes, production, dmz" />
        </div>
      </div>

      <div class="form-group">
        <label for="backend-address">Address <span class="required">*</span></label>
        <input id="backend-address" type="text" bind:value={formAddress} placeholder="10.0.0.1:8080" onblur={handleAddressBlur} oninput={handleAddressBlur} />
        <span class="hint">host:port, or a host with no port for a port-range stream, which forwards each listen port to the same port of its backends.</span>
        {#if addressError}
          <span class="field-error">{addressError}</span>
        {/if}
      </div>

      <div class="form-row">
        <div class="form-group">
          <label for="backend-weight">Weight</label>
          <input id="backend-weight" type="number" bind:value={formWeight} min={BACKEND_WEIGHT_MIN} max={BACKEND_WEIGHT_MAX} onblur={handleWeightBlur} oninput={handleWeightBlur} />
          {#if weightError}<span class="field-error">{weightError}</span>{/if}
        </div>
        <div class="form-group">
          <label for="backend-healthcheck-interval">Health Check Interval (s)</label>
          <input id="backend-healthcheck-interval" type="number" bind:value={formHealthCheckInterval} min={BACKEND_HEALTH_CHECK_INTERVAL_S_MIN} max={BACKEND_HEALTH_CHECK_INTERVAL_S_MAX} placeholder={editingBackend ? 'Current value kept' : 'Default (Settings)'} onblur={handleHcIntervalBlur} oninput={handleHcIntervalBlur} />
          {#if hcIntervalError}<span class="field-error">{hcIntervalError}</span>{/if}
          <span class="hint">
            {editingBackend ? 'Empty keeps the current interval.' : 'Empty takes the default from Settings.'}
            Probes run at most every {HEALTH_PROBE_MIN_INTERVAL_S} s, whatever a shorter interval says.
          </span>
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label for="backend-healthcheck-kind">Health Check Type</label>
          <select id="backend-healthcheck-kind" bind:value={formHealthCheckKind}>
            <option value="tcp_connect">TCP connect</option>
            <option value="http">HTTP GET (HTTP routes only)</option>
            <option value="tcp_template">TCP protocol template</option>
            <option value="tcp_send_expect">TCP send/expect (custom bytes)</option>
            <option value="udp_template">UDP protocol template (UDP streams only)</option>
            <option value="udp_send_expect">UDP send/expect (custom datagram, UDP streams only)</option>
          </select>
        </div>
        {#if formHealthCheckKind === 'http'}
          <div class="form-group">
            <label for="backend-healthcheck-path">Health Check Path <span class="required">*</span></label>
            <input id="backend-healthcheck-path" type="text" bind:value={formHealthCheckPath} placeholder="/healthz" onblur={handleHcPathBlur} oninput={handleHcPathBlur} />
            {#if hcPathError}<span class="field-error">{hcPathError}</span>{/if}
          </div>
        {:else if formHealthCheckKind === 'tcp_template'}
          <div class="form-group">
            <label for="backend-healthcheck-template">Template</label>
            <select id="backend-healthcheck-template" bind:value={formTemplate}>
              {#each TCP_CHECK_TEMPLATES as template (template.name)}
                <option value={template.name}>{template.name}</option>
              {/each}
            </select>
          </div>
        {:else if formHealthCheckKind === 'udp_template'}
          <div class="form-group">
            <label for="backend-healthcheck-udp-template">Template</label>
            <select id="backend-healthcheck-udp-template" bind:value={formUdpTemplate}>
              {#each UDP_CHECK_TEMPLATES as template (template.name)}
                <option value={template.name}>{template.name}</option>
              {/each}
            </select>
          </div>
        {/if}
      </div>

      {#if suggestedUdpTemplate}
        <div class="template-suggestion" role="note">
          <span class="hint">
            UDP stream {suggestedUdpTemplate.stream} listens on port {suggestedUdpTemplate.port}: the
            <code>{suggestedUdpTemplate.template}</code> template checks the service it forwards to.
          </span>
          <button type="button" class="btn btn-secondary" onclick={applySuggestedTemplate}>Use {suggestedUdpTemplate.template}</button>
        </div>
      {/if}

      <div class="form-group">
        <label for="backend-healthcheck-port">Health Check Port</label>
        <input id="backend-healthcheck-port" type="number" bind:value={formHealthCheckPort} min="1" max="65535" placeholder={addressIsPortless ? 'Required to check a portless backend' : 'Traffic port'} />
        <span class="hint">The port every probe targets, whatever the check's kind. Empty probes the traffic port; a portless backend is checked only through this port.</span>
      </div>

      {#if isTemplateKind(formHealthCheckKind) && selectedTemplate}
        <div class="template-bytes" data-testid="template-bytes">
          <p class="hint">{selectedTemplate.summary}</p>
          <p class="hint">
            Sends {#if selectedTemplate.send}<code>{selectedTemplate.send.shown}</code>{:else}nothing{/if};
            expects {describeAnswers(selectedTemplate)}.
          </p>
        </div>
      {/if}

      {#if isSendExpectKind(formHealthCheckKind)}
        {@const udp = formHealthCheckKind === 'udp_send_expect'}
        <fieldset class="exchange">
          <legend>{udp ? 'Send/expect exchange (one UDP datagram)' : 'Send/expect exchange (plaintext TCP)'}</legend>
          <div class="form-row">
            <div class="form-group">
              <label for="backend-healthcheck-send">Send</label>
              <input id="backend-healthcheck-send" type="text" class="mono" bind:value={formSend} placeholder={formSendEncoding === 'hex' ? '0000000804d2162f' : 'PING\\r\\n'} />
            </div>
            <div class="form-group encoding">
              <label for="backend-healthcheck-send-encoding">Send as</label>
              <select id="backend-healthcheck-send-encoding" bind:value={formSendEncoding}>
                <option value="text">Text</option>
                <option value="hex">Hex</option>
              </select>
            </div>
          </div>
          <span class="hint">
            {udp ? 'Required: a UDP service that is sent nothing answers nothing.' : 'Leave empty to send nothing.'}
            Text takes the escapes \r, \n, \t and \\; use hex for any
            other byte. At most {SEND_MAX_BYTES} bytes. Never put a credential here: it is stored in
            clear and shown to every operator.
          </span>

          <p class="exchange-label">
            Healthy when the backend answers, any of (at most {EXPECT_MAX_ALTERNATIVES}, {EXPECT_MAX_BYTES} bytes each){udp ? '; with no answer listed, any datagram back' : ''}:
          </p>
          {#each formExpect as answer, index (index)}
            <div class="answer-row">
              <select aria-label="Answer {index + 1} match" bind:value={answer.match}>
                <option value="prefix">starts with</option>
                <option value="contains">contains</option>
              </select>
              <input type="text" class="mono" aria-label="Answer {index + 1} bytes" bind:value={answer.value} />
              <select aria-label="Answer {index + 1} encoding" bind:value={answer.encoding}>
                <option value="text">Text</option>
                <option value="hex">Hex</option>
              </select>
              <button type="button" class="link-btn" aria-label="Remove answer {index + 1}" disabled={formExpect.length === 1 && !udp} onclick={() => { formExpect = formExpect.filter((_, i) => i !== index); }}>Remove</button>
            </div>
          {/each}
          <button type="button" class="btn btn-secondary" disabled={formExpect.length >= EXPECT_MAX_ALTERNATIVES} onclick={() => { formExpect = [...formExpect, newExpectDraft()]; }}>Add an answer</button>
        </fieldset>
      {/if}

      {#if isTemplateKind(formHealthCheckKind) || isSendExpectKind(formHealthCheckKind)}
        <div class="form-group">
          <label for="backend-healthcheck-timeout">Probe Timeout (ms)</label>
          <input id="backend-healthcheck-timeout" type="number" bind:value={formProbeTimeout} min={PROBE_TIMEOUT_MS_MIN} max={PROBE_TIMEOUT_MS_MAX} placeholder="Default ({PROBE_TIMEOUT_MS_DEFAULT})" />
          <span class="hint">
            {probesOverUdp(formHealthCheckKind) ? 'Send and receive' : 'Connect, send and read'} within this deadline, {PROBE_TIMEOUT_MS_MIN} to {PROBE_TIMEOUT_MS_MAX} ms.
          </span>
        </div>
      {/if}

      <div class="checkbox-stack">
        <div>
          <label class="checkbox-item" title={checksBlockedBy || undefined}>
            <input type="checkbox" bind:checked={formHealthCheckEnabled} disabled={checksBlockedBy !== ''} />
            Health check enabled
          </label>
          {#if checksBlockedBy}
            <span class="hint" role="note">{checksBlockedBy}</span>
          {:else if formHealthCheckEnabled && kindMismatch}
            <span class="hint" role="note">{kindMismatch}</span>
          {/if}
        </div>
        <div>
          <label class="checkbox-item">
            <input type="checkbox" bind:checked={formTlsUpstream} aria-describedby="backend-tls-upstream-hint" />
            TLS upstream
          </label>
          <span class="hint" id="backend-tls-upstream-hint">HTTP routes only; streams ignore it.</span>
        </div>
        <div>
          <label class="checkbox-item">
            <input type="checkbox" bind:checked={formH2Upstream} aria-describedby="backend-h2-upstream-hint" />
            HTTP/2 upstream
          </label>
          <span class="hint" id="backend-h2-upstream-hint">h2c for plaintext, ALPN h2 for TLS. HTTP routes only; streams ignore it.</span>
        </div>
        {#if formTlsUpstream}
          <div>
            <label class="checkbox-item">
              <input type="checkbox" bind:checked={formTlsSkipVerify} aria-describedby="backend-tls-skip-verify-hint" />
              Skip TLS verification
            </label>
            <span class="hint" id="backend-tls-skip-verify-hint">For self-signed certificates. HTTP routes only; streams ignore it.</span>
          </div>
        {/if}
      </div>

      {#if formTlsUpstream}
        <div class="form-group">
          <label for="form-tls-sni">TLS SNI override</label>
          <input id="form-tls-sni" type="text" bind:value={formTlsSni} placeholder="Leave empty to use route hostname" aria-describedby="form-tls-sni-hint" />
          <span class="hint" id="form-tls-sni-hint">The server name sent to the backend in the TLS handshake. HTTP routes only; streams ignore it.</span>
        </div>
      {/if}

      <div class="form-actions">
        <button class="btn btn-cancel" onclick={() => (showForm = false)}>Cancel</button>
        <button class="btn btn-primary" onclick={handleSubmit} disabled={formSubmitting}>
          {formSubmitting ? 'Saving...' : editingBackend ? 'Update' : 'Create'}
        </button>
      </div>
    </Modal>
  {/if}
</div>

<style>
  .backends-page { max-width: none; }
  .badge-lifecycle { display: inline-block; margin-left: var(--space-1); padding: 0.125rem 0.5rem; border-radius: var(--radius-full); font-size: var(--text-sm); font-weight: 500; background: var(--color-orange-subtle); color: var(--color-orange-text); }
  .badge-on { display: inline-block; padding: 0.125rem 0.5rem; border-radius: var(--radius-full); font-size: var(--text-sm); font-weight: 500; background: var(--color-green-subtle); color: var(--color-green-text); }
  .field-error { display: block; color: var(--color-red); font-size: var(--text-xs); margin-top: 0.25rem; }
  .checkbox-stack { display: flex; flex-direction: column; gap: var(--space-3); margin-top: var(--space-2); margin-bottom: var(--space-4); }
  .template-bytes { margin-bottom: var(--space-4); }
  .template-bytes code { font-family: var(--font-mono, monospace); }
  .template-suggestion { display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-4); }
  .template-suggestion code { font-family: var(--font-mono, monospace); }
  .exchange { border: 1px solid var(--color-border); border-radius: var(--radius-md); padding: var(--space-3) var(--space-4); margin: 0 0 var(--space-4); }
  .exchange legend { padding: 0 var(--space-2); font-size: var(--text-sm); color: var(--color-text-muted); }
  .exchange .encoding { flex: 0 0 auto; }
  .exchange-label { margin: var(--space-3) 0 var(--space-2); font-size: var(--text-sm); }
  .answer-row { display: flex; gap: var(--space-2); align-items: center; margin-bottom: var(--space-2); }
  .answer-row input { flex: 1; min-width: 0; }
  /* One tbody per backend, its usage row included: the separator and the
     hover belong to the pair, never between a backend and its users. */
  .backend-group td { border-bottom: none; }
  .backend-group + .backend-group { border-top: 1px solid var(--color-border-subtle); }
  .backend-group:hover td { background: var(--color-bg-hover); }
  .usage-toggle { display: inline-flex; align-items: center; gap: var(--space-1); padding: 0; border: none; background: none; color: inherit; font: inherit; white-space: nowrap; cursor: pointer; }
  .usage-toggle:hover { color: var(--color-primary); }
  .usage-toggle:focus-visible { outline: 2px solid var(--color-primary); outline-offset: 2px; border-radius: var(--radius-sm); }
  .chevron { display: inline-flex; flex: none; transition: transform var(--transition-base); }
  .chevron.open { transform: rotate(90deg); }
  .usage-row td { padding: 0; }
  /* Rows animate from 0fr to 1fr: the panel opens to its content's
     height, whatever it is, without measuring it. */
  .usage-panel { display: grid; grid-template-rows: 0fr; transition: grid-template-rows var(--transition-base); }
  .usage-panel.open { grid-template-rows: 1fr; }
  .usage-clip { min-height: 0; overflow: hidden; }
  /* `width: 0; min-width: 100%` fills the cell without counting in the
     table's column sizing: the list wraps in the space the columns
     already have instead of widening them. */
  .usage-content { display: flex; flex-direction: column; gap: var(--space-2); width: 0; min-width: 100%; box-sizing: border-box; padding: 0 var(--space-4) var(--space-3); }
  .usage-group { display: flex; align-items: baseline; gap: var(--space-3); }
  .usage-label { flex: none; min-width: 4.5rem; font-size: var(--text-xs); font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--color-text-muted); }
  .usage-group ul { display: flex; flex-wrap: wrap; gap: var(--space-1) var(--space-4); min-width: 0; margin: 0; padding: 0; list-style: none; font-size: var(--text-sm); overflow-wrap: anywhere; }
</style>
