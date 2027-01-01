<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type WafEvent, type WafStatsResponse, type WafRuleSummary, type BlocklistStatus, type SettingsFieldSchema, type CustomWafRule, type BanEntry, type AuditRecord, type AuditVerifyReport, type AuditQuery } from '../lib/api';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import NodeFilter from '../components/NodeFilter.svelte';
  import { showToast } from '../lib/toast';
  import { canReadFleet, canWrite, canWriteRole, isSuperAdmin, isSuperAdminRole } from '../lib/auth';
  import { ALL_AUDIT_CHAINS, FLEET_BAN_MAX_MINUTES, nodeScope, type FleetBanRow, type NodeScope } from '../lib/cluster';
  import Icon from '../components/Icon.svelte';
  import RefreshControl from '../components/RefreshControl.svelte';
  import Modal from '../components/Modal.svelte';
  import { WAF_CUSTOM_RULE_DEFAULT_SEVERITY, WAF_SEVERITY_MAX, WAF_SEVERITY_MIN } from '../lib/route-bounds.generated';

  /**
   * The events table. On a control plane showing followers the rows
   * come from the fan-in store and carry their row id and the node that
   * produced them; both are absent from this node's own events rather
   * than empty, so the Node column exists only where it means something.
   */
  let events: (WafEvent & { id?: number; node_id?: string })[] = $state([]);
  let stats: WafStatsResponse = $state({
    total_events: 0,
    total_24h: 0,
    total_1h: 0,
    rule_count: 0,
    by_category: [],
    by_category_1h: [],
    stored_in: 'none',
  });
  /** Re-reads the counters alone, so the rolling windows move without a click. */
  let statsRefreshTimer: ReturnType<typeof setInterval> | null = null;
  const refreshedEvery = `refreshed every ${STATS_REFRESH_MS / 1000}s`;
  /**
   * The stored-events card. Without a log store the count is not the
   * retained table but the in-memory ring of recent events, which is
   * the degraded mode the log-store banner announces.
   */
  const storedCard = $derived(
    stats.stored_in === 'memory'
      ? {
          label: 'Events in memory',
          title:
            'No log store is open: the most recent events this process has held in memory since it started, not a retained history; the category cards count the same events',
        }
      : {
          label: 'Stored events',
          title:
            'Events kept in storage, bounded by the WAF event retention setting; the category cards count the same events',
        },
  );
  let rules: WafRuleSummary[] = $state([]);
  let rulesEnabled = $state(0);
  let blocklist: BlocklistStatus = $state({
    enabled: false,
    ip_count: 0,
    excluded_count: 0,
    source: '',
    source_plaintext: false,
    sources: [],
    default_source: '',
    refresh_interval_s: 0,
    last_error: null,
    last_refreshed_at: null,
  });
  /** A status has landed: until then the form's drafts read as untouched, so the first load fills them. */
  let blocklistRead = $state(false);
  let blocklistLoading = $state(false);
  /** The source field: empty stands for the built-in feed. */
  let blocklistSourceDraft = $state('');
  /** The extra sources, one URL per line. */
  let blocklistExtraDraft = $state('');
  /** How many extra sources the settings schema allows. */
  let blocklistExtraMax: number | null = $state(null);
  let blocklistIntervalDraft: number | null = $state(null);
  /** The interval's bounds and default, as the settings schema publishes them. */
  let blocklistIntervalSchema: SettingsFieldSchema | null = $state(null);
  let blocklistSchemaRequested = false;
  let blocklistSaving = $state(false);
  let customRules: CustomWafRule[] = $state([]);
  /** Every category an event can carry, as `GET /waf/rules` publishes it. */
  let eventCategories: string[] = $state([]);
  /** The categories a custom rule can take, as the custom-rule listing publishes it. */
  let customCategories: string[] = $state([]);
  let loading = $state(true);
  let error = $state('');
  let lastRefresh: Date | null = $state(null);
  let filterCategory = $state('');
  /**
   * Node filter choice for events and bans (Story 9.7 AC #5): `''` for
   * this node, a follower's id, or every follower. This node is the
   * default because its own events and bans are never fanned in, so no
   * fan-in read can show them.
   */
  let filterNode = $state('');
  /**
   * Where the next events and bans reads go. Without `canReadFleet`
   * there is no filter, so always here. The audit tab ignores it: audit
   * rows fan into this node's own store, so that tab has its own
   * selector, shown wherever `canReadFleet` holds.
   */
  const scope = $derived<NodeScope>($canReadFleet ? nodeScope(filterNode) : { store: 'local' });
  /**
   * Which store the events and the bans on screen came from. Their
   * Node columns, notes and actions follow these rather than the
   * filter, so a table never carries one store's rows under the
   * other's controls.
   */
  let eventsSource = $state<NodeScope['store']>('local');
  let bansSource = $state<NodeScope['store']>('local');
  /** Bumped by every read, so a response that lost a race is dropped. */
  let latestEventsLoad = 0;
  let latestBansLoad = 0;
  let activeTab: 'events' | 'rules' | 'blocklist' | 'custom' | 'bans' | 'audit' = $state('events');
  let showClearConfirm = $state(false);
  let bans: BanEntry[] = $state([]);
  /**
   * The fleet's bans, kept separate from `bans` rather than mapped
   * onto it: a fan-in row has no `banned_seconds_ago`, its `reason` is
   * an arbitrary string from another node rather than this build's
   * `BanReason` union, and there is no fleet unban endpoint, so the
   * two tables genuinely differ in columns and in what they let an
   * operator do.
   */
  let fleetBans: FleetBanRow[] = $state([]);
  let bansLoading = $state(false);
  /** Why the last bans read failed; an empty table is never shown for it. */
  let bansError = $state('');
  let unbanningIp: string | null = $state(null);

  // Fleet-wide ban (Story 9.6 AC #10): SuperAdmin on the control plane.
  const canBanFleet = $derived($isSuperAdmin && $canReadFleet);
  let fleetBanIp = $state('');
  let fleetBanMinutes = $state(60);
  let fleetBanConfirm = $state(false);
  let fleetBanning = $state(false);
  let bansRefreshTimer: ReturnType<typeof setInterval> | null = $state(null);

  // Audit log (Story 8.9)
  let auditEntries: AuditRecord[] = $state([]);
  let auditTotal = $state(0);
  let auditLoading = $state(false);
  let auditLoadingMore = $state(false);
  let auditOperator = $state('');
  let auditAction = $state('');
  let auditFrom = $state('');
  let auditTo = $state('');
  let auditLimit = $state(250);
  let auditVerifyResult: AuditVerifyReport | null = $state(null);
  /** Audit node filter; `undefined` is every node (Story 9.9 AC #7). */
  let auditNode: string | undefined = $state(undefined);
  let auditNodeIds = $state<string[]>([]);
  let auditNodeNames = $state<Record<string, string>>({});
  let auditVerifying = $state(false);
  /**
   * The audit trail is Operator and above, and the fleet's trail
   * (every node, or another node's chain) is SuperAdmin: an Operator on
   * a control plane reads this node's own chain only, so the tab starts
   * there and offers nothing else.
   */
  const auditFleetWide = $derived($canReadFleet && $isSuperAdminRole);

  // Custom rule form
  let showCustomForm = $state(false);
  let crId = $state(10000);
  let crDescription = $state('');
  let crCategory = $state('sql_injection');
  let crPattern = $state('');
  let crSeverity = $state(WAF_CUSTOM_RULE_DEFAULT_SEVERITY);
  let crError = $state('');
  let crSubmitting = $state(false);
  let deletingCustomRule: CustomWafRule | null = $state(null);

  async function loadData() {
    const load = ++latestEventsLoad;
    const requested = scope;
    loading = true;
    error = '';
    // The rules, blocklist and custom-rule views describe THIS node's
    // WAF configuration, which replication keeps identical across the
    // fleet, so they are read locally in both modes. Only the event
    // stream differs, because only it is fanned in.
    const [statsRes, rulesRes, blRes, crRes] = await Promise.all([
      api.getWafStats(),
      api.getWafRules(),
      api.getBlocklistStatus(),
      api.listCustomRules(),
    ]);
    if (load !== latestEventsLoad) return;

    if (requested.store === 'fan-in') {
      const res = await api.getFleetWafEvents({
        ...(requested.node ? { node: requested.node } : {}),
        ...(filterCategory ? { category: filterCategory } : {}),
        limit: 100,
      });
      if (load !== latestEventsLoad) return;
      if (res.error) {
        error = res.error.message;
      } else if (res.data) {
        events = res.data.rows;
        eventsSource = 'fan-in';
      }
    } else {
      const res = await api.getWafEvents({
        limit: 100,
        category: filterCategory || undefined,
      });
      if (load !== latestEventsLoad) return;
      if (res.error) {
        error = res.error.message;
      } else if (res.data) {
        events = res.data.events;
        eventsSource = 'local';
      }
    }

    // A read that failed is said so, never shown as an empty table or a
    // zero counter.
    const reads: [string, { message: string } | undefined][] = [
      ['counters', statsRes.error],
      ['rules', rulesRes.error],
      ['blocklist', blRes.error],
      ['custom rules', crRes.error],
    ];
    const failedReads = reads.flatMap(([what, e]) => (e ? [`${what}: ${e.message}`] : []));
    if (failedReads.length > 0) {
      error = [error, `Could not read the WAF ${failedReads.join('; ')}`].filter(Boolean).join(' - ');
    }

    if (statsRes.data) {
      stats = statsRes.data;
    }

    if (rulesRes.data) {
      rules = rulesRes.data.rules;
      rulesEnabled = rulesRes.data.enabled;
      eventCategories = rulesRes.data.categories;
    }

    if (blRes.data) {
      const editing = blocklistDirty;
      blocklist = blRes.data;
      blocklistRead = true;
      if (!editing) syncBlocklistDrafts();
    }

    if (crRes.data) {
      customRules = crRes.data.rules;
      customCategories = crRes.data.categories;
    }

    loading = false;
    lastRefresh = new Date();
  }

  async function loadStats() {
    const res = await api.getWafStats();
    if (res.data) {
      stats = res.data;
    }
  }

  onMount(() => {
    loadData();
    loadBans();
    void loadNodeNames();
    statsRefreshTimer = setInterval(loadStats, STATS_REFRESH_MS);
    return () => {
      if (bansRefreshTimer) clearInterval(bansRefreshTimer);
      if (statsRefreshTimer) clearInterval(statsRefreshTimer);
    };
  });

  async function loadBans() {
    const load = ++latestBansLoad;
    const requested = scope;
    bansLoading = true;
    if (requested.store === 'fan-in') {
      const res = await api.getFleetBans(requested.node);
      if (load !== latestBansLoad) return;
      bansError = res.error ? res.error.message : '';
      if (res.data) {
        fleetBans = res.data;
      }
    } else {
      const res = await api.listBans();
      if (load !== latestBansLoad) return;
      bansError = res.error ? res.error.message : '';
      if (res.data) {
        bans = res.data.bans;
      }
    }
    bansSource = requested.store;
    bansLoading = false;
  }

  /**
   * A new node filter choice, from either tab. Events and bans share
   * it, so both reload: a tab left on the previous choice would show
   * its rows under the new choice's columns and actions when reopened.
   * Rows from the other store go before the reads land.
   */
  function selectNode(choice: string) {
    filterNode = choice;
    events = [];
    eventsSource = scope.store;
    fleetBans = [];
    bansSource = scope.store;
    void loadData();
    void loadBans();
  }

  function startBansRefresh() {
    if (bansRefreshTimer) clearInterval(bansRefreshTimer);
    bansRefreshTimer = setInterval(loadBans, 10000);
    loadBans();
  }

  function stopBansRefresh() {
    if (bansRefreshTimer) {
      clearInterval(bansRefreshTimer);
      bansRefreshTimer = null;
    }
  }

  async function handleUnban(ip: string) {
    const res = await api.deleteBan(ip);
    if (res.data) {
      showToast(`IP ${ip} unbanned`, 'success');
      await loadBans();
    } else if (res.error) {
      showToast(res.error.message, 'error');
    }
    unbanningIp = null;
  }

  /**
   * A ban reason as an operator reads it. A fleet row's reason comes
   * from another node, possibly another build, so an unknown one is
   * shown as sent rather than dropped.
   */
  function banReasonLabel(reason: BanEntry['reason'] | string): string {
    switch (reason) {
      case 'rate_limit': return 'Rate Limit';
      case 'waf_flood': return 'WAF Flood';
      case 'waf_critical_rule': return 'WAF Critical Rule';
      case 'manual': return 'Manual';
      default: return reason;
    }
  }

  async function handleFleetBan() {
    fleetBanConfirm = false;
    fleetBanning = true;
    const ip = fleetBanIp.trim();
    const res = await api.banAcrossFleet({ client_ip: ip, duration_s: Math.round(fleetBanMinutes * 60) });
    fleetBanning = false;
    if (res.error) {
      showToast(`Fleet ban refused: ${res.error.message}`, 'error');
      return;
    }
    if (res.data) {
      const { applied, unreachable } = res.data;
      if (unreachable.length > 0) {
        showToast(
          `${ip} banned on ${applied.length} node(s); not reached, and not banned later: ${unreachable.map(fleetNodeName).join(', ')}`,
          'warning',
          8000,
        );
      } else {
        showToast(`${ip} banned on ${applied.length} node(s)`, 'success');
      }
    }
    fleetBanIp = '';
    await loadBans();
  }

  function formatDuration(seconds: number): string {
    if (seconds < 60) return `${seconds}s`;
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    if (m < 60) return `${m}m ${s}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m`;
  }

  async function handleClear() {
    const res = await api.clearWafEvents();
    if (res.error) {
      // A 429 included: the wipe is capped at one a minute.
      showToast(`Events not cleared: ${res.error.message}`, 'error');
      return;
    }
    showToast('WAF events cleared', 'success');
    await loadData();
  }

  function handleFilterChange() {
    loadData();
  }

  async function toggleRule(ruleId: number, enabled: boolean, input: HTMLInputElement) {
    const res = await api.toggleWafRule(ruleId, enabled);
    if (res.error) {
      // The checkbox flipped on click; put it back on what the server holds.
      input.checked = !enabled;
      showToast(`Rule ${ruleId} not changed: ${res.error.message}`, 'error');
      return;
    }
    const rule = rules.find(r => r.id === ruleId);
    if (rule) {
      rule.enabled = enabled;
      rulesEnabled = rules.filter(r => r.enabled).length;
    }
  }

  /**
   * What the source field shows for `status`: empty when it is the
   * built-in feed, or withheld (a Viewer, who has no form anyway).
   */
  function sourceDraftOf(status: BlocklistStatus): string {
    return status.source === null || status.source === status.default_source ? '' : status.source;
  }

  /** What the extra sources field shows for `status`: every source after the first. */
  function extraDraftOf(status: BlocklistStatus): string {
    return status.sources
      .slice(1)
      .flatMap(({ url }) => (url === null ? [] : [url]))
      .join('\n');
  }

  function extraUrls(draft: string): string[] {
    return draft
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '');
  }

  let blocklistDirty = $derived(
    blocklistRead &&
      (blocklistSourceDraft.trim() !== sourceDraftOf(blocklist) ||
        extraUrls(blocklistExtraDraft).join('\n') !== extraDraftOf(blocklist) ||
        blocklistIntervalDraft !== blocklist.refresh_interval_s),
  );

  function syncBlocklistDrafts() {
    blocklistSourceDraft = sourceDraftOf(blocklist);
    blocklistExtraDraft = extraDraftOf(blocklist);
    blocklistIntervalDraft = blocklist.refresh_interval_s;
  }

  /** `seconds` in the largest whole unit that holds it. */
  function formatInterval(seconds: number): string {
    if (seconds % 3600 === 0) return `${seconds / 3600} h`;
    if (seconds % 60 === 0) return `${seconds / 60} min`;
    return `${seconds} s`;
  }

  async function refreshBlocklistStatus() {
    const res = await api.getBlocklistStatus();
    if (res.data) {
      blocklist = res.data;
      blocklistRead = true;
      syncBlocklistDrafts();
    }
  }

  // The settings write is the super admin's, so only that session needs
  // the bounds the interval field is held to.
  $effect(() => {
    if (activeTab === 'blocklist' && $isSuperAdmin && !blocklistSchemaRequested) {
      blocklistSchemaRequested = true;
      void api.getSettingsSchema().then((res) => {
        const field = res.data?.ip_blocklist_refresh_interval_s;
        if (field && typeof field === 'object' && !Array.isArray(field)) {
          blocklistIntervalSchema = field;
        }
        const extra = res.data?.ip_blocklist_extra_source_urls;
        if (extra && typeof extra === 'object' && 'max_items' in extra && typeof extra.max_items === 'number') {
          blocklistExtraMax = extra.max_items;
        }
      });
    }
  });

  function resetBlocklistSource() {
    blocklistSourceDraft = '';
    blocklistExtraDraft = '';
    const fallback = blocklistIntervalSchema?.default;
    if (typeof fallback === 'number') blocklistIntervalDraft = fallback;
  }

  async function saveBlocklistSource() {
    blocklistSaving = true;
    const res = await api.updateSettings({
      ip_blocklist_source_url: blocklistSourceDraft.trim(),
      ip_blocklist_extra_source_urls: extraUrls(blocklistExtraDraft),
      ...(blocklistIntervalDraft !== null ? { ip_blocklist_refresh_interval_s: blocklistIntervalDraft } : {}),
    });
    blocklistSaving = false;
    if (res.error) {
      showToast(`Blocklist source not saved: ${res.error.message}`, 'error');
      return;
    }
    showToast('Blocklist source saved. Every node applies it on the reload it triggers.', 'success');
    await refreshBlocklistStatus();
  }

  function failedSourcesText(count: number): string {
    return `${count} ${count === 1 ? 'source' : 'sources'} could not be loaded`;
  }

  async function toggleBlocklist(input: HTMLInputElement) {
    const newState = !blocklist.enabled;
    blocklistLoading = true;
    const res = await api.toggleBlocklist(newState);
    blocklistLoading = false;
    if (res.error) {
      input.checked = blocklist.enabled;
      showToast(`Blocklist not changed: ${res.error.message}`, 'error');
      return;
    }
    if (res.data) {
      blocklist = { ...blocklist, enabled: res.data.enabled, ip_count: res.data.ip_count };
      // Turning it on fetches the list on the server; a fetch that
      // failed leaves it on and empty, which the operator must know.
      if (res.data.load_error) {
        showToast(`Blocklist enabled, but the list could not be loaded: ${res.data.load_error}`, 'warning', 8000);
      } else if (res.data.failed_sources) {
        showToast(`Blocklist enabled, but ${failedSourcesText(res.data.failed_sources)}`, 'warning', 8000);
      } else {
        showToast(`Blocklist ${newState ? 'enabled' : 'disabled'}`, 'success');
      }
      await refreshBlocklistStatus();
    }
  }

  function openCustomForm() {
    // One past the highest custom id, so a deleted rule's gap is never
    // offered again as a fresh id that collides with a survivor.
    crId = Math.max(10000, ...customRules.map((r) => r.id + 1));
    crDescription = '';
    crCategory = customCategories[0] ?? '';
    crPattern = '';
    crSeverity = WAF_CUSTOM_RULE_DEFAULT_SEVERITY;
    crError = '';
    showCustomForm = true;
  }

  async function handleCreateCustomRule() {
    if (!crDescription.trim() || !crPattern.trim()) {
      crError = 'Description and pattern are required';
      return;
    }
    if (!Number.isInteger(crId) || crId < 0 || crId > 4_294_967_295) {
      crError = 'Rule ID must be a whole number';
      return;
    }
    if (rules.some((r) => r.id === crId)) {
      crError = `Rule ID ${crId} is a built-in rule; pick another`;
      return;
    }
    if (customRules.some((r) => r.id === crId)) {
      crError = `Rule ID ${crId} is already a custom rule`;
      return;
    }
    if (!Number.isInteger(crSeverity) || crSeverity < WAF_SEVERITY_MIN || crSeverity > WAF_SEVERITY_MAX) {
      crError = `Severity must be a whole number from ${WAF_SEVERITY_MIN} to ${WAF_SEVERITY_MAX}, the built-in scale`;
      return;
    }
    crSubmitting = true;
    crError = '';
    const res = await api.createCustomRule({
      id: crId,
      description: crDescription,
      category: crCategory,
      pattern: crPattern,
      severity: crSeverity,
    });
    crSubmitting = false;
    if (res.error) {
      crError = res.error.message;
    } else {
      showToast('Custom rule created', 'success');
      showCustomForm = false;
      await loadData();
    }
  }

  async function handleDeleteCustomRule() {
    if (!deletingCustomRule) return;
    const res = await api.deleteCustomRule(deletingCustomRule.id);
    if (res.error) {
      showToast(`Rule not deleted: ${res.error.message}`, 'error');
    } else {
      showToast('Custom rule deleted', 'success');
    }
    deletingCustomRule = null;
    await loadData();
  }

  async function reloadBlocklist() {
    blocklistLoading = true;
    const res = await api.reloadBlocklist();
    blocklistLoading = false;
    if (res.data) {
      blocklist = { ...blocklist, ip_count: res.data.ip_count };
      if (res.data.failed_sources) {
        showToast(`Blocklist reloaded, but ${failedSourcesText(res.data.failed_sources)}`, 'warning', 8000);
      } else {
        showToast('Blocklist reloaded', 'success');
      }
    } else if (res.error) {
      showToast(`Blocklist not reloaded: ${res.error.message}`, 'error');
    }
    await refreshBlocklistStatus();
  }

  function severityClass(s: number): string {
    if (s >= 5) return 'severity-critical';
    if (s >= 4) return 'severity-high';
    if (s >= 3) return 'severity-medium';
    return 'severity-low';
  }

  function categoryLabel(cat: string): string {
    const labels: Record<string, string> = {
      sql_injection: 'SQL Injection',
      xss: 'XSS',
      path_traversal: 'Path Traversal',
      command_injection: 'Cmd Injection',
      protocol_violation: 'Protocol Violation',
      SSRF: 'SSRF',
      log_injection: 'Log4Shell/JNDI',
      XXE: 'XXE',
      ip_blocklist: 'IP Blocklist',
      SSTI: 'SSTI',
      prototype_pollution: 'Prototype Pollution',
    };
    return labels[cat] ?? cat;
  }

  function formatTime(ts: string): string {
    try {
      const d = new Date(ts);
      return d.toLocaleString();
    } catch {
      return ts;
    }
  }

  function auditBaseParams(): AuditQuery {
    const params: AuditQuery = { limit: auditLimit };
    if (auditOperator.trim()) params.operator = auditOperator.trim();
    if (auditAction.trim()) params.action = auditAction.trim();
    if (auditFrom) params.from = new Date(auditFrom).toISOString();
    if (auditTo) params.to = new Date(auditTo).toISOString();
    if (auditNode !== undefined) params.node = auditNode;
    return params;
  }

  async function loadAudit() {
    auditLoading = true;
    const res = await api.listAudit(auditBaseParams());
    if (res.error) {
      showToast(res.error.message, 'error');
    } else if (res.data) {
      auditEntries = res.data.entries;
      auditTotal = res.data.total;
    }
    auditLoading = false;
  }

  async function loadAuditOlder() {
    if (auditEntries.length === 0 || auditLoadingMore) return;
    auditLoadingMore = true;
    const params = auditBaseParams();
    params.before_id = auditEntries[auditEntries.length - 1].id;
    const res = await api.listAudit(params);
    if (res.error) {
      showToast(res.error.message, 'error');
    } else if (res.data) {
      auditEntries = [...auditEntries, ...res.data.entries];
      auditTotal = res.data.total;
    }
    auditLoadingMore = false;
  }

  /**
   * A node id as an operator reads it: the roster name when the
   * roster is loaded, the id otherwise, and "This node" for the empty
   * local marker.
   */
  function fleetNodeName(nodeId: string): string {
    // A node's display name is chosen at enrolment and validated only
    // for length and control characters, so a follower can call itself
    // "This node". The local marker therefore has to be something a
    // name cannot forge: the caller renders it as a badge, and this
    // returns the node's own name unchanged.
    return auditNodeNames[nodeId] ?? nodeId;
  }

  /** Whether a chain is this node's own, which no display name can claim. */
  function isLocalChain(nodeId: string): boolean {
    return nodeId === '';
  }

  /** The roster's names, for the Node columns of every fan-in table. */
  async function loadNodeNames() {
    if (!$canReadFleet) return;
    const res = await api.listClusterNodes();
    if (!res.data) return;
    auditNodeNames = Object.fromEntries(
      res.data.map((n) => [n.node_id, n.name]),
    );
    auditNodeIds = ['', ...res.data.map((n) => n.node_id)];
  }

  function openAuditTab() {
    stopBansRefresh();
    activeTab = 'audit';
    // An Operator on a control plane reads this node's chain only.
    if ($canReadFleet && !auditFleetWide) auditNode = '';
    void loadAudit();
    void loadNodeNames();
  }

  async function verifyAuditChain() {
    auditVerifying = true;
    const res = await api.verifyAudit(auditNode);
    if (res.error) {
      showToast(res.error.message, 'error');
    } else if (res.data) {
      auditVerifyResult = res.data;
    }
    auditVerifying = false;
  }
</script>

<div class="security-page">
  <div class="page-header">
    <h1>Security</h1>
    <div class="header-actions">
      <RefreshControl {lastRefresh} onrefresh={() => void loadData()} />
      {#if $canWrite && eventsSource === 'local' && activeTab === 'events' && events.length > 0}
        <button class="btn btn-danger" onclick={() => (showClearConfirm = true)}>Clear Events</button>
      {/if}
    </div>
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  <!-- Stats cards. Local counters: the WAF statistics endpoint has no
       fan-in counterpart, so they describe this node even while the
       table below shows followers. -->
  {#if eventsSource === 'fan-in'}
    <p class="text-muted">Counters below are this node's own.</p>
  {/if}
  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-value">{rulesEnabled}/{stats.rule_count}</div>
      <div class="stat-label">Rules Enabled</div>
    </div>
    <div class="stat-card" title="WAF events in the last hour, {refreshedEvery}">
      <div class="stat-value">{stats.total_1h}</div>
      <div class="stat-label">Events (1h)</div>
    </div>
    <div class="stat-card" title="WAF events in the last 24 hours, {refreshedEvery}">
      <div class="stat-value">{stats.total_24h}</div>
      <div class="stat-label">Events (24h)</div>
    </div>
    <div class="stat-card" title={storedCard.title}>
      <div class="stat-value">{stats.total_events}</div>
      <div class="stat-label">{storedCard.label}</div>
    </div>
    {#each stats.by_category as cat (cat.category)}
      <div class="stat-card">
        <div class="stat-value">{cat.count}</div>
        <div class="stat-label">{categoryLabel(cat.category)}</div>
      </div>
    {/each}
  </div>

  <!-- Tabs -->
  <div class="tabs">
    <button class="tab" class:active={activeTab === 'events'} onclick={() => { stopBansRefresh(); activeTab = 'events'; }}>Events</button>
    <button class="tab" class:active={activeTab === 'rules'} onclick={() => { stopBansRefresh(); activeTab = 'rules'; }}>Rules</button>
    <button class="tab" class:active={activeTab === 'custom'} onclick={() => { stopBansRefresh(); activeTab = 'custom'; }}>
      Custom Rules
      {#if customRules.length > 0}
        <span class="tab-badge-on">{customRules.length}</span>
      {/if}
    </button>
    <button class="tab" class:active={activeTab === 'blocklist'} onclick={() => { stopBansRefresh(); activeTab = 'blocklist'; }}>
      IP Blocklist
      {#if blocklist.enabled}
        <span class="tab-badge-on">ON</span>
      {:else}
        <span class="tab-badge-off">OFF</span>
      {/if}
    </button>
    <button class="tab" class:active={activeTab === 'bans'} onclick={() => { activeTab = 'bans'; startBansRefresh(); }}>
      Bans
      {#if (bansSource === 'fan-in' ? fleetBans.length : bans.length) > 0}
        <span class="tab-badge-on" data-testid="bans-badge">{bansSource === 'fan-in' ? fleetBans.length : bans.length}</span>
      {/if}
    </button>
    <!-- The audit trail is Operator and above (`authorize.rs`); a Viewer was shown a tab answering 403. -->
    {#if $canWriteRole}
      <button class="tab" class:active={activeTab === 'audit'} onclick={openAuditTab}>Audit log</button>
    {/if}
  </div>

  {#if activeTab === 'events'}
    <!-- Filter -->
    <div class="filter-bar">
      <NodeFilter value={filterNode} offerAllFollowers onchange={selectNode} />
      <label for="cat-filter">Filter by category:</label>
      <select id="cat-filter" bind:value={filterCategory} onchange={handleFilterChange}>
        <option value="">All categories</option>
        {#each eventCategories as cat (cat)}
          <option value={cat}>{categoryLabel(cat)}</option>
        {/each}
      </select>
    </div>

    <!-- Events table -->
    {#if loading}
      <p class="loading">Loading WAF events...</p>
    {:else if events.length === 0}
      <div class="empty-state">
        <p>No WAF events recorded.</p>
        <p class="text-muted">Enable WAF on a route to start monitoring for attacks.</p>
      </div>
    {:else}
      <div class="table-wrapper">
        <table>
          <thead>
            <tr>
              {#if eventsSource === 'fan-in'}
                <th>Node</th>
              {/if}
              <th>Time</th>
              <th>Client IP</th>
              <th>Route</th>
              <th>Action</th>
              <th>Rule</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Field</th>
              <th>Matched</th>
              <th>Description</th>
            </tr>
          </thead>
          <tbody>
            <!--
              Keyed by the fan-in row id where there is one. A local
              WAF event has no id, so the index remains the key there;
              that list is replaced wholesale on every load, which is
              the case index keying is safe for.
            -->
            {#each events as event, i (event.id ?? i)}
              <tr>
                {#if eventsSource === 'fan-in'}
                  <td class="mono" title={event.node_id}>{event.node_id ? fleetNodeName(event.node_id) : '-'}</td>
                {/if}
                <td class="mono">{formatTime(event.timestamp)}</td>
                <td class="mono">{event.client_ip || '-'}</td>
                <td class="mono">{event.route_hostname || '-'}</td>
                <td><span class="action-badge" class:action-blocked={event.action === 'blocked'} class:action-detected={event.action === 'detected'}>{event.action || '-'}</span></td>
                <td class="mono">{event.rule_id}</td>
                <td><span class="category-badge">{categoryLabel(event.category)}</span></td>
                <td><span class={severityClass(event.severity)}>{event.severity}/{WAF_SEVERITY_MAX}</span></td>
                <td class="mono">{event.matched_field}</td>
                <td class="mono matched-value" title={event.matched_value}>{event.matched_value}</td>
                <td>{event.description}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {:else if activeTab === 'rules'}
    <!-- Rules table -->
    {#if loading}
      <p class="loading">Loading WAF rules...</p>
    {:else}
      <div class="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Description</th>
              <th>Enabled</th>
            </tr>
          </thead>
          <tbody>
            {#each rules as rule (rule.id)}
              <tr class:disabled-rule={!rule.enabled}>
                <td class="mono">{rule.id}</td>
                <td><span class="category-badge">{categoryLabel(rule.category)}</span></td>
                <td><span class={severityClass(rule.severity)}>{rule.severity}/{WAF_SEVERITY_MAX}</span></td>
                <td>{rule.description}</td>
                <td>
                  <label class="toggle">
                    <input type="checkbox" checked={rule.enabled} disabled={!$canWrite} aria-label="Rule {rule.id} enabled" onchange={(e) => toggleRule(rule.id, !rule.enabled, e.currentTarget)} />
                    <span class="toggle-slider"></span>
                  </label>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {:else if activeTab === 'custom'}
    <div class="custom-header">
      <p class="text-muted">User-defined WAF rules with custom regex patterns.</p>
      {#if $canWrite}
        <button class="btn btn-primary" onclick={openCustomForm}>+ New Rule</button>
      {/if}
    </div>

    {#if customRules.length === 0}
      <div class="empty-state">
        <p>No custom WAF rules defined.</p>
        {#if $canWrite}
          <button class="btn btn-primary" onclick={openCustomForm}>Create your first rule</button>
        {/if}
      </div>
    {:else}
      <div class="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Description</th>
              <th>Pattern</th>
              <th class="col-actions">Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each customRules as rule (rule.id)}
              <tr>
                <td class="mono">{rule.id}</td>
                <td><span class="category-badge">{categoryLabel(rule.category)}</span></td>
                <td><span class={severityClass(rule.severity)}>{rule.severity}/{WAF_SEVERITY_MAX}</span></td>
                <td>{rule.description}</td>
                <td class="mono matched-value" title={rule.pattern}>{rule.pattern}</td>
                <td class="col-actions">
                  <div class="row-actions">
                    {#if $canWrite}
                      <button class="btn-icon btn-icon-danger" onclick={() => (deletingCustomRule = rule)} title="Delete" aria-label="Delete rule {rule.id}">
                        <Icon name="trash" />
                      </button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if deletingCustomRule}
      <ConfirmDialog
        title="Delete Custom WAF Rule"
        message="Delete rule #{deletingCustomRule.id} '{deletingCustomRule.description}'?"
        confirmLabel="Delete"
        onconfirm={handleDeleteCustomRule}
        oncancel={() => (deletingCustomRule = null)}
      />
    {/if}

    {#if showCustomForm}
      <Modal title="New Custom WAF Rule" onrequestclose={() => (showCustomForm = false)}>
        {#if crError}
          <div class="form-error">{crError}</div>
        {/if}

        <div class="form-row">
          <div class="form-group">
            <label for="custom-rule-id">Rule ID</label>
            <input id="custom-rule-id" type="number" bind:value={crId} min="10000" />
          </div>
          <div class="form-group">
            <label for="custom-rule-severity">Severity ({WAF_SEVERITY_MIN}-{WAF_SEVERITY_MAX})</label>
            <input id="custom-rule-severity" type="number" bind:value={crSeverity} min={WAF_SEVERITY_MIN} max={WAF_SEVERITY_MAX} />
          </div>
        </div>

        <div class="form-group">
          <label for="custom-rule-category">Category</label>
          <select id="custom-rule-category" bind:value={crCategory}>
            {#each customCategories as cat (cat)}
              <option value={cat}>{categoryLabel(cat)}</option>
            {/each}
          </select>
        </div>

        <div class="form-group">
          <label for="custom-rule-description">Description <span class="required">*</span></label>
          <input id="custom-rule-description" type="text" bind:value={crDescription} placeholder="Block known exploit pattern" />
        </div>

        <div class="form-group">
          <label for="custom-rule-pattern">Regex Pattern <span class="required">*</span></label>
          <input id="custom-rule-pattern" type="text" bind:value={crPattern} placeholder="(?i)malicious_pattern" />
          <span class="hint">Rust regex syntax. Case-insensitive with (?i) prefix.</span>
        </div>

        <div class="form-actions">
          <button class="btn btn-cancel" onclick={() => (showCustomForm = false)}>Cancel</button>
          <button class="btn btn-primary" onclick={handleCreateCustomRule} disabled={crSubmitting}>
            {crSubmitting ? 'Creating...' : 'Create'}
          </button>
        </div>
      </Modal>
    {/if}

  {:else if activeTab === 'blocklist'}
    <div class="blocklist-section">
      <div class="blocklist-card">
        <div class="blocklist-header">
          <div>
            <h3>IPv4 Blocklist</h3>
            <p class="text-muted">
              Blocks known malicious IP addresses from accessing the proxy.
              {#if blocklist.refresh_interval_s}
                Fetched from {blocklist.sources.length > 1 ? `${blocklist.sources.length} sources` : blocklist.source === blocklist.default_source ? 'the Data-Shield feed' : 'the configured source'}
                every {formatInterval(blocklist.refresh_interval_s)}.
              {/if}
            </p>
          </div>
          <label class="toggle">
            <input type="checkbox" checked={blocklist.enabled} disabled={!$canWrite || blocklistLoading} aria-label="IP blocklist enabled" onchange={(e) => toggleBlocklist(e.currentTarget)} />
            <span class="toggle-slider"></span>
          </label>
        </div>

        <div class="blocklist-stats">
          <div class="blocklist-stat">
            <span class="blocklist-stat-value">{blocklist.ip_count.toLocaleString()}</span>
            <span class="blocklist-stat-label">Blocked IPs</span>
          </div>
          <div class="blocklist-stat">
            <span class="blocklist-stat-value">{blocklist.enabled ? 'Active' : 'Disabled'}</span>
            <span class="blocklist-stat-label">Status</span>
          </div>
          {#if blocklist.excluded_count > 0}
            <div class="blocklist-stat" title="Loopback, unspecified and link-local addresses, and addresses inside the trusted proxies or the PROXY protocol peers, are never blocked: a broken or hostile feed must not cut the node off from what is in front of it">
              <span class="blocklist-stat-value">{blocklist.excluded_count.toLocaleString()}</span>
              <span class="blocklist-stat-label">Listed but never blocked</span>
            </div>
          {/if}
        </div>

        {#each blocklist.sources as source, rank (rank)}
          <div class="blocklist-source">
            <span class="source-label">{blocklist.sources.length > 1 ? `Source ${rank + 1}:` : 'Source:'}</span>
            {#if source.url === null}
              <span class="text-muted">a configured source, shown to operators and administrators</span>
            {:else}
              <a href={source.url} target="_blank" rel="noopener noreferrer" class="mono">{source.url}</a>
              {#if source.url === blocklist.default_source}
                <span class="text-muted">(default)</span>
              {/if}
            {/if}
            {#if blocklist.enabled}
              <span class="text-muted">
                {source.last_refreshed_at
                  ? `${source.ip_count.toLocaleString()} addresses, loaded ${new Date(source.last_refreshed_at).toLocaleString()}`
                  : 'never loaded'}
              </span>
            {/if}
          </div>
          {#if source.last_error}
            <div class="error-banner blocklist-error" role="alert">
              Last fetch failed ({source.last_error.class}): {source.last_error.message}.{source.last_refreshed_at ? ' The list in place stays.' : ''}
            </div>
          {/if}
        {/each}

        {#if blocklist.source_plaintext}
          <div class="error-banner blocklist-error" role="alert">
            {blocklist.sources.length > 1 ? 'A source' : 'The source'} is fetched over plaintext HTTP: anyone on the path can rewrite the list and choose who this node blocks. Use an https URL.
          </div>
        {/if}

        {#if $isSuperAdmin}
          <form class="blocklist-config" onsubmit={(e) => { e.preventDefault(); void saveBlocklistSource(); }}>
            <label class="blocklist-field">
              <span class="source-label">Source URL</span>
              <input
                type="text"
                class="mono"
                bind:value={blocklistSourceDraft}
                placeholder={blocklist.default_source}
                aria-describedby="blocklist-source-hint"
                disabled={blocklistSaving}
              />
            </label>
            <p id="blocklist-source-hint" class="text-muted blocklist-hint">
              An https URL serving one IP address per line, with no user:password@ in it; plain http is accepted
              but lets anyone on the path rewrite the list. Each node fetches the list once per interval, from its own
              network, so every node must reach this URL. No redirect is followed, the answer is capped in size and in
              addresses, and nothing it returns is ever shown. The URL is stored and shown to operators and
              administrators, so it is not a place for a secret. Leave empty for the default feed.
            </p>
            <label class="blocklist-field">
              <span class="source-label">More sources</span>
              <textarea
                class="mono"
                rows="3"
                bind:value={blocklistExtraDraft}
                aria-describedby="blocklist-extra-hint"
                disabled={blocklistSaving}
              ></textarea>
            </label>
            <p id="blocklist-extra-hint" class="text-muted blocklist-hint">
              {blocklistExtraMax === null ? 'One URL per line' : `At most ${blocklistExtraMax}, one URL per line`}, under
              the same rules. An address is blocked as soon as one source lists it, so add only lists you trust.
            </p>
            <label class="blocklist-field">
              <span class="source-label">Refresh interval (seconds)</span>
              <input
                type="number"
                bind:value={blocklistIntervalDraft}
                min={blocklistIntervalSchema?.min}
                max={blocklistIntervalSchema?.max}
                step="1"
                disabled={blocklistSaving}
              />
            </label>
            {#if blocklistIntervalSchema && typeof blocklistIntervalSchema.min === 'number' && typeof blocklistIntervalSchema.max === 'number'}
              <p class="text-muted blocklist-hint">
                From {formatInterval(blocklistIntervalSchema.min)} to {formatInterval(blocklistIntervalSchema.max)}{#if typeof blocklistIntervalSchema.default === 'number'}, {formatInterval(blocklistIntervalSchema.default)} by default{/if}.
              </p>
            {/if}
            <div class="blocklist-actions">
              <button type="submit" class="btn btn-primary" disabled={blocklistSaving || !blocklistDirty}>
                {blocklistSaving ? 'Saving...' : 'Save source'}
              </button>
              <button type="button" class="btn btn-secondary" onclick={resetBlocklistSource} disabled={blocklistSaving}>
                Reset to default
              </button>
            </div>
          </form>
        {/if}

        {#if $canWrite}
          <div class="blocklist-actions">
            <button class="btn btn-secondary" onclick={reloadBlocklist} disabled={blocklistLoading || !blocklist.enabled}>
              {blocklistLoading ? 'Reloading...' : 'Reload Now'}
            </button>
          </div>
        {/if}
      </div>
    </div>
  {:else if activeTab === 'bans'}
    <div class="bans-section">
      <p class="text-muted">
        IPs banned on this node: by a route's rate-limit auto-ban, by the WAF auto-ban
        (repeated blocked requests or a request flood), or manually across the fleet.
        Each ban lasts the duration its source sets. Auto-refreshes every 10 seconds.
      </p>
      {#if bansSource === 'fan-in'}
        <p class="text-muted">
          Each node reports the bans it currently holds. Bans live in memory,
          so a node that restarted reports none until it bans again. A ban is
          lifted from the dashboard of the node that holds it, a follower's
          included.
        </p>
      {/if}
      <div class="filter-bar">
        <NodeFilter value={filterNode} offerAllFollowers onchange={selectNode} />
      </div>

      {#if canBanFleet}
        <form class="fleet-ban-form" onsubmit={(e) => { e.preventDefault(); fleetBanConfirm = true; }}>
          <label for="fleet-ban-ip">Ban across the fleet</label>
          <input id="fleet-ban-ip" type="text" placeholder="192.0.2.10" bind:value={fleetBanIp} />
          <label for="fleet-ban-minutes">for (minutes)</label>
          <input id="fleet-ban-minutes" type="number" min="1" max={FLEET_BAN_MAX_MINUTES} bind:value={fleetBanMinutes} />
          <button class="btn btn-danger btn-sm" type="submit" disabled={fleetBanning || !fleetBanIp.trim() || !(fleetBanMinutes >= 1 && fleetBanMinutes <= FLEET_BAN_MAX_MINUTES)}>
            {fleetBanning ? 'Banning...' : 'Ban on every node'}
          </button>
        </form>
      {/if}

      {#if bansError}
        <div class="error-banner" role="alert">Could not read the bans: {bansError}</div>
      {/if}

      {#if bansSource === 'fan-in'}
        {#if bansLoading && fleetBans.length === 0}
          <p class="loading">Loading the fleet's bans...</p>
        {:else if fleetBans.length === 0 && !bansError}
          <div class="empty-state">
            <p>No node reports a banned IP.</p>
          </div>
        {:else}
          <div class="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Node</th>
                  <th>IP Address</th>
                  <th>Reason</th>
                  <th>Expires In</th>
                  <th>Reported</th>
                </tr>
              </thead>
              <tbody>
                {#each fleetBans as ban (ban.node_id + ban.client_ip)}
                  <tr>
                    <td class="mono" title={ban.node_id}>{fleetNodeName(ban.node_id)}</td>
                    <td class="mono">{ban.client_ip}</td>
                    <td><span class="ban-reason-badge">{banReasonLabel(ban.reason)}</span></td>
                    <td>{formatDuration(ban.remaining_s)}</td>
                    <td class="mono">{formatTime(ban.observed_at)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {:else if bansLoading && bans.length === 0}
        <p class="loading">Loading bans...</p>
      {:else if bans.length === 0 && !bansError}
        <div class="empty-state">
          <p>No IPs currently banned.</p>
        </div>
      {:else}
        <div class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Reason</th>
                <th>Banned</th>
                <th>Expires In</th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {#each bans as ban (ban.ip)}
                <tr>
                  <td class="mono">{ban.ip}</td>
                  <td>
                    <span
                      class="ban-reason-badge"
                      class:ban-reason-rate-limit={ban.reason === 'rate_limit'}
                      class:ban-reason-waf-flood={ban.reason === 'waf_flood'}
                      class:ban-reason-waf-critical={ban.reason === 'waf_critical_rule'}
                      class:ban-reason-manual={ban.reason === 'manual'}
                    >{banReasonLabel(ban.reason)}</span>
                  </td>
                  <td>{formatDuration(ban.banned_seconds_ago)} ago</td>
                  <td>{formatDuration(ban.remaining_seconds)}</td>
                  <td class="col-actions">
                    <div class="row-actions">
                      <!-- Follower-local on the server (`follower_local_request`): a ban is this node's in-memory state. -->
                      {#if $canWriteRole}
                        <button
                          class="btn-icon btn-icon-danger"
                          title="Unban"
                          aria-label="Unban {ban.ip}"
                          onclick={() => (unbanningIp = ban.ip)}
                        ><Icon name="unlock" /></button>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

    {#if fleetBanConfirm}
      <ConfirmDialog
        title="Ban IP Across the Fleet"
        message="Ban {fleetBanIp.trim()} on every active node for {fleetBanMinutes} minute(s)? A node that does not answer now does not receive the ban later, and each node lifts it on its own."
        confirmLabel="Ban"
        onconfirm={handleFleetBan}
        oncancel={() => (fleetBanConfirm = false)}
      />
    {/if}

    {#if unbanningIp}
      <ConfirmDialog
        title="Unban IP"
        message="Remove {unbanningIp} from the ban list? This IP will be able to send requests again immediately."
        confirmLabel="Unban"
        onconfirm={() => { if (unbanningIp) handleUnban(unbanningIp); }}
        oncancel={() => (unbanningIp = null)}
      />
    {/if}
  {:else if activeTab === 'audit'}
    <div class="audit-section">
      <p class="text-muted">
        Tamper-evident record of every operator mutation. Hash-chained, newest first.
      </p>
      {#if $canReadFleet}
        <p class="text-muted">
          This node also holds the rows other nodes fanned in. Each chain is
          verified separately. The hash is unkeyed, so this proves what a node
          sent is internally consistent and nothing about authenticity: the
          authoritative copy is each node's own, anchored by the audit stream
          it ships to a write-once sink.
        </p>
      {/if}

      <div class="audit-filters">
        <input
          type="text"
          class="audit-input"
          placeholder="Operator..."
          bind:value={auditOperator}
          onkeydown={(e) => { if (e.key === 'Enter') loadAudit(); }}
        />
        <input
          type="text"
          class="audit-input"
          placeholder="Action prefix..."
          bind:value={auditAction}
          onkeydown={(e) => { if (e.key === 'Enter') loadAudit(); }}
        />
        <label class="audit-date">
          From
          <input type="datetime-local" class="audit-input" bind:value={auditFrom} onchange={loadAudit} />
        </label>
        <label class="audit-date">
          To
          <input type="datetime-local" class="audit-input" bind:value={auditTo} onchange={loadAudit} />
        </label>
        <select class="audit-select" bind:value={auditLimit} onchange={loadAudit}>
          <option value={100}>100</option>
          <option value={250}>250</option>
          <option value={500}>500</option>
          <option value={1000}>1000</option>
        </select>
        {#if auditFleetWide}
          <select
            class="audit-select"
            aria-label="Filter audit by node"
            value={auditNode ?? ''}
            onchange={(e) => {
              const picked = (e.currentTarget as HTMLSelectElement).value;
              // `''` is a real filter (this node's own rows) and the
              // sentinel below is "no filter", so they cannot share a
              // value.
              auditNode = picked === ALL_AUDIT_CHAINS ? undefined : picked;
              void loadAudit();
            }}
          >
            <option value={ALL_AUDIT_CHAINS}>All nodes</option>
            <option value="">This node (local chain)</option>
            {#each auditNodeIds.filter((n) => n !== '') as id (id)}
              <option value={id}>{fleetNodeName(id)}</option>
            {/each}
          </select>
        {:else if $canReadFleet}
          <span class="text-muted" data-testid="audit-local-only">This node (the fleet's trail is SuperAdmin)</span>
        {/if}
        <button class="btn btn-secondary" onclick={loadAudit}>Apply</button>
        <!--
          The audit log is node-local and `follower_local_request`
          names the `/api/v1/audit` prefix. Verifying the chain reads
          this node's own records and changes nothing, so read-only
          mode has no reason to withhold it.
        -->
        {#if $isSuperAdminRole}
          <button class="btn btn-secondary" onclick={verifyAuditChain} disabled={auditVerifying}>
            {auditVerifying ? 'Verifying...' : 'Verify chain integrity'}
          </button>
        {/if}
      </div>

      {#if auditVerifyResult}
        <!--
          One verdict per chain, never one for the table: an aggregated
          table interleaves N chains, so a single walk would chain one
          node's row to another's and break at the first interleave.
        -->
        {#each auditVerifyResult.nodes as chain (chain.node_id)}
          {#if chain.verified}
            <div class="audit-verify audit-verify-ok" role="status">
              {#if isLocalChain(chain.node_id)}
                <span class="local-chain">this node</span>
              {:else}
                {fleetNodeName(chain.node_id)}
              {/if}: chain verified, {chain.total_rows} rows
            </div>
          {:else}
            <div class="audit-verify audit-verify-broken" role="alert">
              {#if isLocalChain(chain.node_id)}
                <span class="local-chain">this node</span>
              {:else}
                {fleetNodeName(chain.node_id)}
              {/if}: chain BROKEN at row
              {chain.first_break_id}: {chain.first_break_reason}
            </div>
          {/if}
          <!--
            The rows the per-node fan-in cap moved out of a follower's
            chain rather than deleting them: its own verdict, beside the
            chain's, since a broken backup is a different finding.
          -->
          {#if chain.backup}
            {#if chain.backup.verified}
              <div class="audit-verify audit-verify-ok" role="status">
                {fleetNodeName(chain.node_id)}: fan-in backup verified, {chain.backup.total_rows} rows
              </div>
            {:else}
              <div class="audit-verify audit-verify-broken" role="alert">
                {fleetNodeName(chain.node_id)}: fan-in backup BROKEN at row
                {chain.backup.first_break_id}: {chain.backup.first_break_reason}
              </div>
            {/if}
          {/if}
        {/each}
      {/if}

      {#if auditLoading}
        <p class="loading">Loading the audit log...</p>
      {:else if auditEntries.length === 0}
        <div class="empty-state">
          <p>No audit records match the current filters.</p>
        </div>
      {:else}
        <div class="table-wrapper">
          <table>
            <thead>
              <tr>
                {#if $canReadFleet}
                  <th>Node</th>
                {/if}
                <th>Timestamp</th>
                <th>Operator</th>
                <th>Action</th>
                <th>Target</th>
                <th>IP</th>
                <th>Chain</th>
              </tr>
            </thead>
            <tbody>
              {#each auditEntries as record (record.id)}
                <tr>
                  {#if $canReadFleet}
                    <td class="mono">
                      {#if isLocalChain(record.node_id)}
                        <span class="local-chain">this node</span>
                      {:else}
                        {fleetNodeName(record.node_id)}
                      {/if}
                    </td>
                  {/if}
                  <td class="mono">{formatTime(record.timestamp)}</td>
                  <td>
                    {record.operator_username}
                    <span class="role-pill">{record.operator_role}</span>
                  </td>
                  <td class="mono">{record.action}</td>
                  <td class="mono">{record.target_type}:{record.target_id}</td>
                  <td class="mono">{record.ip || '-'}</td>
                  <td>
                    <span class="mono" title={record.chain_hash}>{record.chain_hash.slice(0, 12)}</span>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <div class="audit-footer">
          <span class="text-muted">{auditEntries.length} of {auditTotal} records</span>
          {#if auditEntries.length < auditTotal}
            <button class="btn btn-secondary" onclick={loadAuditOlder} disabled={auditLoadingMore}>
              {auditLoadingMore ? 'Loading...' : 'Load older'}
            </button>
          {/if}
        </div>
      {/if}
    </div>
  {/if}

  {#if showClearConfirm}
    <ConfirmDialog
      title="Clear Events"
      message="This will permanently delete all security events. This action cannot be undone."
      confirmLabel="Clear"
      onconfirm={() => { showClearConfirm = false; handleClear(); }}
      oncancel={() => (showClearConfirm = false)}
    />
  {/if}
</div>

<script lang="ts" module>
  /** How often the page re-reads the WAF counters alone. */
  export const STATS_REFRESH_MS = 30000;

</script>

<style>
  .security-page { max-width: none; }

  .fleet-ban-form {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    margin-bottom: var(--space-4);
  }

  .fleet-ban-form input[type='number'] {
    width: 6rem;
  }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    gap: 1rem;
    margin-bottom: 1.5rem;
  }

  .stat-card {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.5rem;
    padding: 1rem;
    text-align: center;
  }

  .stat-value {
    font-size: 1.75rem;
    font-weight: 700;
    color: var(--color-text-heading);
  }

  .stat-label {
    font-size: 0.75rem;
    color: var(--color-text-muted);
    margin-top: 0.25rem;
  }

  .tabs {
    display: flex;
    gap: 0;
    margin-bottom: 1rem;
    border-bottom: 1px solid var(--color-border);
  }

  .tab {
    padding: 0.5rem 1.25rem;
    border: none;
    background: none;
    color: var(--color-text-muted);
    font-size: 0.875rem;
    font-weight: 500;
    cursor: pointer;
    border-bottom: 2px solid transparent;
    margin-bottom: -1px;
  }

  .tab.active {
    color: var(--color-text-heading);
    border-bottom-color: var(--color-primary, #3b82f6);
  }

  .tab:hover {
    color: var(--color-text);
  }

  .filter-bar {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    margin-bottom: var(--space-4);
    font-size: var(--text-md);
  }

  .filter-bar label {
    color: var(--color-text-muted);
  }

  .filter-bar select {
    padding: var(--space-2) var(--space-3);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .disabled-rule td {
    opacity: 0.5;
  }

  .matched-value {
    max-width: 200px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .category-badge {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: var(--radius-full);
    font-size: var(--text-sm);
    font-weight: 500;
    background: var(--color-orange-subtle);
    color: var(--color-orange-text);
  }

  .action-badge {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
  }
  .action-blocked { background: var(--color-red-subtle); color: var(--color-red-text); }
  .action-detected { background: var(--color-orange-subtle); color: var(--color-orange-text); }

  .ban-reason-badge {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
  }
  .ban-reason-rate-limit { background: var(--color-orange-subtle); color: var(--color-orange-text); }
  .ban-reason-waf-flood { background: var(--color-red-subtle); color: var(--color-red-text); }
  .ban-reason-waf-critical { background: rgba(127, 29, 29, 0.18); color: var(--color-red-text); }
  .ban-reason-manual { background: var(--color-bg-muted, rgba(148, 163, 184, 0.18)); color: var(--color-text); }

  .severity-critical {
    color: var(--color-red);
    font-weight: 600;
  }

  .severity-high {
    color: var(--color-orange, #fb923c);
    font-weight: 500;
  }

  .severity-medium {
    color: var(--color-yellow, #eab308);
  }

  .severity-low {
    color: var(--color-text-muted);
  }

  .toggle {
    position: relative;
    display: inline-block;
    width: 36px;
    min-width: 36px;
    max-width: 36px;
    height: 20px;
    min-height: 20px;
    max-height: 20px;
    cursor: pointer;
    flex-shrink: 0;
  }

  .toggle input {
    opacity: 0;
    width: 0;
    height: 0;
  }

  .toggle-slider {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: var(--color-border);
    border-radius: 20px;
    transition: background 0.2s;
  }

  .toggle-slider::before {
    content: '';
    position: absolute;
    width: 16px;
    height: 16px;
    left: 2px;
    bottom: 2px;
    background: white;
    border-radius: 50%;
    transition: transform 0.2s;
  }

  .toggle input:checked + .toggle-slider {
    background: var(--color-green, #22c55e);
  }

  .toggle input:checked + .toggle-slider::before {
    transform: translateX(16px);
  }

  /* Tab badges */
  .tab-badge-on {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    background: var(--color-green-subtle);
    color: var(--color-green-text);
    margin-left: 0.375rem;
  }

  .tab-badge-off {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    background: var(--color-bg-hover);
    color: var(--color-text);
    margin-left: 0.375rem;
  }

  /* Blocklist */
  .blocklist-section {
    padding-top: var(--space-4);
  }

  .blocklist-card {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    padding: var(--space-6);
    box-shadow: var(--shadow-sm);
    max-width: 600px;
  }

  .blocklist-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--space-4);
    margin-bottom: var(--space-6);
  }

  .blocklist-header h3 {
    margin: 0 0 var(--space-1);
  }

  .blocklist-header p {
    margin: 0;
    font-size: var(--text-base);
    line-height: 1.5;
  }

  .blocklist-stats {
    display: flex;
    gap: var(--space-8);
    margin-bottom: var(--space-5);
    padding: var(--space-4);
    background: var(--color-bg-hover);
    border-radius: var(--radius-lg);
  }

  .blocklist-stat {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .blocklist-stat-value {
    font-size: var(--text-lg);
    font-weight: 700;
    font-family: var(--mono);
    color: var(--color-text-heading);
  }

  .blocklist-stat-label {
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  .blocklist-source {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    margin-bottom: var(--space-5);
    font-size: var(--text-base);
  }

  .source-label {
    color: var(--color-text-muted);
    font-weight: 500;
  }

  .blocklist-actions {
    display: flex;
    gap: var(--space-3);
  }

  .blocklist-error {
    margin-bottom: var(--space-5);
  }

  .blocklist-config {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    margin-bottom: var(--space-5);
    padding-top: var(--space-4);
    border-top: 1px solid var(--color-border);
  }

  .blocklist-field {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .blocklist-field input,
  .blocklist-field textarea {
    width: 100%;
  }

  .blocklist-hint {
    margin: 0;
    font-size: var(--text-sm);
    line-height: 1.5;
  }

  /* Custom rules */
  .custom-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--space-4);
  }

  .custom-header p {
    margin: 0;
  }

  /* Bans */
  .bans-section {
    padding-top: var(--space-4);
  }

  .bans-section > .text-muted {
    margin-bottom: var(--space-4);
  }

  /* Audit log */
  .audit-section {
    padding-top: var(--space-4);
  }

  .audit-section > .text-muted {
    margin-bottom: var(--space-4);
  }

  .audit-filters {
    display: flex;
    align-items: flex-end;
    gap: var(--space-3);
    flex-wrap: wrap;
    margin-bottom: var(--space-4);
  }

  .audit-input,
  .audit-select {
    padding: var(--space-2) var(--space-3);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: var(--text-md);
  }

  .audit-input:focus,
  .audit-select:focus {
    outline: none;
    border-color: var(--color-primary);
    box-shadow: 0 0 0 3px var(--color-primary-subtle);
  }

  .audit-date {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  .role-pill {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    background: var(--color-primary-subtle);
    color: var(--color-primary);
    margin-left: 0.375rem;
    text-transform: uppercase;
  }

  .audit-verify {
    padding: var(--space-3) var(--space-4);
    border-radius: var(--radius-md);
    margin-bottom: var(--space-4);
    font-weight: 600;
    font-size: var(--text-base);
  }

  .audit-verify-ok {
    background: var(--color-green-subtle);
    color: var(--color-green);
  }

  .audit-verify-broken {
    background: var(--color-red-subtle);
    color: var(--color-red);
  }

  /* The local chain is marked by a badge, not by a name: a node's
     display name is chosen at enrolment, so a follower could otherwise
     call itself "This node" and have its rows read as the control
     plane's own. */
  .local-chain {
    display: inline-block;
    padding: 0 0.35rem;
    border-radius: 0.25rem;
    background: var(--color-border);
    color: var(--color-text);
    font-style: italic;
  }

  .audit-footer {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    margin-top: var(--space-4);
  }
</style>
