<script lang="ts">
  import type { RouteFormState } from '../../lib/route-form';
  import {
    ROUTE_DEFAULTS,
    moveCompressionEncoding,
    numberInputText,
    toggleCompressionEncoding,
    validateCompressionSettings,
  } from '../../lib/route-form';
  import { COMPRESSION_ENCODINGS, type CompressionEncodingSpec } from '../../lib/compression.generated';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import FieldHelpButton from '../FieldHelpButton.svelte';
  import HelpModal from '../HelpModal.svelte';
  import ResponseRewriteTab from './ResponseRewriteTab.svelte';
  import {
    validateRegex,
    validateRewriteReplacement,
    validateHeadersMapText,
    validateHttpHeaderNameList,
    validateHttpMethodList,
    validateCorsOriginList,
    validateRoutePath,
  } from '../../lib/validators';
  import Icon from '../Icon.svelte';

  interface Props {
    form: RouteFormState;
    importedFields?: Set<string>;
  }

  let { form = $bindable(), importedFields }: Props = $props();

  // Multi-line placeholders: HTML attributes render escape sequences
  // literally, so the newline must come from a JS string at interpolation
  // time. Hoisted to consts so eslint-svelte's `no-useless-mustaches`
  // does not flag them as trivially replaceable by an attribute string.
  const PROXY_HEADERS_PLACEHOLDER = 'X-Forwarded-For=$remote_addr\nX-Custom=value';
  const RESPONSE_HEADERS_PLACEHOLDER = 'X-Frame-Options=DENY\nCache-Control=no-store';

  let activeHelp = $state<
    | null
    | 'section:request_headers'
    | 'section:response_headers'
    | 'section:cors'
    | 'section:path_rewrite'
    | 'section:body_rewrite'
    | 'section:compression'
    | 'compression_enabled'
    | 'compression_encodings'
    | 'path_rewrite_regex'
  >(null);

  function isModified(field: keyof RouteFormState): boolean {
    const def = ROUTE_DEFAULTS[field];
    const cur = form[field];
    if (Array.isArray(def) && Array.isArray(cur)) {
      return def.length !== cur.length || def.some((v, i) => v !== cur[i]);
    }
    return def !== cur;
  }

  function isImported(field: string): boolean {
    return importedFields?.has(field) ?? false;
  }

  /** The names an operator reads for each encoding token. */
  const ENCODING_LABELS: Record<string, string> = { gzip: 'gzip', br: 'Brotli', zstd: 'Zstandard' };

  // The route's encodings in its order of preference, then the ones it
  // leaves out, so a coding switched back on keeps its row.
  let compressionRows = $derived.by((): CompressionEncodingSpec[] => {
    const listed = form.compression_encodings
      .map((token) => COMPRESSION_ENCODINGS.find((spec) => spec.token === token))
      .filter((spec): spec is CompressionEncodingSpec => spec !== undefined);
    const rest = COMPRESSION_ENCODINGS.filter((spec) => !form.compression_encodings.includes(spec.token));
    return [...listed, ...rest];
  });

  let compressionError = $derived(validateCompressionSettings(form));

  // Setting Access-Control-* in the free-form Response headers block
  // clashes with the dedicated CORS subsection, which already emits
  // those headers when origins are configured. The route's own
  // headers win, so the fixed value replaces the one CORS computes per
  // request. (Resolves UXUI.md finding #24.)
  let corsInResponseHeaders = $derived.by(() => {
    const hasCors = /(^|\n)\s*access-control-/i.test(form.response_headers);
    const corsConfigured = form.cors_allowed_origins.trim().length > 0;
    return hasCors && corsConfigured;
  });

  // Blur-time regex syntax validator. The API still enforces Rust
  // `regex`-crate semantics on save; this catches obvious typos (bad
  // escape, unterminated group) before the tab switch.
  let pathRewriteRegexError = $state<string | null>(null);
  function checkPathRewriteRegex() {
    pathRewriteRegexError = validateRegex(form.path_rewrite_pattern);
  }

  // Blur-time validators for header + CORS fields. The API layer is
  // still authoritative; these catch the obvious mistakes (missing
  // `=`, CR/LF inside a value, lowercase CORS method) before the user
  // hits Save.
  let proxyHeadersError = $state<string | null>(null);
  let respHeadersError = $state<string | null>(null);
  let proxyHeadersRemoveError = $state<string | null>(null);
  let respHeadersRemoveError = $state<string | null>(null);
  let corsOriginsError = $state<string | null>(null);
  let corsMethodsError = $state<string | null>(null);
  let corsMaxAgeError = $state<string | null>(null);
  let stripPathPrefixError = $state<string | null>(null);
  let addPathPrefixError = $state<string | null>(null);
  let pathRewriteReplacementError = $state<string | null>(null);
  function checkProxyHeaders() { proxyHeadersError = validateHeadersMapText(form.proxy_headers); }
  function checkRespHeaders() { respHeadersError = validateHeadersMapText(form.response_headers); }
  function checkProxyHeadersRemove() { proxyHeadersRemoveError = validateHttpHeaderNameList(form.proxy_headers_remove); }
  function checkRespHeadersRemove() { respHeadersRemoveError = validateHttpHeaderNameList(form.response_headers_remove); }
  function checkCorsOrigins() { corsOriginsError = validateCorsOriginList(form.cors_allowed_origins); }
  function checkCorsMethods() { corsMethodsError = validateHttpMethodList(form.cors_allowed_methods); }
  function checkCorsMaxAge() {
    const raw = form.cors_max_age_s.trim();
    if (raw === '') { corsMaxAgeError = null; return; }
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 0 || n > 86_400) {
      corsMaxAgeError = 'must be an integer in 0..86400 (1 day)';
    } else {
      corsMaxAgeError = null;
    }
  }
  function checkStripPathPrefix() { stripPathPrefixError = validateRoutePath(form.strip_path_prefix); }
  function checkAddPathPrefix() { addPathPrefixError = validateRoutePath(form.add_path_prefix); }
  function checkPathRewriteReplacement() {
    pathRewriteReplacementError = validateRewriteReplacement(
      form.path_rewrite_replacement,
      form.path_rewrite_pattern,
    );
  }
</script>

<div class="tab-content">

  <!-- ============ Request headers ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Request headers"
      description="Add or remove headers on requests forwarded to the backend."
      accent="blue"
      onhelp={() => { activeHelp = 'section:request_headers'; }}
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('proxy_headers')}>
        <label for="proxy-headers">Custom proxy headers</label>
        {#if isImported('proxy_headers')}<span class="imported-badge">imported</span>{/if}
        <textarea id="proxy-headers" rows="4" bind:value={form.proxy_headers}
          placeholder={PROXY_HEADERS_PLACEHOLDER} onblur={checkProxyHeaders} oninput={checkProxyHeaders}></textarea>
        {#if proxyHeadersError}<span class="field-error" role="alert">{proxyHeadersError}</span>{/if}
        <span class="hint">Format: <code>key=value</code>, one per line. Nginx: <code>proxy_set_header</code>.</span>
      </div>
      <div class="form-group" class:modified={isModified('proxy_headers_remove')}>
        <label for="proxy-headers-remove">Remove proxy headers</label>
        {#if isImported('proxy_headers_remove')}<span class="imported-badge">imported</span>{/if}
        <input id="proxy-headers-remove" type="text" bind:value={form.proxy_headers_remove} placeholder="X-Powered-By, Server" onblur={checkProxyHeadersRemove} oninput={checkProxyHeadersRemove} />
        {#if proxyHeadersRemoveError}<span class="field-error" role="alert">{proxyHeadersRemoveError}</span>{/if}
        <span class="hint">Comma-separated. Applied before custom headers above.</span>
      </div>
    </div>
  </section>

  <!-- ============ Response headers ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Response headers"
      description="Add or remove headers on responses sent back to the client."
      accent="purple"
      onhelp={() => { activeHelp = 'section:response_headers'; }}
    />
    <div class="subsection-body">
      {#if corsInResponseHeaders}
        <div class="warn-banner" role="note">
          <strong>CORS clash detected.</strong>
          You have CORS origins configured (subsection below) and
          <code>Access-Control-*</code> headers listed here.
          The headers listed here win over the ones CORS computes, so each response carries
          the fixed value from this list instead of the per-request one. Configure CORS below and leave
          <code>Access-Control-*</code> out of this list.
        </div>
      {/if}
      <div class="form-group" class:modified={isModified('response_headers')}>
        <label for="response-headers">Custom response headers</label>
        {#if isImported('response_headers')}<span class="imported-badge">imported</span>{/if}
        <textarea id="response-headers" rows="4" bind:value={form.response_headers}
          placeholder={RESPONSE_HEADERS_PLACEHOLDER} onblur={checkRespHeaders} oninput={checkRespHeaders}></textarea>
        {#if respHeadersError}<span class="field-error" role="alert">{respHeadersError}</span>{/if}
        <span class="hint">
          Format: <code>key=value</code>, one per line. A header listed here wins over the same header from the security preset or CORS. Avoid <code>Access-Control-*</code> here - set them via the CORS subsection below.
        </span>
      </div>
      <div class="form-group" class:modified={isModified('response_headers_remove')}>
        <label for="response-headers-remove">Remove response headers</label>
        {#if isImported('response_headers_remove')}<span class="imported-badge">imported</span>{/if}
        <input id="response-headers-remove" type="text" bind:value={form.response_headers_remove} placeholder="X-Powered-By, Server" onblur={checkRespHeadersRemove} oninput={checkRespHeadersRemove} />
        {#if respHeadersRemoveError}<span class="field-error" role="alert">{respHeadersRemoveError}</span>{/if}
        <span class="hint">Comma-separated. Applied before custom headers above.</span>
      </div>
    </div>
  </section>

  <!-- ============ CORS ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="CORS"
      description="Cross-Origin Resource Sharing. Lorica emits the Access-Control-* headers automatically when origins are listed."
      accent="cyan"
      onhelp={() => { activeHelp = 'section:cors'; }}
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('cors_allowed_origins')}>
        <label for="cors-origins">Allowed origins</label>
        {#if isImported('cors_allowed_origins')}<span class="imported-badge">imported</span>{/if}
        <input id="cors-origins" type="text" bind:value={form.cors_allowed_origins} placeholder="https://example.com, https://app.example.com" onblur={checkCorsOrigins} oninput={checkCorsOrigins} />
        {#if corsOriginsError}<span class="field-error" role="alert">{corsOriginsError}</span>{/if}
        <span class="hint">Comma-separated. Use <code>*</code> for any origin (incompatible with credentials).</span>
      </div>
      <div class="form-row">
        <div class="form-group" class:modified={isModified('cors_allowed_methods')}>
          <label for="cors-methods">Allowed methods</label>
          {#if isImported('cors_allowed_methods')}<span class="imported-badge">imported</span>{/if}
          <input id="cors-methods" type="text" bind:value={form.cors_allowed_methods} placeholder="GET, POST, PUT, DELETE" onblur={checkCorsMethods} oninput={checkCorsMethods} />
          {#if corsMethodsError}<span class="field-error" role="alert">{corsMethodsError}</span>{/if}
        </div>
        <div class="form-group" class:modified={isModified('cors_max_age_s')}>
          <label for="cors-max-age">Max age (s)</label>
          {#if isImported('cors_max_age_s')}<span class="imported-badge">imported</span>{/if}
          <input id="cors-max-age" type="number" min="0" max="86400" bind:value={() => form.cors_max_age_s, (v) => { form.cors_max_age_s = numberInputText(v); }} placeholder="Not sent" onblur={checkCorsMaxAge} oninput={checkCorsMaxAge} />
          {#if corsMaxAgeError}<span class="field-error" role="alert">{corsMaxAgeError}</span>{/if}
          <span class="hint">0 = preflight not cached. Empty = header not sent.</span>
        </div>
      </div>
    </div>
  </section>

  <!-- ============ Path rewrite ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Path rewrite"
      description="Rewrite the request path before forwarding to the backend. Strip / add prefix runs first; regex rewrite runs after."
      accent="orange"
      onhelp={() => { activeHelp = 'section:path_rewrite'; }}
    />
    <div class="subsection-body">
      <div class="form-row">
        <div class="form-group" class:modified={isModified('strip_path_prefix')}>
          <label for="strip-path">Strip path prefix</label>
          {#if isImported('strip_path_prefix')}<span class="imported-badge">imported</span>{/if}
          <input id="strip-path" type="text" bind:value={form.strip_path_prefix} placeholder="/api/v1" onblur={checkStripPathPrefix} oninput={checkStripPathPrefix} />
          {#if stripPathPrefixError}<span class="field-error" role="alert">{stripPathPrefixError}</span>{/if}
          <span class="hint">Removed from the request path before proxying.</span>
        </div>
        <div class="form-group" class:modified={isModified('add_path_prefix')}>
          <label for="add-path">Add path prefix</label>
          {#if isImported('add_path_prefix')}<span class="imported-badge">imported</span>{/if}
          <input id="add-path" type="text" bind:value={form.add_path_prefix} placeholder="/backend" onblur={checkAddPathPrefix} oninput={checkAddPathPrefix} />
          {#if addPathPrefixError}<span class="field-error" role="alert">{addPathPrefixError}</span>{/if}
          <span class="hint">Prepended after stripping.</span>
        </div>
      </div>
      <div class="form-row">
        <div class="form-group" class:modified={isModified('path_rewrite_pattern')}>
          <label for="rewrite-pattern">
            Regex rewrite pattern
            <FieldHelpButton fieldLabel="Regex rewrite pattern" onhelp={() => { activeHelp = 'path_rewrite_regex'; }} />
          </label>
          <input
            id="rewrite-pattern"
            type="text"
            class:invalid={pathRewriteRegexError !== null}
            bind:value={form.path_rewrite_pattern}
            onblur={checkPathRewriteRegex} oninput={checkPathRewriteRegex}
            placeholder="^/api/v1/(.*)"
          />
          <span class="hint">Rust regex syntax. Linear time, ReDoS-safe. Applied after strip/add.</span>
          {#if pathRewriteRegexError}
            <span class="field-error" role="alert">{pathRewriteRegexError}</span>
          {/if}
        </div>
        <div class="form-group" class:modified={isModified('path_rewrite_replacement')}>
          <label for="rewrite-replacement">Regex rewrite replacement</label>
          <input id="rewrite-replacement" type="text" bind:value={form.path_rewrite_replacement} placeholder="/v2/$1" onblur={checkPathRewriteReplacement} oninput={checkPathRewriteReplacement} />
          {#if pathRewriteReplacementError}<span class="field-error" role="alert">{pathRewriteReplacementError}</span>{/if}
          <span class="hint">Use <code>$1</code>, <code>$2</code> ... for capture groups.</span>
        </div>
      </div>
    </div>
  </section>

  <!-- ============ Response body rewrite ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Response body rewrite"
      description="Pattern-based search/replace on the response body (text / JSON / HTML). Cannot be used together with caching."
      accent="pink"
      onhelp={() => { activeHelp = 'section:body_rewrite'; }}
    />
    <div class="subsection-body subsection-body-panel">
      <ResponseRewriteTab bind:form={form} {importedFields} />
    </div>
  </section>

  <!-- ============ Compression ============ -->
  <section class="subsection">
    <SubsectionHeader
      title="Compression"
      description="Encode responses for clients whose Accept-Encoding names one of the route's encodings."
      accent="teal"
      onhelp={() => { activeHelp = 'section:compression'; }}
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('compression_enabled')}>
        <label class="checkbox-item">
          <input type="checkbox" bind:checked={form.compression_enabled} />
          <span>Enable compression</span>
          <FieldHelpButton fieldLabel="Enable compression" onhelp={() => { activeHelp = 'compression_enabled'; }} />
        </label>
        {#if isImported('compression_enabled')}<span class="imported-badge">imported</span>{/if}
      </div>
      {#if form.compression_enabled}
        <div
          class="form-group"
          class:modified={isModified('compression_encodings') || isModified('compression_gzip_level') || isModified('compression_brotli_level') || isModified('compression_zstd_level')}
        >
          <span class="field-label">
            Encodings, most preferred first
            <FieldHelpButton fieldLabel="Encodings" onhelp={() => { activeHelp = 'compression_encodings'; }} />
          </span>
          {#if isImported('compression_encodings') || isImported('compression_gzip_level')}<span class="imported-badge">imported</span>{/if}
          <ol id="compression-encodings" class="compression-encodings" data-testid="compression-encodings">
            {#each compressionRows as spec (spec.token)}
              {@const position = form.compression_encodings.indexOf(spec.token)}
              {@const listed = position >= 0}
              <li class="compression-encoding" data-token={spec.token}>
                <label class="checkbox-item">
                  <input
                    type="checkbox"
                    checked={listed}
                    aria-label={`Use ${ENCODING_LABELS[spec.token] ?? spec.token}`}
                    onchange={(e) => {
                      form.compression_encodings = toggleCompressionEncoding(
                        form.compression_encodings,
                        spec.token,
                        e.currentTarget.checked,
                      );
                    }}
                  />
                  <span>{ENCODING_LABELS[spec.token] ?? spec.token} (<code>{spec.token}</code>)</span>
                </label>
                <label class="compression-level">
                  <span>Level</span>
                  <input
                    type="number"
                    min={spec.minLevel}
                    max={spec.maxLevel}
                    step="1"
                    aria-label={`${ENCODING_LABELS[spec.token] ?? spec.token} level`}
                    bind:value={form[spec.levelField]}
                  />
                  <span class="hint">{spec.minLevel} to {spec.maxLevel}</span>
                </label>
                <button
                  type="button"
                  class="btn-icon btn-icon-sm"
                  title="Move up"
                  aria-label={`Prefer ${ENCODING_LABELS[spec.token] ?? spec.token} more`}
                  disabled={!listed || position === 0}
                  onclick={() => { form.compression_encodings = moveCompressionEncoding(form.compression_encodings, spec.token, -1); }}
                ><Icon name="chevron-up" size={14} /></button>
                <button
                  type="button"
                  class="btn-icon btn-icon-sm"
                  title="Move down"
                  aria-label={`Prefer ${ENCODING_LABELS[spec.token] ?? spec.token} less`}
                  disabled={!listed || position === form.compression_encodings.length - 1}
                  onclick={() => { form.compression_encodings = moveCompressionEncoding(form.compression_encodings, spec.token, 1); }}
                ><Icon name="chevron-down" size={14} /></button>
              </li>
            {/each}
          </ol>
          {#if compressionError}
            <span class="field-error" role="alert">{compressionError}</span>
          {/if}
          <span class="hint">
            A response is encoded with the first of these the client accepts, whatever order the
            client lists them in. Higher levels give smaller responses for more CPU.
          </span>
        </div>
      {/if}
    </div>
  </section>
</div>

{#if activeHelp === 'section:request_headers'}
  <HelpModal title="Request headers" onclose={() => { activeHelp = null; }}>
    <p>
      Shapes the request Lorica sends to the backend. Use this to inject
      tracing metadata, strip leaked infrastructure headers, or set
      routing decorators the backend reads.
    </p>
    <p>
      Lorica already adds <code>X-Forwarded-For</code>,
      <code>X-Forwarded-Proto</code>, <code>X-Forwarded-Host</code>, and
      <code>X-Request-Id</code> by default - no need to set them here.
    </p>
    <p>
      Remove runs before Add, so if both remove and add the same header
      name, the end state is the value from Add.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:response_headers'}
  <HelpModal title="Response headers" onclose={() => { activeHelp = null; }}>
    <p>
      Shapes the response Lorica sends back to the client. Typical use:
      security headers (HSTS, CSP, X-Frame-Options), cache directives,
      branding.
    </p>
    <p>
      Security-header presets (HSTS, CSP, X-Frame-Options, etc.) are
      better configured under <strong>Security &gt; Security headers
      preset</strong> which ships curated defaults.
    </p>
    <p>
      Lorica writes the response headers in layers, in this order: the
      security-header preset, then the CORS subsection, then the headers
      listed here, then the <code>X-RateLimit-*</code> headers of a
      rate-limited route. A later layer replaces a header of the same
      name (in any case) set by an earlier one, so a header listed here
      wins over the preset and CORS, and the rate-limit headers win over
      it.
    </p>
    <p>
      Do NOT set <code>Access-Control-*</code> headers here - the CORS
      subsection below computes them per request, and a fixed value
      listed here would replace that answer on every response.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:cors'}
  <HelpModal title="CORS" onclose={() => { activeHelp = null; }}>
    <p>
      When at least one origin is listed, Lorica adds the
      <code>Access-Control-*</code> headers below to every response of
      the route, preflight <code>OPTIONS</code> answers included. The
      preflight itself still reaches the backend, which answers it.
    </p>
    <p>Emitted on the response:</p>
    <ul>
      <li><code>Access-Control-Allow-Origin</code> - the client's
        <code>Origin</code>, echoed when it is one of the listed origins,
        with <code>Vary: Origin</code> so a shared cache keeps one answer
        per origin. An origin that is not listed gets no
        <code>Access-Control-Allow-Origin</code>, and the browser refuses
        the response. With <code>*</code> listed, every response carries
        <code>*</code>.</li>
      <li><code>Access-Control-Allow-Methods</code> - the list you
        configure.</li>
      <li><code>Access-Control-Max-Age</code> - how long the client caches
        the preflight. 0 = not cached; empty = the header is not sent.</li>
    </ul>
    <p>
      Lorica never sends <code>Access-Control-Allow-Credentials</code>. A
      backend that needs credentialed requests sends it itself, and
      browsers refuse it next to <code>*</code>.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:path_rewrite'}
  <HelpModal title="Path rewrite" onclose={() => { activeHelp = null; }}>
    <p>
      Rewrites the URL path before Lorica hands the request to the
      backend. Three-stage pipeline applied in this order:
    </p>
    <ol>
      <li><strong>Strip path prefix</strong> - removes the prefix from
        the incoming path.</li>
      <li><strong>Add path prefix</strong> - prepends the new prefix.</li>
      <li><strong>Regex rewrite</strong> - pattern match + substitution
        with capture groups.</li>
    </ol>
    <p>Typical use cases:</p>
    <ul>
      <li>Serving <code>/api/v1/users</code> externally while the
        backend exposes <code>/users</code> (strip
        <code>/api/v1</code>).</li>
      <li>Mounting a legacy backend under a new namespace (add
        <code>/v2</code>).</li>
      <li>Version rewriting: <code>^/api/v1/(.*)</code> -&gt;
        <code>/v2/$1</code>.</li>
    </ul>
  </HelpModal>
{:else if activeHelp === 'section:body_rewrite'}
  <HelpModal title="Response body rewrite" onclose={() => { activeHelp = null; }}>
    <p>
      Pattern-based find / replace on the bytes of the response body.
      Useful for cosmetic fixes (rewriting internal hostnames in HTML),
      URL migrations, or injecting snippets.
    </p>
    <p>Per rule you configure:</p>
    <ul>
      <li><strong>Pattern</strong> + <strong>Replacement</strong>.</li>
      <li><strong>is_regex</strong>: plain-text find/replace by default,
        or Rust regex when ticked.</li>
      <li><strong>max_replacements</strong>: cap per response (empty =
        unlimited). Protects against runaway matches on large pages.</li>
    </ul>
    <p>
      Globally you control <code>max_body_bytes</code> (responses bigger
      than this pass through unmodified) and
      <code>content_type_prefixes</code> (which MIME types to touch -
      default <code>text/</code> + <code>application/json</code>).
    </p>
    <p>
      <strong>Mutually exclusive with caching</strong>. If a rule exists
      AND the route has cache enabled, Lorica silently skips the rewrite
      to avoid serving stale rewritten bytes after a rule edit. The Cache
      tab warns when both are on.
    </p>
  </HelpModal>
{:else if activeHelp === 'section:compression'}
  <HelpModal title="Compression" onclose={() => { activeHelp = null; }}>
    <p>
      Lorica compresses with the first of the route's encodings that the
      client accepts in its <code>Accept-Encoding</code> header, at that
      encoding's level, and adds <code>Vary: Accept-Encoding</code>.
      Applies to <code>200</code>, <code>403</code> and <code>404</code>
      responses of a textual type: <code>text/*</code>, JSON, JavaScript,
      XML, SVG and other <code>+json</code> / <code>+xml</code> types,
      WebAssembly and uncompressed fonts.
    </p>
    <p>
      Images, video, archives, binary downloads and partial
      (<code>206</code>) responses pass through unchanged, as do event
      streams and gRPC, and any body the backend already encoded.
    </p>
    <p>
      A response streamed without <code>Content-Length</code> is compressed
      one chunk at a time, so a long poll or a log tail reaches the client
      as it is written. On a route with a <code>Response body rewrite</code>,
      a response the rewrite edits is compressed after it. With the cache
      on, the compressed and plain variants of a URL are cached apart.
    </p>
    <p>
      A route with both a response body rewrite and the cache on skips the
      rewrite, and the responses the rewrite would have edited also go out
      uncompressed.
    </p>
  </HelpModal>
{:else if activeHelp === 'compression_enabled'}
  <HelpModal title="Enable compression" onclose={() => { activeHelp = null; }}>
    <p>
      Turn on to let Lorica compress eligible responses before sending
      them to the client. Off by default.
    </p>
    <p>
      Off is the safer choice for backends that already do their own
      compression (double-compressing is a waste of CPU and can trip up
      strict clients). On is the ergonomic choice for plain HTTP
      backends that serve large text responses.
    </p>
  </HelpModal>
{:else if activeHelp === 'compression_encodings'}
  <HelpModal title="Encodings and levels" onclose={() => { activeHelp = null; }}>
    <p>
      The route answers with the first encoding of the list that the
      client accepts with a quality above zero. A browser sending
      <code>gzip, deflate, br, zstd</code> accepts all three, so the
      order here decides; a client sending <code>gzip;q=0</code> never
      gets gzip. A client that accepts none of them gets the response
      uncompressed.
    </p>
    <p>
      Each encoding has its own scale: gzip and zstd levels and Brotli
      quality do not cost the same at the same number. Higher means
      smaller responses for more CPU per response. The default is 6 for
      all three, what Lorica used before levels were a setting.
    </p>
  </HelpModal>
{:else if activeHelp === 'path_rewrite_regex'}
  <HelpModal title="Regex rewrite" onclose={() => { activeHelp = null; }}>
    <p>
      Rust-flavour regex (<a href="https://docs.rs/regex">docs.rs/regex</a>)
      applied to the path AFTER <code>Strip path prefix</code> and
      <code>Add path prefix</code>.
    </p>
    <p><strong>Examples:</strong></p>
    <ul>
      <li>
        Pattern <code>^/api/v1/(.*)</code>, replacement <code>/v2/$1</code>
        <br>&rarr; <code>/api/v1/users</code> becomes <code>/v2/users</code>.
      </li>
      <li>
        Pattern <code>^/legacy/(.*)</code>, replacement <code>/$1</code>
        <br>&rarr; drops the <code>/legacy</code> prefix.
      </li>
    </ul>
    <p>
      The Rust regex engine is linear-time and ReDoS-safe - catastrophic
      backtracking cannot happen here. Invalid patterns are rejected at
      save time with a clear error message.
    </p>
  </HelpModal>
{/if}

<style>
  .tab-content { display: flex; flex-direction: column; gap: 1.25rem; }

  .subsection {
    display: flex;
    flex-direction: column;
    border-radius: 0.5rem;
    overflow: hidden;
  }

  .subsection-body {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-top: none;
    border-radius: 0 0 0.5rem 0.5rem;
    padding: 1rem 1rem 0.5rem;
  }

  /* Wraps an embedded tab component (ResponseRewriteTab etc.). The
     child paints its own content but has no outer padding, so we
     add comfortable breathing room around it. */
  .subsection-body-panel {
    padding: 0.75rem 0.875rem 1rem;
  }

  .warn-banner {
    margin-bottom: 1rem;
    padding: 0.5rem 0.75rem;
    background: rgba(245, 158, 11, 0.08);
    border-left: 3px solid var(--color-orange, #f59e0b);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    color: var(--color-text);
    line-height: 1.45;
  }
  .warn-banner strong { color: var(--color-text-heading); }
  .warn-banner code { background: rgba(0,0,0,0.08); padding: 0 0.25rem; border-radius: 2px; }

  .form-group { margin-bottom: 1rem; }
  .form-group:last-child { margin-bottom: 0.5rem; }
  .form-group.modified { border-left: 3px solid var(--color-primary); padding-left: 0.75rem; }

  .form-group label {
    display: block;
    font-size: 0.8125rem;
    font-weight: 500;
    color: var(--color-text-muted);
    margin-bottom: 0.375rem;
  }

  .form-group input[type="text"],
  .form-group input[type="number"] {
    width: 100%;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: 0.875rem;
  }

  .form-group input:focus { outline: none; border-color: var(--color-primary); }

  .form-group input.invalid {
    border-color: var(--color-red, #ef4444);
    background: rgba(239, 68, 68, 0.05);
  }

  .field-error {
    display: block;
    margin-top: 0.25rem;
    font-size: 0.6875rem;
    color: var(--color-red, #ef4444);
  }

  .form-group textarea {
    width: 100%;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: 0.8125rem;
    font-family: var(--font-mono, ui-monospace, monospace);
    resize: vertical;
  }

  .form-group textarea:focus { outline: none; border-color: var(--color-primary); }

  .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }

  .checkbox-item {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.8125rem;
    cursor: pointer;
  }

  .checkbox-item input[type="checkbox"] { accent-color: var(--color-primary); }

  .hint { display: block; font-weight: 400; color: var(--color-text-muted); font-size: 0.75rem; margin-top: 0.25rem; }

  .imported-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: 9999px;
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    background: rgba(59, 130, 246, 0.15);
    color: var(--color-primary-text);
    margin-left: 0.375rem;
    vertical-align: middle;
  }
  .field-label {
    display: flex;
    align-items: center;
    gap: 0.375rem;
    font-size: 0.8125rem;
    font-weight: 500;
    color: var(--color-text-muted);
    margin-bottom: 0.375rem;
  }

  .compression-encodings {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
  }

  .compression-encoding {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem 0.75rem;
  }

  .compression-encoding .checkbox-item { min-width: 11rem; margin-bottom: 0; }

  .form-group .compression-level {
    display: flex;
    align-items: center;
    gap: 0.375rem;
    margin-bottom: 0;
  }

  .form-group .compression-level input[type="number"] { width: 4.5rem; }

  .compression-level .hint { margin-top: 0; }
</style>
