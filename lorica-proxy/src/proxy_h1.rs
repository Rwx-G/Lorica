// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use futures::future::OptionFuture;
use futures::StreamExt;

use super::*;
use crate::proxy_cache::{range_filter::RangeBodyFilter, ServeFromCache};
use crate::proxy_common::*;
use crate::read_ahead::ReadAhead;
use lorica_cache::CachePhase;
use lorica_core::protocols::http::custom::CUSTOM_MESSAGE_QUEUE_SIZE;

impl<SV, C> HttpProxy<SV, C>
where
    C: custom::Connector,
{
    pub(crate) async fn proxy_1to1(
        &self,
        session: &mut Session,
        client_session: &mut HttpSessionV1,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, bool, Option<Box<Error>>)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        client_session.read_timeout = peer.options.read_timeout;
        client_session.write_timeout = peer.options.write_timeout;

        // phase 2 send to upstream

        let mut req = session.req_header().clone();
        req.set_version(Version::HTTP_11);

        // H2 is required to set :authority, but not necessarily Host; most H1 servers expect a
        // Host header, so convert it when sending to H1.
        if session.req_header().version == Version::HTTP_2
            && session.get_header(header::HOST).is_none()
        {
            let host = req.uri.authority().map_or("", |a| a.as_str()).to_owned();
            req.insert_header(header::HOST, host).unwrap();
        }

        if let Err(e) = sanitize_h1_upstream_request(
            &mut req,
            peer.options.http_upstream_request_policy,
            session.req_header().version == Version::HTTP_11,
        ) {
            return (false, true, Some(e.into_down()));
        }

        if session.cache.enabled() {
            lorica_cache::filters::upstream::request_filter(
                &mut req,
                session.cache.maybe_cache_meta(),
            );
            session.mark_upstream_headers_mutated_for_cache();
        }

        match self
            .inner
            .upstream_request_filter(session, &mut req, ctx)
            .await
        {
            Ok(_) => { /* continue */ }
            Err(e) => {
                return (false, true, Some(e));
            }
        }

        if let Err(e) = finalize_h1_upstream_request_framing(&mut req, !session.is_body_empty()) {
            return (false, true, Some(e));
        }

        session.upstream_h1_upgrade_status_mismatch = session.downstream_session.is_upgrade_req()
            != req.headers.get(header::UPGRADE).is_some();

        session.upstream_compression.request_filter(&req);

        debug!("Sending header to upstream {:?}", req);

        match client_session.write_request_header(Box::new(req)).await {
            Ok(_) => { /* Continue */ }
            Err(e) => {
                return (false, false, Some(e.into_up()));
            }
        }

        let mut downstream_custom_message_writer = session
            .downstream_session
            .as_custom_mut()
            .and_then(|c| c.take_custom_message_writer());

        let (tx_upstream, rx_upstream) = mpsc::channel::<HttpTask>(TASK_BUFFER_SIZE);
        let (tx_downstream, rx_downstream) = mpsc::channel::<HttpTask>(TASK_BUFFER_SIZE);

        session.as_mut().enable_retry_buffering();

        // start bi-directional streaming
        let ret = tokio::try_join!(
            self.proxy_handle_downstream(
                session,
                tx_downstream,
                rx_upstream,
                ctx,
                &mut downstream_custom_message_writer
            ),
            self.proxy_handle_upstream(client_session, tx_upstream, rx_downstream),
        );

        if let Some(custom_session) = session.downstream_session.as_custom_mut() {
            if let Some(downstream_custom_message_writer) = downstream_custom_message_writer {
                match custom_session.restore_custom_message_writer(downstream_custom_message_writer)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, false, Some(e));
                    }
                }
            }
        }

        match ret {
            Ok((downstream_can_reuse, upstream_can_reuse)) => {
                (downstream_can_reuse, upstream_can_reuse, None)
            }
            Err(e) => (false, false, Some(e)),
        }
    }

    pub(crate) async fn proxy_to_h1_upstream(
        &self,
        session: &mut Session,
        client_session: &mut HttpSessionV1,
        reused: bool,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, bool, Option<Box<Error>>)
    // (reuse_server, reuse_client, error)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let raw = client_session.id();

        let initial_write_pending = client_session.stream().get_write_pending_time();

        if let Err(e) = self
            .inner
            .connected_to_upstream(
                session,
                reused,
                peer,
                raw,
                Some(client_session.digest()),
                ctx,
            )
            .await
        {
            return (false, false, Some(e));
        }

        let (server_session_reuse, client_session_reuse, error) =
            self.proxy_1to1(session, client_session, peer, ctx).await;

        // Record upstream response body bytes received (payload only) for logging consumers.
        let upstream_bytes_total = client_session.body_bytes_received();
        session.set_upstream_body_bytes_received(upstream_bytes_total);

        // Record upstream write pending time for this session only (delta from baseline).
        let current_write_pending = client_session.stream().get_write_pending_time();
        let upstream_write_pending = current_write_pending.saturating_sub(initial_write_pending);
        session.set_upstream_write_pending_time(upstream_write_pending);

        (server_session_reuse, client_session_reuse, error)
    }

    async fn proxy_handle_upstream(
        &self,
        client_session: &mut HttpSessionV1,
        tx: mpsc::Sender<HttpTask>,
        mut rx: mpsc::Receiver<HttpTask>,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut request_done = false;
        let mut response_done = false;
        let mut upstream_can_reuse = true;
        let mut send_error: Option<Box<Error>> = None;
        let mut upgraded = false;

        /* duplex mode, wait for either to complete */
        while !request_done || !response_done {
            tokio::select! {
                res = client_session.read_response_task(), if !response_done => {
                    match res {
                        Ok(task) => {
                            response_done = task.is_end();
                            if !upgraded && client_session.was_upgraded() {
                                // upgrade can only happen once
                                upgraded = true;
                                if send_error.is_none() {
                                    // continue receiving from downstream after body mode change
                                    request_done = false;
                                }
                            }
                            let sent = tx.send(task).await;
                            // If the request is upgraded, the downstream pipe can early exit
                            // when the downstream connection is closed.
                            // In that case, this function should ignore that the pipe is closed.
                            // So that this function could read the rest events from rx including
                            // the closure, then exit.
                            if sent.is_err() && !client_session.was_upgraded() {
                                // Lorica: not an error. A downstream half that failed ends
                                // `try_join!` before this half runs again, so the receiver is
                                // gone because the client has its whole answer: a HEAD or a 304
                                // whose body the backend is still sending. Upstream Pingora
                                // fails the request here, which counts against the backend.
                                debug!("downstream finished before the upstream response");
                                return Ok(false);
                            }
                        },
                        Err(e) => {
                            // Push the error to downstream and then quit
                            // Don't care if send fails: downstream already gone
                            // An earlier upload failure keeps its type and retry decision, but
                            // the read error is kept as context: it is why the response was cut
                            // short.
                            let e = e.into_up();
                            let e = match send_error {
                                Some(send_error) => send_error
                                    .more_context(format!("then reading the response failed: {e}")),
                                None => e,
                            };
                            let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                            // A response read error means the HTTP/1 message
                            // boundary was never established, so the connection
                            // cannot be reused (upstream 1ed40d42).
                            return Ok(false)
                        }
                    }
                },

                // Lorica: the same as the failed send above, for a backend that has nothing more
                // to say for now, as the HTTP/2 half does.
                _ = tx.closed(), if !response_done && !client_session.was_upgraded() => {
                    debug!("downstream finished before the upstream response");
                    return Ok(false);
                },

                body = rx.recv(), if !request_done => {
                    // Only the end of the upgraded body (`UpgradedBody`), the downstream going
                    // away (a dropped sender) or an unexpected task ends the request direction
                    // of an upgraded connection. A plain `Body` task is the request's own
                    // (pre-upgrade) body. For an empty request (a websocket GET) the downstream
                    // queues its end before this loop starts, so the 101 can be read first. The
                    // same holds for a body that is still being sent when the 101 arrives. That
                    // end must not be taken for the end of the upgraded stream, or the
                    // connection closes right after the 101.
                    let pre_upgrade_end = matches!(body, Some(HttpTask::Body(_, true)));
                    match send_body_to1(client_session, body).await {
                        Ok(send_done) => {
                            request_done = send_done;
                            // An upgraded request is terminated when either side is done
                            if request_done && client_session.was_upgraded() {
                                if pre_upgrade_end {
                                    // continue receiving the upgraded body, as when this end
                                    // is handled before the 101
                                    request_done = false;
                                } else {
                                    response_done = true;
                                }
                            }
                        },
                        Err(e) => {
                           warn!("send error, draining read buf: {e}");
                           request_done = true;

                           // Built-in HTTP downstream sessions are expected to reject
                           // incomplete bodies before reaching this state. A downstream
                           // session that does not report such an error or an upstream request
                           // mutation that creates inconsistent framing can still reach it.
                           // A complete response can be forwarded, but the partially written
                           // HTTP/1 request makes this connection unsafe to reuse.
                           upstream_can_reuse = false;
                           send_error = Some(e);
                           continue
                        }
                    }
                },

                else => {
                    // this shouldn't be reached as the while loop would already exit
                    break;
                }
            }
        }

        Ok(upstream_can_reuse)
    }

    // todo use this function to replace bidirection_1to2()
    // returns whether this server (downstream) session can be reused
    pub(crate) async fn proxy_handle_downstream(
        &self,
        session: &mut Session,
        tx: mpsc::Sender<HttpTask>,
        mut rx: mpsc::Receiver<HttpTask>,
        ctx: &mut SV::CTX,
        downstream_custom_message_writer: &mut Option<Box<dyn CustomMessageWrite>>,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // setup custom message forwarding, if downstream supports it
        let (
            mut downstream_custom_read,
            mut downstream_custom_write,
            downstream_custom_message_custom_forwarding,
            mut downstream_custom_message_inject_rx,
            mut downstream_custom_message_reader,
        ) = if downstream_custom_message_writer.is_some() {
            let reader = session.downstream_custom_message()?;
            let (inject_tx, inject_rx) = mpsc::channel::<Bytes>(CUSTOM_MESSAGE_QUEUE_SIZE);
            (true, true, Some(inject_tx), Some(inject_rx), reader)
        } else {
            (false, false, None, None, None)
        };

        if let Some(custom_forwarding) = downstream_custom_message_custom_forwarding {
            self.inner
                .custom_forwarding(session, ctx, None, custom_forwarding)
                .await?;
        }

        let mut downstream_state = DownstreamStateMachine::new(session.as_mut().is_body_done());

        let buffer = session.as_ref().get_retry_buffer();

        // retry, send buffer if it exists or body empty.
        // Lorica: also when a request filter already read the whole body
        // before the upstream leg, so request_body_filter still gets the
        // end-of-body call through which it hands that body over.
        if buffer.is_some() || session.as_mut().is_body_empty() || downstream_state.is_done() {
            let send_permit = tx
                .reserve()
                .await
                .or_err(InternalError, "reserving body pipe")?;
            self.send_body_to_pipe(
                session,
                buffer,
                downstream_state.is_done(),
                send_permit,
                ctx,
            )
            .await?;
        }

        let mut response_state = ResponseStateMachine::new();

        // these two below can be wrapped into an internal ctx
        // use cache when upstream revalidates (or TODO: error)
        let mut serve_from_cache = proxy_cache::ServeFromCache::new();
        let mut range_body_filter = proxy_cache::range_filter::RangeBodyFilter::new();
        let mut read_ahead = ReadAhead::default();

        /* duplex mode without caching
         * Read body from downstream while reading response from upstream
         * If response is done, only read body from downstream
         * If request is done, read response from upstream while idling downstream (to close quickly)
         * If both are done, quit the loop
         *
         * With caching + but without partial read support
         * Similar to above, cache admission write happen when the data is write to downstream
         *
         * With caching + partial read support
         * A. Read upstream response and write to cache
         * B. Read data from cache and send to downstream
         * If B fails (usually downstream close), continue A.
         * If A fails, exit with error.
         * If both are done, quit the loop
         * Usually there is no request body to read for cacheable request
         */
        while !downstream_state.is_done()
            || !response_state.is_done()
            || downstream_custom_read && !downstream_state.is_errored()
            || downstream_custom_write
        {
            // reserve tx capacity ahead to avoid deadlock, see below

            let send_permit = tx
                .try_reserve()
                .or_err(InternalError, "try_reserve() body pipe for upstream");

            // Use optional futures to allow using optional channels in select branches
            let custom_inject_rx_recv: OptionFuture<_> = downstream_custom_message_inject_rx
                .as_mut()
                .map(|rx| rx.recv())
                .into();
            let custom_reader_next: OptionFuture<_> = downstream_custom_message_reader
                .as_mut()
                .map(|reader| reader.next())
                .into();

            // partial read support, this check will also be false if cache is disabled.
            let support_cache_partial_read =
                session.cache.support_streaming_partial_write() == Some(true);
            let upgraded = session.was_upgraded();

            tokio::select! {
                // only try to send to pipe if there is capacity to avoid deadlock
                // Otherwise deadlock could happen if both upstream and downstream are blocked
                // on sending to their corresponding pipes which are both full.
                body = session.downstream_session.read_body_or_idle(downstream_state.is_done()),
                    if downstream_state.can_poll() && send_permit.is_ok() => {

                    debug!("downstream event");
                    let body = match body {
                        Ok(b) => b,
                        Err(e) => {
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            if wait_for_cache_fill {
                                // ignore downstream error so that upstream can continue to write cache
                                downstream_state.to_errored();
                                warn!(
                                    "Downstream Error ignored during caching: {}, {}",
                                    e,
                                    self.inner.request_summary(session, ctx)
                                );
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                           } else {
                                return Err(e.into_down());
                           }
                        }
                    };
                    // If the request is websocket, `None` body means the request is closed.
                    // Set the response to be done as well so that the request completes normally.
                    if body.is_none() && session.was_upgraded() {
                        response_state.maybe_set_upstream_done(true);
                    }
                    // TODO: consider just drain this if serve_from_cache is set
                    let is_body_done = session.is_body_done();
                    let request_done = self.send_body_to_pipe(
                        session,
                        body,
                        is_body_done,
                        send_permit.unwrap(), // safe because we checked is_ok()
                        ctx,
                    )
                    .await?;
                    downstream_state.maybe_finished(request_done);
                },

                _ = tx.reserve(), if downstream_state.is_reading() && send_permit.is_err() => {
                    // If tx is closed, the upstream has already finished its job.
                    downstream_state.maybe_finished(tx.is_closed());
                    debug!("waiting for permit {send_permit:?}, upstream closed {}", tx.is_closed());
                    /* No permit, wait on more capacity to avoid starving.
                     * Otherwise this select only blocks on rx, which might send no data
                     * before the entire body is uploaded.
                     * once more capacity arrives we just loop back
                     */
                },

                task = read_ahead.next(&mut rx), if !response_state.upstream_done() => {
                    debug!("upstream event: {:?}", task);
                    if let Some(t) = task {
                        if serve_from_cache.should_discard_upstream() {
                            // just drain, do we need to do anything else?
                           continue;
                        }
                        // pull as many tasks as we can
                        let mut tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
                        tasks.push(t);
                        // tokio::task::unconstrained because now_or_never may yield None when the future is ready
                        while let Some(maybe_task) = tokio::task::unconstrained(read_ahead.next(&mut rx)).now_or_never() {
                            debug!("upstream event now: {:?}", maybe_task);
                            if let Some(t) = maybe_task {
                                tasks.push(t);
                            } else {
                                break; // upstream closed
                            }
                        }

                        /* run filters before sending to downstream */
                        let mut filtered_tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
                        for (mut t, cached) in tasks {
                            if cached {
                                if serve_from_cache.should_send_to_downstream() {
                                    filtered_tasks.push(
                                        self.h1_response_filter(session, t, ctx,
                                            &mut serve_from_cache,
                                            &mut range_body_filter, true).await?);
                                }
                                continue;
                            }
                            if self.revalidate_or_stale(session, &mut t, ctx).await {
                                serve_from_cache.enable();
                                response_state.enable_cached_response();
                                // skip downstream filtering entirely as the 304 will not be sent
                                break;
                            }
                            self.apply_response_compression(session, &t, ctx);
                            session.upstream_compression.response_filter(&mut t);
                            let task = self.h1_response_filter(session, t, ctx,
                                &mut serve_from_cache,
                                &mut range_body_filter, false).await?;
                            if serve_from_cache.is_miss_header() {
                                response_state.enable_cached_response();
                            }
                            // check error and abort
                            // otherwise the error is surfaced via write_response_tasks()
                            if !serve_from_cache.should_send_to_downstream() {
                                if let HttpTask::Failed(e) = task {
                                    return Err(e);
                                }
                            }
                            filtered_tasks.push(task);
                        }

                        if !serve_from_cache.should_send_to_downstream() {
                            // TODO: need to derive response_done from filtered_tasks in case downstream failed already
                            continue;
                        }

                        // set to downstream
                        let upgraded = session.was_upgraded();
                        let response_done = read_ahead
                            .write_response(session, filtered_tasks, &mut rx)
                            .await?;
                        if !upgraded && session.was_upgraded() && downstream_state.can_poll() {
                            // just upgraded, the downstream state should be reset to continue to
                            // poll body
                            trace!("reset downstream state on upgrade");
                            downstream_state.reset();
                        }
                        response_state.maybe_set_upstream_done(response_done);
                        // unsuccessful upgrade response (or end of upstream upgraded conn,
                        // which forces the body reader to complete) may force the request done
                        downstream_state.maybe_finished(session.is_body_done());
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                },

                task = serve_from_cache.next_http_task(&mut session.cache, &mut range_body_filter, upgraded),
                    if !response_state.cached_done() && !downstream_state.is_errored() && serve_from_cache.is_on() => {

                    let task = self.h1_response_filter(session, task?, ctx,
                        &mut serve_from_cache,
                        &mut range_body_filter, true).await?;
                    debug!("serve_from_cache task {task:?}");

                    match read_ahead.write_response(session, vec![task], &mut rx).await {
                        Ok(b) => response_state.maybe_set_cache_done(b),
                        Err(e) => if serve_from_cache.is_miss() {
                            // give up writing to downstream but wait for upstream cache write to finish
                            downstream_state.to_errored();
                            response_state.maybe_set_cache_done(true);
                            warn!(
                                "Downstream Error ignored during caching: {}, {}",
                                e,
                                self.inner.request_summary(session, ctx)
                            );
                            // This will not be treated as a final error, but we should signal to
                            // downstream session regardless
                            session.downstream_session.on_proxy_failure(e);
                            continue;
                        } else {
                            return Err(e);
                        }
                    }
                    // Lorica: over the size cap, the cache is off by now
                    if response_state.cached_done() && session.cache.enabled() {
                        if let Err(e) = session.cache.finish_hit_handler().await {
                            warn!("Error during finish_hit_handler: {}", e);
                        }
                    }
                }

                data = custom_reader_next, if downstream_custom_read && !downstream_state.is_errored()  => {
                    let Some(data) = data.flatten() else {
                        downstream_custom_read = false;
                        continue;
                    };

                    let data = match data {
                        Ok(data) => data,
                        Err(err) =>  {
                            warn!("downstream_custom_message_reader got error: {err}");
                            downstream_custom_read = false;
                            continue;
                        },
                    };

                    self.inner
                        .downstream_custom_message_proxy_filter(session, data, ctx, true) // true, because it's the last hop for downstream proxying
                        .await?;
                },

                data = custom_inject_rx_recv, if downstream_custom_write => {
                    match data.flatten() {
                        Some(data) => {
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.write_custom_message(data).await?
                            }
                        },
                        None => {
                            downstream_custom_write = false;
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.finish_custom().await?;
                            }
                        },
                    }
                },

                else => {
                    break;
                }
            }
        }

        if let Some(custom_session) = session.downstream_session.as_custom_mut() {
            if let Some(downstream_custom_message_reader) = downstream_custom_message_reader {
                custom_session
                    .restore_custom_message_reader(downstream_custom_message_reader)
                    .expect("downstream restore_custom_message_reader should be empty");
            }
        }

        let mut reuse_downstream = !downstream_state.is_errored();
        if reuse_downstream {
            match session.as_mut().finish_body().await {
                Ok(_) => {
                    debug!("finished sending body to downstream");
                }
                Err(e) => {
                    error!("Error finish sending body to downstream: {}", e);
                    reuse_downstream = false;
                }
            }
        }
        Ok(reuse_downstream)
    }

    async fn h1_response_filter(
        &self,
        session: &mut Session,
        mut task: HttpTask,
        ctx: &mut SV::CTX,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut RangeBodyFilter,
        from_cache: bool, // are the task from cache already
    ) -> Result<HttpTask>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // skip caching if already served from cache
        if !from_cache {
            if let Some(duration) = self.upstream_filter(session, &mut task, ctx).await? {
                trace!("delaying upstream response for {duration:?}");
                time::sleep(duration).await;
            }

            if matches!(
                &task,
                HttpTask::Header(header, _)
                    if header.status == http::StatusCode::SWITCHING_PROTOCOLS
                        && session.upstream_h1_upgrade_status_mismatch
            ) {
                // Upstream and downstream must agree that this request is an upgrade before
                // a 101 can establish a tunnel. Otherwise one side changes protocol while
                // the other stays in HTTP handling, allowing tunneled traffic to bypass the
                // intended request processing or corrupting the connection state.
                return Error::e_explain(
                    InvalidHTTPHeader,
                    "received 101 response with mismatched upstream/downstream upgrade status",
                )
                .map_err(|e| e.into_up());
            }

            // cache the original response before any downstream transformation
            // requests that bypassed cache still need to run filters to see if the response has become cacheable
            if session.cache.enabled() || session.cache.bypassing() {
                if let Err(e) = self
                    .cache_http_task(session, &task, ctx, serve_from_cache)
                    .await
                {
                    session.cache.disable(NoCacheReason::for_write_error(&e));
                    if serve_from_cache.is_miss_body() {
                        // if the response stream cache body during miss but write fails, it has to
                        // give up the entire request
                        return Err(e);
                    } else {
                        // otherwise, continue processing the response
                        warn!(
                            "Fail to cache response: {}, {}",
                            e,
                            self.inner.request_summary(session, ctx)
                        );
                    }
                }
            }

            if !serve_from_cache.should_send_to_downstream() {
                return Ok(task);
            }
        } // else: cached/local response, no need to trigger upstream filters and caching

        // normally max file size is tracked in cache_http_task filters (when cache enabled),
        // we will track it in these filters before sending to downstream on specific conditions
        // when cache is disabled
        let track_max_cache_size = matches!(
            session.cache.phase(),
            CachePhase::Disabled(NoCacheReason::PredictedResponseTooLarge)
        );

        let res = match task {
            HttpTask::Header(mut header, end) => {
                /* Downstream revalidation/range, only needed when cache modified headers because otherwise origin
                 * will handle it */
                if session.upstream_headers_mutated_for_cache() {
                    self.downstream_response_conditional_filter(
                        serve_from_cache,
                        session,
                        &mut header,
                        ctx,
                    );
                    if !session.ignore_downstream_range {
                        let range_type = self.inner.range_header_filter(session, &mut header, ctx);
                        range_body_filter.set(range_type);
                    }
                }

                // TODO: just set version to Version::HTTP_11 unconditionally here,
                // (with another todo being an option to faithfully proxy the <1.1 responses)
                // as we are already trying to mutate this for HTTP/1.1 downstream reuse

                /* Convert HTTP 1.0 style response to chunked encoding so that we don't
                 * have to close the downstream connection */
                // these status codes / method cannot have body, so no need to add chunked encoding
                let no_body = session.req_header().method == http::method::Method::HEAD
                    || matches!(header.status.as_u16(), 204 | 304);
                if !no_body
                    && !header.status.is_informational()
                    && header
                        .headers
                        .get(http::header::TRANSFER_ENCODING)
                        .is_none()
                    && header.headers.get(http::header::CONTENT_LENGTH).is_none()
                    && !end
                {
                    // Upgrade the http version to 1.1 because 1.0/0.9 doesn't support chunked
                    header.set_version(Version::HTTP_11);
                    header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
                }

                match self.inner.response_filter(session, &mut header, ctx).await {
                    Ok(_) => Ok(HttpTask::Header(header, end)),
                    Err(e) => Err(e),
                }
            }
            HttpTask::Body(data, end) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                // before it can mark it as cacheable again.
                let mut data = range_body_filter.filter_body(data);
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, end, ctx)?
                {
                    trace!("delaying downstream response for {:?}", duration);
                    time::sleep(duration).await;
                }

                Ok(HttpTask::Body(data, end))
            }
            HttpTask::UpgradedBody(mut data, end) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                // range doesn't apply to upgraded body
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, end, ctx)?
                {
                    trace!("delaying downstream upgraded response for {:?}", duration);
                    time::sleep(duration).await;
                }

                Ok(HttpTask::UpgradedBody(data, end))
            }
            HttpTask::Trailer(h) => Ok(HttpTask::Trailer(h)), // TODO: support trailers for h1
            HttpTask::Done => Ok(task),
            HttpTask::Failed(_) => Ok(task), // Do nothing just pass the error down
        };
        // On end, check if the response (based on file size) can be considered cacheable again
        if let Ok(task) = res.as_ref() {
            if track_max_cache_size
                && task.is_end()
                && !matches!(task, HttpTask::Failed(_))
                && !session.cache.exceeded_max_file_size()
            {
                session.cache.response_became_cacheable();
            }
        }
        res
    }

    // TODO:: use this function to replace send_body_to2
    async fn send_body_to_pipe(
        &self,
        session: &mut Session,
        mut data: Option<Bytes>,
        end_of_body: bool,
        tx: mpsc::Permit<'_, HttpTask>,
        ctx: &mut SV::CTX,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // None: end of body
        // this var is to signal if downstream finish sending the body, which shouldn't be
        // affected by the request_body_filter
        let end_of_body = end_of_body || data.is_none();

        session
            .downstream_modules_ctx
            .request_body_filter(&mut data, end_of_body)
            .await?;

        // TODO: request body filter to have info about upgraded status?
        // (can also check session.was_upgraded())
        self.inner
            .request_body_filter(session, &mut data, end_of_body, ctx)
            .await?;

        // the flag to signal to upstream
        let upstream_end_of_body = end_of_body || data.is_none();

        /* It is normal to get 0 bytes because of multi-chunk or request_body_filter decides not to
         * output anything yet.
         * Don't write 0 bytes to the network since it will be
         * treated as the terminating chunk */
        if !upstream_end_of_body && data.as_ref().is_some_and(|d| d.is_empty()) {
            return Ok(false);
        }

        debug!(
            "Read {} bytes body from downstream",
            data.as_ref().map_or(-1, |d| d.len() as isize)
        );

        // upgraded body needs to be marked
        if session.was_upgraded() {
            tx.send(HttpTask::UpgradedBody(data, upstream_end_of_body));
        } else {
            tx.send(HttpTask::Body(data, upstream_end_of_body));
        }

        Ok(end_of_body)
    }
}

pub(crate) async fn send_body_to1(
    client_session: &mut HttpSessionV1,
    recv_task: Option<HttpTask>,
) -> Result<bool> {
    let body_done;

    if let Some(task) = recv_task {
        match task {
            HttpTask::Body(data, end) => {
                body_done = end;
                if let Some(d) = data {
                    let m = client_session.write_body(&d).await;
                    match m {
                        Ok(m) => match m {
                            Some(n) => {
                                debug!("Write {} bytes body to upstream", n);
                            }
                            None => {
                                warn!("Upstream body is already finished. Nothing to write");
                            }
                        },
                        Err(e) => {
                            return e.into_up().into_err();
                        }
                    }
                }
            }
            HttpTask::UpgradedBody(data, end) => {
                client_session.maybe_upgrade_body_writer();

                body_done = end;
                if let Some(d) = data {
                    let m = client_session.write_body(&d).await;
                    match m {
                        Ok(m) => {
                            match m {
                                Some(n) => {
                                    debug!("Write {} bytes upgraded body to upstream", n);
                                }
                                None => {
                                    warn!("Upstream upgraded body is already finished. Nothing to write");
                                }
                            }
                        }
                        Err(e) => {
                            return e.into_up().into_err();
                        }
                    }
                }
            }
            _ => {
                // should never happen, sender only sends body
                warn!("Unexpected task sent to upstream");
                body_done = true;
                // error here,
                // for client sessions that received upgrade but didn't
                // receive any UpgradedBody,
                // no more data is arriving so we should consider this
                // as downstream finalizing its upgrade payload
                client_session.maybe_upgrade_body_writer();
            }
        }
    } else {
        // sender dropped
        body_done = true;
        // for client sessions that received upgrade but didn't
        // receive any UpgradedBody,
        // no more data is arriving so we should consider this
        // as downstream finalizing its upgrade payload
        client_session.maybe_upgrade_body_writer();
    }

    if body_done {
        match client_session.finish_body().await {
            Ok(_) => {
                debug!("finish sending body to upstream");
                Ok(true)
            }
            Err(e) => e.into_up().into_err(),
        }
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct NoopProxy;

    #[async_trait]
    impl ProxyHttp for NoopProxy {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the upstream half directly")
        }
    }

    /// When the response read fails after the upload already failed, the reported error keeps
    /// the upload error's type, source and retry decision, and says why the response failed.
    #[tokio::test]
    async fn response_read_error_after_upload_failure_keeps_both_errors() {
        const REQUEST: &[u8] = b"POST / HTTP/1.1\r\ncontent-length: 5\r\n\r\n";
        // Reads wait until the scripted writes are used up, so the upload fails first.
        let upstream = tokio_test::io::Builder::new()
            .write(REQUEST)
            .write_error(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            .read_error(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            .build();
        let mut client_session = HttpSessionV1::new(Box::new(upstream));
        let mut request = RequestHeader::build("POST", b"/", None).unwrap();
        request.insert_header("content-length", "5").unwrap();
        client_session
            .write_request_header(Box::new(request))
            .await
            .unwrap();

        let proxy = HttpProxy::new(NoopProxy, Arc::new(ServerConf::default()));
        let (tx_upstream, mut rx_upstream) = mpsc::channel(TASK_BUFFER_SIZE);
        let (tx_downstream, rx_downstream) = mpsc::channel(TASK_BUFFER_SIZE);
        tx_downstream
            .send(HttpTask::Body(Some(Bytes::from_static(b"hello")), true))
            .await
            .unwrap();

        let reuse = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.proxy_handle_upstream(&mut client_session, tx_upstream, rx_downstream),
        )
        .await
        .expect("the upstream half did not finish")
        .expect("the failure is reported through the task pipe");
        assert!(!reuse);

        let Some(HttpTask::Failed(e)) = rx_upstream.recv().await else {
            panic!("expected a failed task");
        };
        assert_eq!(e.esource, ErrorSource::Upstream);
        assert_eq!(e.etype(), &WriteError, "{e}");
        let message = e.to_string();
        assert!(
            message.contains("then reading the response failed: Upstream "),
            "{message}"
        );
        assert!(!message.contains("failed:  "), "{message}");
    }

    /// Lorica: a client that takes the header alone (HEAD, 304) has its whole answer while the
    /// backend, asked for the body to fill the cache, still sends it or is about to. The
    /// downstream half is over by then, which is no failure of the backend.
    #[tokio::test]
    async fn a_client_that_has_its_whole_answer_is_no_upstream_error() {
        const LENGTH: usize = 1 << 20;
        let proxy = HttpProxy::new(NoopProxy, Arc::new(ServerConf::default()));
        for body_follows in [true, false] {
            let (stream, mut origin) = tokio::io::duplex(1024);
            let mut client = HttpSessionV1::new(Box::new(stream));
            let request = RequestHeader::build("GET", b"/", None).unwrap();
            client
                .write_request_header(Box::new(request))
                .await
                .unwrap();
            read_until_head_end(&mut origin).await;
            let answering = tokio::spawn(async move {
                let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\n\r\n");
                origin.write_all(header.as_bytes()).await.unwrap();
                if body_follows {
                    let _ = origin.write_all(&vec![b'x'; LENGTH]).await;
                }
                std::future::pending::<()>().await;
                drop(origin);
            });

            let (to_downstream, mut from_upstream) = mpsc::channel(TASK_BUFFER_SIZE);
            let (to_upstream, from_downstream) = mpsc::channel(TASK_BUFFER_SIZE);
            to_upstream.send(HttpTask::Body(None, true)).await.unwrap();
            let upstream_half =
                proxy.proxy_handle_upstream(&mut client, to_downstream, from_downstream);
            let downstream_half = async move {
                let header = from_upstream.recv().await.unwrap();
                assert!(matches!(header, HttpTask::Header(..)), "{header:?}");
            };
            let (reuse, ()) = time::timeout(Duration::from_secs(5), async {
                tokio::join!(upstream_half, downstream_half)
            })
            .await
            .expect("still reading a response nobody takes");
            assert!(!reuse.expect("a client that has its answer is no error"));
            answering.abort();
        }
    }

    async fn read_until_head_end(stream: &mut tokio::io::DuplexStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
    }

    // For a request without a body, the downstream half queues `Body(None, true)` before the
    // duplex loop starts, so the upstream half may read the 101 first. That pre-upgrade end of
    // body must not end the upgraded stream.
    #[tokio::test]
    async fn upgraded_stream_survives_request_end_handled_after_101() {
        let proxy = HttpProxy::new(NoopProxy, Arc::new(ServerConf::default()));
        let (stream, mut upstream) = tokio::io::duplex(1024);
        let mut client = HttpSessionV1::new(Box::new(stream));
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Host", "example.com").unwrap();
        req.insert_header("Upgrade", "websocket").unwrap();
        req.insert_header("Connection", "Upgrade").unwrap();
        client.write_request_header(Box::new(req)).await.unwrap();
        read_until_head_end(&mut upstream).await;
        upstream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();

        let (to_downstream, mut from_upstream) = mpsc::channel(4);
        let (to_upstream, from_downstream) = mpsc::channel(4);
        let upstream_half =
            proxy.proxy_handle_upstream(&mut client, to_downstream, from_downstream);

        let driver = async move {
            // The 101 is read before the request's end of body is handled.
            let header = from_upstream.recv().await.unwrap();
            assert!(matches!(header, HttpTask::Header(..)), "{header:?}");
            to_upstream.send(HttpTask::Body(None, true)).await.unwrap();
            let sent = to_upstream
                .send(HttpTask::UpgradedBody(
                    Some(Bytes::from_static(b"ping")),
                    false,
                ))
                .await;
            assert!(
                sent.is_ok(),
                "the upgraded stream ended on the pre-upgrade end of body"
            );
            let mut buf = [0u8; 4];
            time::timeout(Duration::from_secs(5), upstream.read_exact(&mut buf))
                .await
                .expect("the upgraded body was not forwarded upstream")
                .unwrap();
            assert_eq!(&buf, b"ping");
            // The downstream closing the upgraded stream still ends it.
            to_upstream
                .send(HttpTask::UpgradedBody(None, true))
                .await
                .unwrap();
            (from_upstream, upstream)
        };

        let (result, _keep) = tokio::join!(upstream_half, driver);
        result.unwrap();
    }

    /// The end of a bodyless upgrade request's body reaches the upstream half after it read the
    /// 101, and the tunnel stays open.
    #[tokio::test]
    async fn upgrade_tunnel_stays_open_when_request_body_ends_after_101() {
        assert_upgrade_tunnel_relays_data(None, false).await;
    }

    /// The end of a bodyless upgrade request's body reaches the upstream half before the 101, and
    /// the tunnel stays open.
    #[tokio::test]
    async fn upgrade_tunnel_stays_open_when_request_body_ends_before_101() {
        assert_upgrade_tunnel_relays_data(None, true).await;
    }

    /// The body of an upgrade request reaches the upstream half after it read the 101. The
    /// upstream gets that body before the tunnel data, and the tunnel stays open.
    ///
    /// Lorica: this is also the shape of a body a request filter held (the WAF body hold),
    /// which `proxy_handle_downstream` queues whole, as one ending `Body` task, before the
    /// duplex loop starts, so the 101 can be read first.
    #[tokio::test]
    async fn upgrade_tunnel_stays_open_when_request_body_is_sent_after_101() {
        assert_upgrade_tunnel_relays_data(Some(b"body"), false).await;
    }

    /// Lorica: a held request body (see above) that the upstream half takes before the 101
    /// reaches the upstream before the tunnel data, and the tunnel stays open.
    #[tokio::test]
    async fn upgrade_tunnel_stays_open_when_held_request_body_ends_before_101() {
        assert_upgrade_tunnel_relays_data(Some(b"held"), true).await;
    }

    /// Drive the upstream half through an upgrade of a request with the body `request_body`, or
    /// without a body if it is `None`, with the end of that body taken before or after the 101.
    /// Check that the upstream gets the body before the tunnel data, and that the tunnel relays
    /// data both ways until the downstream ends it.
    async fn assert_upgrade_tunnel_relays_data(
        request_body: Option<&'static [u8]>,
        request_body_ends_before_101: bool,
    ) {
        let (upstream, mut origin) = tokio::io::duplex(4096);
        let mut client_session = HttpSessionV1::new(Box::new(upstream));
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("upgrade", "websocket").unwrap();
        request.insert_header("connection", "Upgrade").unwrap();
        if let Some(body) = request_body {
            request.insert_header("content-length", body.len()).unwrap();
        }
        client_session
            .write_request_header(Box::new(request))
            .await
            .unwrap();

        let proxy = HttpProxy::new(NoopProxy, Arc::new(ServerConf::default()));
        let (tx_upstream, mut rx_upstream) = mpsc::channel(TASK_BUFFER_SIZE);
        // A single slot, so that the slot frees once the upstream half took the task in it.
        let (tx_downstream, rx_downstream) = mpsc::channel(1);
        let proxy_loop =
            proxy.proxy_handle_upstream(&mut client_session, tx_upstream, rx_downstream);
        tokio::pin!(proxy_loop);

        let request_body_end = || HttpTask::Body(request_body.map(Bytes::from_static), true);
        let tunnel = async {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(origin.read_u8().await.unwrap());
            }
            if request_body_ends_before_101 {
                tx_downstream.send(request_body_end()).await.unwrap();
                // The slot frees once the upstream half took the end.
                drop(tx_downstream.reserve().await.unwrap());
            }
            origin
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            // The upstream half forwards the 101 once it read it.
            let Some(HttpTask::Header(header, _)) = rx_upstream.recv().await else {
                panic!("expected the 101 header");
            };
            assert_eq!(header.status, 101);
            if !request_body_ends_before_101 {
                tx_downstream.send(request_body_end()).await.unwrap();
            }

            tx_downstream
                .send(HttpTask::UpgradedBody(
                    Some(Bytes::from_static(b"ping")),
                    false,
                ))
                .await
                .unwrap();
            let mut body = vec![0; request_body.map_or(0, <[u8]>::len)];
            origin.read_exact(&mut body).await.unwrap();
            assert_eq!(body, request_body.unwrap_or_default());
            let mut ping = [0; 4];
            origin.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");

            origin.write_all(b"pong").await.unwrap();
            let Some(HttpTask::UpgradedBody(Some(pong), _)) = rx_upstream.recv().await else {
                panic!("expected the upgraded response body");
            };
            assert_eq!(pong, "pong");
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut proxy_loop => {
                    panic!("the upstream half ended the tunnel before relaying data: {result:?}")
                }
                () = tunnel => {}
            }
        })
        .await
        .expect("the tunnel did not relay data both ways");

        tx_downstream
            .send(HttpTask::UpgradedBody(None, true))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), proxy_loop)
            .await
            .expect("the upstream half did not finish when the downstream ended the tunnel")
            .expect("the tunnel ended cleanly");
    }
}
