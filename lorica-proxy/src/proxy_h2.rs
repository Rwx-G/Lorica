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
use http::{header::CONTENT_LENGTH, Method, StatusCode};
use lorica_cache::CachePhase;
use lorica_core::protocols::http::custom::CUSTOM_MESSAGE_QUEUE_SIZE;
use lorica_core::protocols::http::v2::{client::Http2Session, write_body};

/// Why sending the request body to an HTTP/2 upstream failed.
struct H2BodySendError {
    error: Box<Error>,
    /// Whether writing the body to the upstream failed, e.g. because the upstream reset the
    /// request stream or the write timed out. A request body filter error is not a write
    /// failure, even with an upstream source.
    upstream_write_failed: bool,
}

impl H2BodySendError {
    fn upstream_write(error: Box<Error>) -> Self {
        Self {
            error: error.into_up(),
            upstream_write_failed: true,
        }
    }
}

impl From<Box<Error>> for H2BodySendError {
    fn from(error: Box<Error>) -> Self {
        Self {
            error,
            upstream_write_failed: false,
        }
    }
}

// add scheme and authority as required by h2 lib
fn update_h2_scheme_authority(
    header: &mut http::request::Parts,
    raw_host: &[u8],
    tls: bool,
) -> Result<()> {
    let authority = if let Ok(s) = std::str::from_utf8(raw_host) {
        if s.starts_with('[') {
            // don't mess with ipv6 host
            s
        } else if let Some(colon) = s.find(':') {
            if s.len() == colon + 1 {
                // colon is the last char, ignore
                s
            } else if let Some(another_colon) = s[colon + 1..].find(':') {
                // try to get rid of extra port numbers
                &s[..colon + 1 + another_colon]
            } else {
                s
            }
        } else {
            s
        }
    } else {
        return Error::e_explain(
            InvalidHTTPHeader,
            format!("invalid authority from host {:?}", raw_host),
        );
    };

    let scheme = if tls { "https" } else { "http" };
    let uri = http::uri::Builder::new()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(header.uri.path_and_query().as_ref().unwrap().as_str())
        .build();
    match uri {
        Ok(uri) => {
            header.uri = uri;
            Ok(())
        }
        Err(_) => Error::e_explain(
            InvalidHTTPHeader,
            format!("invalid authority from host {}", authority),
        ),
    }
}

impl<SV, C> HttpProxy<SV, C>
where
    C: custom::Connector,
{
    pub(crate) async fn proxy_down_to_up(
        &self,
        session: &mut Session,
        client_session: &mut Http2Session,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, Option<Box<Error>>)
    // (reuse_server, error)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut req = session.req_header().clone();

        if req.version != Version::HTTP_2 {
            if let Err(e) =
                sanitize_h2_upstream_request(&mut req, peer.options.http_upstream_request_policy)
            {
                return (false, Some(e.into_down()));
            }
            /* remove H1 specific headers */
            // https://github.com/hyperium/h2/blob/d3b9f1e36aadc1a7a6804e2f8e86d3fe4a244b4f/src/proto/streams/send.rs#L72
            req.remove_header(&http::header::TRANSFER_ENCODING);
            req.remove_header(&http::header::CONNECTION);
            req.remove_header(&http::header::UPGRADE);
            req.remove_header(KEEP_ALIVE);
            req.remove_header(PROXY_CONNECTION);
        }

        /* turn it into h2 */
        req.set_version(Version::HTTP_2);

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
                return (false, Some(e));
            }
        }

        // Remove H1 `Host` header, save it in order to add to :authority
        // We do this because certain H2 servers expect request not to have a host header.
        // The `Host` is removed after the upstream filters above for 2 reasons
        // 1. there is no API to change the :authority header
        // 2. the filter code needs to be aware of the host vs :authority across http versions otherwise
        let host = req.remove_header(&http::header::HOST);

        session.upstream_compression.request_filter(&req);
        let body_empty = session.as_mut().is_body_empty();

        // whether we support sending END_STREAM on HEADERS if body is empty
        let send_end_stream = req.send_end_stream().expect("req must be h2");

        let mut req: http::request::Parts = req.into();

        // H2 requires authority to be set, so copy that from H1 host if that is set
        if let Some(host) = host {
            if let Err(e) = update_h2_scheme_authority(&mut req, host.as_bytes(), peer.is_tls()) {
                return (false, Some(e));
            }
        }

        debug!("Request to h2: {req:?}");

        // send END_STREAM on HEADERS
        let send_header_eos = send_end_stream && body_empty;
        debug!("send END_STREAM on HEADERS: {send_end_stream}");

        let req = Box::new(RequestHeader::from(req));
        if let Err(e) = client_session.write_request_header(req, send_header_eos) {
            return (false, Some(e.into_up()));
        }

        if !send_end_stream && body_empty {
            // send END_STREAM on empty DATA frame
            match client_session.write_request_body(Bytes::new(), true).await {
                Ok(()) => debug!("sent empty DATA frame to h2"),
                Err(e) => {
                    return (false, Some(e.into_up()));
                }
            }
        }

        client_session.read_timeout = peer.options.read_timeout;

        let mut downstream_custom_message_writer = session
            .downstream_session
            .as_custom_mut()
            .and_then(|c| c.take_custom_message_writer());

        // take the body writer out of the client for easy duplex
        let mut client_body = client_session
            .take_request_body_writer()
            .expect("already send request header");

        // need to get the write_timeout here since we pass the h2 SendStream
        // directly to bidirection_down_to_up
        let write_timeout = peer.options.write_timeout;

        let (tx, rx) = mpsc::channel::<HttpTask>(TASK_BUFFER_SIZE);

        session.as_mut().enable_retry_buffering();

        /* read downstream body and upstream response at the same time */

        let ret = tokio::try_join!(
            self.bidirection_down_to_up(
                session,
                &mut client_body,
                rx,
                ctx,
                write_timeout,
                &mut downstream_custom_message_writer
            ),
            pipe_up_to_down_response(client_session, tx)
        );

        if let Some(custom_session) = session.downstream_session.as_custom_mut() {
            if let Some(downstream_custom_message_writer) = downstream_custom_message_writer {
                match custom_session.restore_custom_message_writer(downstream_custom_message_writer)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, Some(e));
                    }
                }
            }
        }

        match ret {
            Ok((downstream_can_reuse, _upstream)) => (downstream_can_reuse, None),
            Err(e) => {
                // On application level upstream read timeouts, send RST_STREAM CANCEL,
                // we know we have not received END_STREAM at this point since we read timed out
                // TODO: implement for write timeouts?
                if e.esource == ErrorSource::Upstream && matches!(e.etype, ReadTimedout) {
                    client_body.send_reset(h2::Reason::CANCEL);
                    // Mark the underlying H2 connection for shutdown so it's not used
                    // for new streams in case it is hung.
                    client_session.conn.mark_shutdown();
                }
                (false, Some(e))
            }
        }
    }

    pub(crate) async fn proxy_to_h2_upstream(
        &self,
        session: &mut Session,
        client_session: &mut Http2Session,
        reused: bool,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, Option<Box<Error>>)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let raw = client_session.fd();

        if let Err(e) = self
            .inner
            .connected_to_upstream(session, reused, peer, raw, client_session.digest(), ctx)
            .await
        {
            return (false, Some(e));
        }

        let (server_session_reuse, error) = self
            .proxy_down_to_up(session, client_session, peer, ctx)
            .await;

        // Record upstream response body bytes received (HTTP/2 DATA payload).
        let upstream_bytes_total = client_session.body_bytes_received();
        session.set_upstream_body_bytes_received(upstream_bytes_total);

        // Note: upstream_write_pending_time is not tracked for HTTP/2 (multiplexed streams).

        (server_session_reuse, error)
    }

    // returns whether server (downstream) session can be reused
    pub(crate) async fn bidirection_down_to_up(
        &self,
        session: &mut Session,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        mut rx: mpsc::Receiver<HttpTask>,
        ctx: &mut SV::CTX,
        write_timeout: Option<Duration>,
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

        // retry, send buffer if it exists.
        // Lorica: also when a request filter already read the whole body
        // before the upstream leg, so request_body_filter still gets the
        // end-of-body call through which it hands that body over. An empty
        // body already ended the stream in proxy_to_h2_upstream.
        let buffer = session.as_mut().get_retry_buffer();
        let body_read_before_upstream =
            downstream_state.is_done() && !session.as_mut().is_body_empty();
        if buffer.is_some() || body_read_before_upstream {
            match self
                .send_body_to2(
                    session,
                    buffer,
                    downstream_state.is_done(),
                    client_body,
                    ctx,
                    write_timeout,
                )
                .await
            {
                Ok(_) => {}
                Err(H2BodySendError {
                    error: e,
                    upstream_write_failed: true,
                }) if upstream_ended_stream(client_body) => {
                    // As in the loop below: the upstream may still answer, e.g. with an early
                    // response, so stop sending the body but keep handling the response.
                    self.log_upstream_body_write_error(session, ctx, client_body, &e);
                    downstream_state.to_stopped();
                }
                // E.g. the write timed out: the stream is still open and the upstream may be
                // waiting for the rest of the body, so fail the attempt as before.
                Err(H2BodySendError { error: e, .. }) => return Err(e),
            }
        }

        let mut response_state = ResponseStateMachine::new();

        // these two below can be wrapped into an internal ctx
        // use cache when upstream revalidates (or TODO: error)
        let mut serve_from_cache = ServeFromCache::new();
        let mut range_body_filter = proxy_cache::range_filter::RangeBodyFilter::new();
        let mut read_ahead = ReadAhead::default();

        /* duplex mode
         * see the Same function for h1 for more comments
         */
        while !downstream_state.is_done()
            || !response_state.is_done()
            || downstream_custom_read && !downstream_state.is_errored()
            || downstream_custom_write
        {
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

            // Similar logic in h1 need to reserve capacity first to avoid deadlock
            // But we don't need to do the same because the h2 client_body pipe is unbounded (never block)
            tokio::select! {
                // NOTE: cannot avoid this copy since h2 owns the buf
                body = session.downstream_session.read_body_or_idle(downstream_state.is_done()), if downstream_state.can_poll() => {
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
                    let is_body_done = session.is_body_done();
                    match self.send_body_to2(session, body, is_body_done, client_body, ctx, write_timeout).await {
                        Ok(request_done) =>  {
                            downstream_state.maybe_finished(request_done);
                        },
                        Err(H2BodySendError { error: e, upstream_write_failed: true }) => {
                            self.log_upstream_body_write_error(session, ctx, client_body, &e);
                            // Writing the body to the upstream failed, e.g. the upstream
                            // answered early and reset the request stream, or the write timed
                            // out. Stop polling the downstream body, but leave the downstream
                            // reusable: the response decides whether this attempt fails, and
                            // finishing a reusable session drains the unread body instead of
                            // closing on it, which would reset the client before it reads the
                            // response. This matches the HTTP/1 upstream path.
                            //
                            // The upload error is only logged here. If the response then fails,
                            // that error is what the attempt returns; the HTTP/1 path reports the
                            // upload error and keeps the response error as context instead.
                            //
                            // The client's custom-message stream is still read until it closes,
                            // as after a completed upload.
                            downstream_state.to_stopped();
                        }
                        Err(H2BodySendError { error: e, .. }) => {
                            // A request body filter failed. The upstream did not stop the
                            // upload, so don't drain or reuse the downstream; stop polling its
                            // body.
                            warn!(
                                "h2 request body filter error: {e}, {}",
                                self.inner.request_summary(session, ctx)
                            );
                            downstream_state.to_errored();
                        }
                    };
                },

                task = read_ahead.next(&mut rx), if !response_state.upstream_done() => {
                    if let Some(t) = task {
                        debug!("upstream event: {:?}", t);
                        if serve_from_cache.should_discard_upstream() {
                            // just drain, do we need to do anything else?
                           continue;
                        }
                        // pull as many tasks as we can
                        let mut tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
                        tasks.push(t);
                        // tokio::task::unconstrained because now_or_never may yield None when the future is ready
                        while let Some(maybe_task) = tokio::task::unconstrained(read_ahead.next(&mut rx)).now_or_never() {
                            if let Some(t) = maybe_task {
                                tasks.push(t);
                            } else {
                                break
                            }
                        }

                        /* run filters before sending to downstream */
                        let mut filtered_tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
                        for (mut t, cached) in tasks {
                            if cached {
                                if serve_from_cache.should_send_to_downstream() {
                                    filtered_tasks.push(
                                        self.h2_response_filter(session, t, ctx,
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
                            // check error and abort
                            // otherwise the error is surfaced via write_response_tasks()
                            if !serve_from_cache.should_send_to_downstream() {
                                if let HttpTask::Failed(e) = t {
                                    return Err(e);
                                }
                            }
                            filtered_tasks.push(
                                self.h2_response_filter(session, t, ctx,
                                    &mut serve_from_cache,
                                    &mut range_body_filter, false).await?);
                            if serve_from_cache.is_miss_header() {
                                response_state.enable_cached_response();
                            }
                        }

                        if !serve_from_cache.should_send_to_downstream() {
                            // TODO: need to derive response_done from filtered_tasks in case downstream failed already
                            continue;
                        }

                        let response_done = read_ahead
                            .write_response(session, filtered_tasks, &mut rx)
                            .await?;
                        if session.was_upgraded() {
                            // it is very weird if the downstream session decides to upgrade
                            // since the client h2 session cannot, return an error on this case
                            return Error::e_explain(H2Error, "upgraded while proxying to h2 session");
                        }
                        response_state.maybe_set_upstream_done(response_done);
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                }

                task = serve_from_cache.next_http_task(&mut session.cache, &mut range_body_filter, upgraded),
                    if !response_state.cached_done() && !downstream_state.is_errored() && serve_from_cache.is_on() => {
                    let task = self.h2_response_filter(session, task?, ctx,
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

    async fn h2_response_filter(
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
        if !from_cache {
            if let Some(duration) = self.upstream_filter(session, &mut task, ctx).await? {
                trace!("delaying upstream response for {duration:?}");
                time::sleep(duration).await;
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
            // skip the downstream filtering if these tasks are just for cache admission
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
            HttpTask::Header(mut header, eos) => {
                /* Downstream revalidation, only needed when cache is on because otherwise origin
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

                self.inner
                    .response_filter(session, &mut header, ctx)
                    .await?;
                /* Downgrade the version so that write_response_header won't panic */
                header.set_version(Version::HTTP_11);

                // these status codes / method cannot have body, so no need to add chunked encoding
                let no_body = session.req_header().method == "HEAD"
                    || matches!(header.status.as_u16(), 204 | 304);

                /* Add chunked header to tell downstream to use chunked encoding
                 * during the absent of content-length in h2 */
                if !no_body
                    && !header.status.is_informational()
                    && header.headers.get(http::header::CONTENT_LENGTH).is_none()
                {
                    header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
                }
                Ok(HttpTask::Header(header, eos))
            }
            HttpTask::Body(data, eos) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                let mut data = range_body_filter.filter_body(data);
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, eos, ctx)?
                {
                    trace!("delaying downstream response for {duration:?}");
                    time::sleep(duration).await;
                }
                Ok(HttpTask::Body(data, eos))
            }
            HttpTask::UpgradedBody(..) => {
                // An h2 session should not be able to send an h2 upgraded response body,
                // and logically that is impossible unless there is a bug in the client v2 session
                panic!("Unexpected UpgradedBody task while proxy h2");
            }
            HttpTask::Trailer(mut trailers) => {
                let trailer_buffer = match trailers.as_mut() {
                    Some(trailers) => {
                        debug!("Parsing response trailers..");
                        match self
                            .inner
                            .response_trailer_filter(session, trailers, ctx)
                            .await
                        {
                            Ok(buf) => buf,
                            Err(e) => {
                                error!(
                                    "Encountered error while filtering upstream trailers {:?}",
                                    e
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                // if we have a trailer buffer write it to the downstream response body
                if let Some(buffer) = trailer_buffer {
                    // write_body will not write additional bytes after reaching the content-length
                    // for gRPC H2 -> H1 this is not a problem but may be a problem for non gRPC code
                    // https://http2.github.io/http2-spec/#malformed
                    Ok(HttpTask::Body(Some(buffer), true))
                } else {
                    Ok(HttpTask::Trailer(trailers))
                }
            }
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

    async fn send_body_to2(
        &self,
        session: &mut Session,
        mut data: Option<Bytes>,
        end_of_body: bool,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        ctx: &mut SV::CTX,
        write_timeout: Option<Duration>,
    ) -> std::result::Result<bool, H2BodySendError>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        session
            .downstream_modules_ctx
            .request_body_filter(&mut data, end_of_body)
            .await?;

        self.inner
            .request_body_filter(session, &mut data, end_of_body, ctx)
            .await?;

        /* it is normal to get 0 bytes because of multi-chunk parsing or request_body_filter.
         * Although there is no harm writing empty byte to h2, unlike h1, we ignore it
         * for consistency */
        if !end_of_body && data.as_ref().is_some_and(|d| d.is_empty()) {
            return Ok(false);
        }

        if let Some(data) = data {
            debug!("Write {} bytes body to h2 upstream", data.len());
            write_body(client_body, data, end_of_body, write_timeout)
                .await
                .map_err(H2BodySendError::upstream_write)?;
        } else {
            debug!("Read downstream body done");
            /* send a standalone END_STREAM flag */
            write_body(client_body, Bytes::new(), true, write_timeout)
                .await
                .map_err(H2BodySendError::upstream_write)?;
        }

        Ok(end_of_body)
    }

    /// Logs a failed write of the request body to the upstream. An upstream that stopped the
    /// upload with `RST_STREAM(NO_ERROR)` answered early, which HTTP/2 allows (RFC 9113 section
    /// 8.1), so that is only logged at debug level.
    fn log_upstream_body_write_error(
        &self,
        session: &Session,
        ctx: &SV::CTX,
        client_body: &mut h2::SendStream<Bytes>,
        e: &Error,
    ) where
        SV: ProxyHttp + Send + Sync,
    {
        if upstream_stopped_upload_early(client_body) {
            debug!(
                "Upstream h2 stopped the request body early: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        } else {
            warn!(
                "Upstream h2 body send error: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        }
    }
}

/// Whether the upstream ended the request stream, e.g. it reset the stream after answering
/// early, or the connection refused or lost it. A write that timed out leaves the stream open.
fn upstream_ended_stream(client_body: &mut h2::SendStream<Bytes>) -> bool {
    std::future::poll_fn(|cx| client_body.poll_reset(cx))
        .now_or_never()
        .is_some()
}

/// Whether the upstream reset the request stream with `NO_ERROR`, i.e. stopped the upload after
/// answering early.
fn upstream_stopped_upload_early(client_body: &mut h2::SendStream<Bytes>) -> bool {
    matches!(
        std::future::poll_fn(|cx| client_body.poll_reset(cx)).now_or_never(),
        Some(Ok(h2::Reason::NO_ERROR))
    )
}

/* Read response header, body and trailer from h2 upstream and send them to tx */
pub(crate) async fn pipe_up_to_down_response(
    client: &mut Http2Session,
    tx: mpsc::Sender<HttpTask>,
) -> Result<()> {
    client
        .read_response_header()
        .await
        .map_err(|e| e.into_up())?; // should we send the error as an HttpTask?

    let resp_header = Box::new(client.response_header().expect("just read").clone());

    match client.check_response_end_or_error() {
        Ok(eos) => {
            // XXX: the h2 crate won't check for content-length underflow
            // if a header frame with END_STREAM is sent without data frames
            // As stated by RFC, "204 or 304 responses contain no content,
            // as does the response to a HEAD request"
            // https://datatracker.ietf.org/doc/html/rfc9113#section-8.1.1
            let req_header = client.request_header().expect("must have sent req");
            if eos
                && req_header.method != Method::HEAD
                && resp_header.status != StatusCode::NO_CONTENT
                && resp_header.status != StatusCode::NOT_MODIFIED
                // RFC technically allows for leading zeroes
                // https://datatracker.ietf.org/doc/html/rfc9110#name-content-length
                && resp_header
                    .headers
                    .get(CONTENT_LENGTH)
                    .is_some_and(|cl| cl.as_bytes().iter().any(|b| *b != b'0'))
            {
                let _ = tx
                    .send(HttpTask::Failed(
                        Error::explain(H2Error, "non-zero content-length on EOS headers frame")
                            .into_up(),
                    ))
                    .await;
                return Ok(());
            }
            // Lorica: here and below, a send fails only when the downstream half finished and
            // the client has its whole answer (a HEAD or a 304 whose body is still coming). A
            // downstream half that failed ends `try_join!` before this one runs again. Upstream
            // Pingora fails the request, which counts against the backend.
            if tx.send(HttpTask::Header(resp_header, eos)).await.is_err() {
                return Ok(());
            }
        }
        Err(e) => {
            // If upstream errored, then push error to downstream and then quit
            // Don't care if send fails (which means downstream already gone)
            // we were still able to retrieve the headers, so try sending
            let _ = tx.send(HttpTask::Header(resp_header, false)).await;
            let _ = tx.send(HttpTask::Failed(e.into_up())).await;
            return Ok(());
        }
    }

    // Read body from H2 upstream, racing each read against tx.closed().
    //
    // When proxying an H2 upstream response with Content-Length to an H1 downstream,
    // bidirection_down_to_up() may determine the response is complete (all Content-Length
    // bytes written) and exit before the H2 stream signals END_STREAM. This drops the
    // receiving end (rx) of the channel. Without this race, read_response_body() would
    // block until the H2 stream eventually ends (e.g. via trailers or read_timeout),
    // while the downstream side (which could be H1) is in theory already done.
    loop {
        let chunk = tokio::select! {
            biased;
            body = client.read_response_body() => {
                body.map_err(|e| e.into_up()).transpose()
            }
            _ = tx.closed() => None,
        };
        let Some(chunk) = chunk else {
            break;
        };
        let data = match chunk {
            Ok(d) => d,
            Err(e) => {
                // Push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                // Downstream should consume all remaining data and handle the error
                return Ok(());
            }
        };
        match client.check_response_end_or_error() {
            Ok(eos) => {
                let empty = data.is_empty();
                if empty && !eos {
                    /* it is normal to get 0 bytes because of multi-chunk
                     * don't write 0 bytes to downstream since it will be
                     * misread as the terminating chunk */
                    continue;
                }
                if tx.send(HttpTask::Body(Some(data), eos)).await.is_err() {
                    return Ok(());
                }
            }
            Err(e) => {
                // Similar to above, push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                return Ok(());
            }
        }
    }

    // If the channel is already closed, downstream is finished
    // TODO: note that this does skip trailers/done, but downstream
    // has already finished so no more is in theory necessary to send
    if tx.is_closed() {
        return Ok(());
    }

    // attempt to get trailers, racing against channel close
    let trailers = tokio::select! {
        biased;
        t = client.read_trailers() => {
            match t {
                Ok(t) => t,
                Err(e) => {
                    let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                    return Ok(());
                }
            }
        }
        _ = tx.closed() => {
            return Ok(());
        }
    };

    let trailers = trailers.map(Box::new);

    if trailers.is_some() && tx.send(HttpTask::Trailer(trailers)).await.is_err() {
        return Ok(());
    }

    tx.send(HttpTask::Done)
        .await
        .unwrap_or_else(|_| debug!("h2 to h1 channel closed!"));

    Ok(())
}

#[test]
fn test_update_authority() {
    let mut parts = http::request::Builder::new()
        .body(())
        .unwrap()
        .into_parts()
        .0;
    update_h2_scheme_authority(&mut parts, b"example.com", true).unwrap();
    assert_eq!("example.com", parts.uri.authority().unwrap());
    update_h2_scheme_authority(&mut parts, b"example.com:456", true).unwrap();
    assert_eq!("example.com:456", parts.uri.authority().unwrap());
    update_h2_scheme_authority(&mut parts, b"example.com:", true).unwrap();
    assert_eq!("example.com:", parts.uri.authority().unwrap());
    update_h2_scheme_authority(&mut parts, b"example.com:123:345", true).unwrap();
    assert_eq!("example.com:123", parts.uri.authority().unwrap());
    update_h2_scheme_authority(&mut parts, b"[::1]", true).unwrap();
    assert_eq!("[::1]", parts.uri.authority().unwrap());

    // verify scheme
    update_h2_scheme_authority(&mut parts, b"example.com", true).unwrap();
    assert_eq!("https://example.com", parts.uri);
    update_h2_scheme_authority(&mut parts, b"example.com", false).unwrap();
    assert_eq!("http://example.com", parts.uri);
}

#[cfg(test)]
mod tests {
    use super::*;
    use lorica_cache::{CacheKey, CacheMeta, MemCache, RespCacheable};
    use lorica_core::protocols::http::v2::server::{
        self as h2_server, H2Accept, HttpSession as SessionV2,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static STREAMING_MISS_CACHE: Lazy<MemCache> = Lazy::new(MemCache::new);

    /// How the upload stops in [`proxy_upload_to_early_response`].
    #[derive(Clone, Copy)]
    enum UploadStop {
        /// The upstream reads the start of the upload, then stops it with `RST_STREAM(NO_ERROR)`
        /// without granting more flow-control capacity, and answers once the client connection
        /// has seen the reset.
        UpstreamReset,
        /// The request body filter fails without blaming the client; the upstream answers
        /// without reading anything.
        BodyFilterError,
    }

    /// Where the upload in [`run_upload_stop`] comes from.
    #[derive(Clone, Copy, PartialEq)]
    enum UploadSource {
        /// Read from the client by the transport loop; the client is still sending when the
        /// upstream stops the upload.
        Streamed,
        /// Already read into the retry buffer, as for a retried attempt, and sent before the loop.
        RetryBuffer,
        /// Lorica: read in full before the upstream leg without a retry buffer, and handed over
        /// by the end-of-body `request_body_filter` call, as the WAF body hold does. Sent before
        /// the loop.
        HeldByFilter,
    }

    impl UploadSource {
        /// The bytes sent upstream. Each exceeds the stream window of the test upstream in
        /// [`proxy_upload_to_early_response`], so the upload is still blocked on flow control when
        /// the upstream resets it.
        fn len(self) -> usize {
            match self {
                UploadSource::Streamed => UPLOAD_LEN,
                // Exactly the retry buffer limit.
                UploadSource::RetryBuffer | UploadSource::HeldByFilter => 64 * 1024,
            }
        }
    }

    /// Caches every response it is asked about. With `held_body`, hands that many bytes over on
    /// the end-of-body `request_body_filter` call that has no body of its own.
    #[derive(Default)]
    struct CachingProxy {
        held_body: Option<usize>,
    }

    #[async_trait]
    impl ProxyHttp for CachingProxy {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }

        async fn request_body_filter(
            &self,
            _session: &mut Session,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            if let Some(len) = self.held_body {
                if end_of_stream && body.is_none() {
                    *body = Some(Bytes::from(vec![b'u'; len]));
                }
            }
            Ok(())
        }

        fn response_cache_filter(
            &self,
            _session: &Session,
            response: &ResponseHeader,
            _ctx: &mut Self::CTX,
        ) -> Result<RespCacheable> {
            let now = std::time::SystemTime::now();
            Ok(RespCacheable::Cacheable(CacheMeta::new(
                now + Duration::from_secs(60),
                now,
                0,
                0,
                response.clone(),
            )))
        }
    }

    /// The application the upload tests proxy `source` with.
    fn app_for(source: UploadSource) -> CachingProxy {
        CachingProxy {
            held_body: (source == UploadSource::HeldByFilter).then_some(source.len()),
        }
    }

    /// Fails `request_body_filter` with an error that has no source set, as `Error::explain`
    /// produces, or with `upstream_source` one that an application tagged as an upstream error.
    struct RejectingBodyFilter {
        upstream_source: bool,
    }

    #[async_trait]
    impl ProxyHttp for RejectingBodyFilter {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }

        async fn request_body_filter(
            &self,
            _session: &mut Session,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            let e = Error::explain(InternalError, "rejected request body");
            Err(if self.upstream_source { e.into_up() } else { e })
        }
    }

    /// What [`run_upload_stop`] saw.
    struct UploadStopOutcome {
        result: Result<bool>,
        /// Whether `finish()` drained the unread upload and returned a reusable connection.
        /// `None` when the loop did not leave the downstream reusable, so it was dropped.
        drained_and_reusable: Option<bool>,
        /// The bytes the client received.
        response: String,
        /// Whether the upstream stopped the upload with `RST_STREAM(NO_ERROR)`, as seen by the
        /// check that picks the log level.
        upstream_stopped_early: bool,
    }

    const UPLOAD_LEN: usize = 256 * 1024;
    const EARLY_RESPONSE_BODY: &[u8] = &[b'r'; 200];

    /// Proxies an HTTP/1 upload from `source` through [`proxy_upload_to_early_response`]. With
    /// `cache_miss` the request is a streaming cache miss.
    async fn run_upload_stop<SV>(
        app: SV,
        path: &str,
        source: UploadSource,
        stop: UploadStop,
        cache_miss: bool,
    ) -> UploadStopOutcome
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let declared_len = source.len();
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!(
                    "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {declared_len}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as lorica_core::protocols::Stream);
        session.read_request().await.unwrap();
        // As an application that drains unread request bodies after an early response does.
        session
            .downstream_session
            .set_close_on_response_before_downstream_finish(false);
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let client_upload = tokio::spawn(async move {
            let _ = client_write.write_all(&vec![b'u'; declared_len]).await;
            client_write
        });
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) =
            proxy_upload_to_early_response(app, &mut session, path, stop).await;
        let drained_and_reusable = if matches!(result, Ok(true)) {
            assert_eq!(
                session.downstream_session.is_body_done(),
                source != UploadSource::Streamed,
                "only a streamed upload is left unread"
            );
            let reused =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("draining the upload did not finish");
            Some(matches!(reused, Ok(Some(_))))
        } else {
            drop(session);
            None
        };
        let _client_write = client_upload.await.unwrap();

        let mut response = Vec::new();
        client_read.read_to_end(&mut response).await.unwrap();
        UploadStopOutcome {
            result,
            drained_and_reusable,
            response: String::from_utf8(response).unwrap(),
            upstream_stopped_early,
        }
    }

    /// Makes `session` a streaming cache miss for `path`.
    fn start_streaming_cache_miss(session: &mut Session, path: &str) {
        session
            .cache
            .enable(&*STREAMING_MISS_CACHE, None, None, None, None);
        session.cache.set_cache_key(CacheKey::new("", path, ""));
        session.cache.cache_miss();
        assert_eq!(session.cache.support_streaming_partial_write(), Some(true));
    }

    /// Reads the upload as `source` says, before the transport loop starts.
    async fn read_upload_source(session: &mut Session, source: UploadSource) {
        if source == UploadSource::Streamed {
            return;
        }
        if source == UploadSource::RetryBuffer {
            session.as_mut().enable_retry_buffering();
        }
        let mut read = 0;
        while read < source.len() {
            read += session.read_request_body().await.unwrap().unwrap().len();
        }
        assert!(session.as_mut().is_body_done());
        let expected_retry_buffer = (source == UploadSource::RetryBuffer).then_some(source.len());
        assert_eq!(
            session.as_mut().get_retry_buffer().map(|b| b.len()),
            expected_retry_buffer
        );
    }

    /// Runs the transport loop for `session` against an HTTP/2 upstream that answers early with
    /// a `413` carrying [`EARLY_RESPONSE_BODY`], stopping the upload as `stop` says. Returns the
    /// loop's result and [`UploadStopOutcome::upstream_stopped_early`].
    async fn proxy_upload_to_early_response<SV>(
        app: SV,
        session: &mut Session,
        path: &str,
        stop: UploadStop,
    ) -> (Result<bool>, bool)
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let upstream_server = tokio::spawn(async move {
            // Smaller than every upload, so each one is still blocked on flow control when the
            // upstream resets it, whatever h2's default window is.
            let mut connection = h2::server::Builder::new()
                .initial_window_size(16 * 1024)
                .handshake::<_, Bytes>(upstream_server_io)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let connection_task =
                tokio::spawn(async move { while connection.accept().await.is_some() {} });
            if matches!(stop, UploadStop::UpstreamReset) {
                let _ = request.into_body().data().await;
                respond.send_reset(h2::Reason::NO_ERROR);
            }
            let _ = connection_task.await;
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        let upstream_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .body(())
            .unwrap();
        let (upstream_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(app, Arc::new(ServerConf::default()));
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut custom_writer = None;
        let mut ctx = ();
        let proxy_loop = proxy.bidirection_down_to_up(
            session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            &mut custom_writer,
        );
        let upstream = async move {
            if matches!(stop, UploadStop::UpstreamReset) {
                // The client connection has processed the reset, so the next upload write fails.
                assert!(upstream_response.await.is_err());
            }
            let mut header = ResponseHeader::build(413, None).unwrap();
            header
                .insert_header("content-length", EARLY_RESPONSE_BODY.len().to_string())
                .unwrap();
            // A loop that has already ended dropped its receiver; its result says why.
            for task in [
                HttpTask::Header(Box::new(header), false),
                HttpTask::Body(Some(Bytes::from_static(EARLY_RESPONSE_BODY)), true),
                HttpTask::Done,
            ] {
                if response_tx.send(task).await.is_err() {
                    break;
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, upstream)
        })
        .await
        .expect("H2 transport loop did not finish");

        let upstream_stopped_early = upstream_stopped_upload_early(&mut request_body);
        upstream_server.abort();
        upstream_connection.abort();
        (result, upstream_stopped_early)
    }

    /// Asserts that the client received the complete early `413`, after an upstream that stopped
    /// the upload with `RST_STREAM(NO_ERROR)`.
    fn assert_early_response_after_upstream_reset(upstream_stopped_early: bool, response: &str) {
        assert!(upstream_stopped_early);
        assert!(response.starts_with("HTTP/1.1 413 "), "{response:?}");
        assert!(
            response.ends_with(std::str::from_utf8(EARLY_RESPONSE_BODY).unwrap()),
            "{response:?}"
        );
    }

    /// An HTTP/2 upstream answers an upload early and resets the request stream while the
    /// HTTP/1 client is still sending. The upload failure must not condemn the downstream
    /// connection: `finish()` drains the rest of the upload, the connection is reusable, and
    /// the client receives the whole response.
    #[tokio::test]
    async fn upstream_upload_reset_after_early_response_lets_downstream_drain() {
        let outcome = run_upload_stop(
            CachingProxy::default(),
            "/h2-upload-reset",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            false,
        )
        .await;
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
    }

    /// As above for a streaming cache miss. Marking the downstream errored also switched off
    /// the branch that streams the cache fill to the client, so it got nothing at all.
    #[tokio::test]
    async fn upstream_upload_reset_during_cache_miss_still_streams_response() {
        let outcome = run_upload_stop(
            CachingProxy::default(),
            "/h2-upload-reset-cache-miss",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            true,
        )
        .await;
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
    }

    /// A request body filter error is not the upstream stopping the upload, whatever source it
    /// sets: the downstream is still marked errored, so it is neither drained nor reused.
    #[tokio::test]
    async fn body_filter_error_is_not_treated_as_upstream_stopping_upload() {
        for (path, upstream_source) in [
            ("/h2-upload-filter-error-unsourced", false),
            ("/h2-upload-filter-error-upstream-source", true),
        ] {
            let outcome = run_upload_stop(
                RejectingBodyFilter { upstream_source },
                path,
                UploadSource::Streamed,
                UploadStop::BodyFilterError,
                false,
            )
            .await;
            assert!(
                !outcome
                    .result
                    .expect("the filter error is not returned on this path"),
                "a body filter error must not leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, None, "{path}");
        }
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for a body sent
    /// before the loop: a retried attempt replaying the retry buffer, or (Lorica) a body a
    /// request filter held and hands over on the end-of-body call. The failed write must not
    /// end the attempt before the response is read.
    #[tokio::test]
    async fn upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [
            ("/h2-upload-reset-retry-buffer", UploadSource::RetryBuffer),
            (
                "/h2-upload-reset-held-by-filter",
                UploadSource::HeldByFilter,
            ),
        ] {
            let outcome = run_upload_stop(
                app_for(source),
                path,
                source,
                UploadStop::UpstreamReset,
                false,
            )
            .await;
            assert!(
                outcome
                    .result
                    .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
                "an upstream upload failure must leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, Some(true), "{path}");
            assert_early_response_after_upstream_reset(
                outcome.upstream_stopped_early,
                &outcome.response,
            );
        }
    }

    /// A body sent before the loop whose upstream write times out, against an upstream that
    /// neither reads it nor answers. Unlike a reset, a timeout does not mean the upstream
    /// stopped the upload: it is still waiting for the rest of the body and may never answer.
    /// So the attempt must fail with the timeout instead of waiting for a response.
    #[tokio::test]
    async fn upload_write_timeout_before_loop_fails_the_attempt() {
        const LEN: usize = 64 * 1024;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!("POST /t HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LEN}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(&vec![b'u'; LEN]).await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as lorica_core::protocols::Stream);
        session.read_request().await.unwrap();
        session.as_mut().enable_retry_buffering();
        let mut read = 0;
        while read < LEN {
            read += session.read_request_body().await.unwrap().unwrap().len();
        }

        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let _upstream_server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(upstream_server_io).await.unwrap();
            // Accept the stream but never read its body, so no capacity is released, and never
            // answer.
            let held = connection.accept().await.unwrap().unwrap();
            while connection.accept().await.is_some() {}
            drop(held);
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri("https://example.com/t")
            .body(())
            .unwrap();
        let (_upstream_response, mut request_body) =
            h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(CachingProxy::default(), Arc::new(ServerConf::default()));
        // Held open, as by a response reader with no read timeout that is still waiting.
        let (_response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut custom_writer = None;
        let mut ctx = ();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            proxy.bidirection_down_to_up(
                &mut session,
                &mut request_body,
                response_rx,
                &mut ctx,
                Some(Duration::from_millis(200)),
                &mut custom_writer,
            ),
        )
        .await
        .expect("the attempt is still waiting for a response 3 s after a 200 ms write timeout");
        let e = result.expect_err("a timed-out upload must fail the attempt");
        assert_eq!(e.etype(), &WriteTimedout, "{e}");
    }

    /// Lorica: as `a_client_that_has_its_whole_answer_is_no_upstream_error` of `proxy_h1.rs`, for
    /// an HTTP/2 backend. The receiver goes after the header or before it.
    #[tokio::test]
    async fn a_client_that_has_its_whole_answer_is_no_h2_upstream_error() {
        for takes_the_header in [true, false] {
            let (io, server_io) = tokio::io::duplex(1 << 16);
            let answering = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
                let mut body = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                body.send_data(Bytes::from(vec![b'x'; 1 << 20]), true)
                    .unwrap();
                while connection.accept().await.is_some() {}
            });
            let connection = lorica_core::connectors::http::v2::handshake(Box::new(io), 1, None)
                .await
                .unwrap();
            let mut client = connection.spawn_stream().await.unwrap().unwrap();
            let mut request = RequestHeader::build("GET", b"/", None).unwrap();
            request.insert_header("host", "example.com").unwrap();
            client
                .write_request_header(Box::new(request), true)
                .unwrap();

            let (tx, mut rx) = mpsc::channel(TASK_BUFFER_SIZE);
            let downstream_half = async move {
                if takes_the_header {
                    let header = rx.recv().await.unwrap();
                    assert!(matches!(header, HttpTask::Header(..)), "{header:?}");
                }
            };
            let (piped, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(pipe_up_to_down_response(&mut client, tx), downstream_half)
            })
            .await
            .expect("still reading a response nobody takes");
            piped.expect("a client that has its answer is no error");
            answering.abort();
        }
    }

    /// What [`run_h2_client_upload_stop`] saw.
    struct H2ClientOutcome {
        result: Result<bool>,
        /// As in [`UploadStopOutcome`].
        upstream_stopped_early: bool,
        status: http::StatusCode,
        body: Vec<u8>,
        /// How the proxy ended the client's request stream once the session was finished and
        /// dropped. Only polled for a streamed upload, the only one the client leaves open.
        upload_reset: Option<h2::Reason>,
    }

    /// As [`run_upload_stop`] with [`UploadStop::UpstreamReset`], for an HTTP/2 client.
    async fn run_h2_client_upload_stop(
        path: &str,
        source: UploadSource,
        cache_miss: bool,
    ) -> H2ClientOutcome {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (mut requests, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut server_connection = h2_server::handshake(Box::new(server_io), None)
            .await
            .unwrap();
        let declared_len = source.len();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .header("content-length", declared_len.to_string())
            .body(())
            .unwrap();
        let (response, mut upload) = requests.send_request(request, false).unwrap();
        // Leave a streamed upload open, as a client still sending it does: the proxy drops a
        // closed request stream without a reset.
        let streamed = source == UploadSource::Streamed;
        let sent = if streamed {
            declared_len / 2
        } else {
            declared_len
        };
        upload
            .send_data(Bytes::from(vec![b'u'; sent]), !streamed)
            .unwrap();
        let digest = Arc::new(Digest::default());
        let Some(H2Accept::Session(http)) =
            SessionV2::from_h2_conn(&mut server_connection, digest.clone())
                .await
                .unwrap()
        else {
            panic!("expected the upload request")
        };
        let server_connection = tokio::spawn(async move {
            while let Ok(Some(_)) =
                SessionV2::from_h2_conn(&mut server_connection, digest.clone()).await
            {}
        });
        let modules = HttpModules::new();
        let mut session = Session::new(
            Box::new(HttpSession::new_http2(*http)),
            &modules,
            Arc::new(AtomicBool::new(false)),
        );
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) = proxy_upload_to_early_response(
            app_for(source),
            &mut session,
            path,
            UploadStop::UpstreamReset,
        )
        .await;
        if matches!(result, Ok(true)) {
            // As the proxy finishes a reusable session: an HTTP/2 one is ended, never drained.
            let finished =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("finishing the HTTP/2 session did not return");
            assert!(finished
                .expect("finishing the HTTP/2 session failed")
                .is_none());
        } else {
            drop(session);
        }

        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("the client got no response")
            .expect("the client stream failed instead of returning a response");
        let status = response.status();
        let body = read_h2_body(response.into_body()).await;
        let upload_reset = if streamed {
            let reset = tokio::time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| upload.poll_reset(cx)),
            )
            .await
            .expect("the proxy never reset the unread upload of the client");
            Some(reset.expect("polling the upload for a reset failed"))
        } else {
            None
        };
        server_connection.abort();
        client_connection.abort();
        H2ClientOutcome {
            result,
            upstream_stopped_early,
            status,
            body,
            upload_reset,
        }
    }

    /// Reads a whole HTTP/2 response body, releasing flow-control capacity as it goes.
    async fn read_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
        let mut read = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("the response body failed");
            let _ = body.flow_control().release_capacity(chunk.len());
            read.extend_from_slice(&chunk);
        }
        read
    }

    /// Asserts that the HTTP/2 client got the complete early `413` after the upstream stopped
    /// the upload with `RST_STREAM(NO_ERROR)`, and that the loop left the downstream healthy.
    fn assert_h2_client_got_early_response(outcome: H2ClientOutcome, path: &str) {
        assert!(outcome.upstream_stopped_early, "{path}");
        assert_eq!(outcome.status, 413, "{path}");
        assert_eq!(outcome.body, EARLY_RESPONSE_BODY, "{path}");
        assert!(
            outcome
                .result
                .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
            "an upstream upload failure must not mark the downstream errored ({path})"
        );
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for an HTTP/2
    /// client: the upload it is still sending is stopped with `RST_STREAM(NO_ERROR)` instead
    /// of being drained (RFC 9113 section 8.1).
    #[tokio::test]
    async fn h2_client_upload_reset_after_early_response_is_stopped_not_drained() {
        let path = "/h2-client-upload-reset";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, false).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_upload_reset_during_cache_miss_still_streams_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upload_reset_during_cache_miss_still_streams_response() {
        let path = "/h2-client-upload-reset-cache-miss";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, true).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_reset_of_body_sent_before_loop_still_delivers_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [
            (
                "/h2-client-upload-reset-retry-buffer",
                UploadSource::RetryBuffer,
            ),
            (
                "/h2-client-upload-reset-held-by-filter",
                UploadSource::HeldByFilter,
            ),
        ] {
            let outcome = run_h2_client_upload_stop(path, source, false).await;
            assert_h2_client_got_early_response(outcome, path);
        }
    }
}
