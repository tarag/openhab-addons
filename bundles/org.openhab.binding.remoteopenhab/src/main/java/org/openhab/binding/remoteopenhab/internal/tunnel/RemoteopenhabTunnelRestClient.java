/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.remoteopenhab.internal.tunnel;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.openhab.binding.remoteopenhab.internal.exceptions.RemoteopenhabException;
import org.openhab.binding.remoteopenhab.internal.rest.RemoteopenhabRestClient;
import org.openhab.core.i18n.TranslationProvider;
import org.osgi.service.jakartars.client.SseEventSourceFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;

import jakarta.ws.rs.client.ClientBuilder;

/**
 * A client of an edge openHAB server, used on a central server.
 *
 * It sends the same requests as {@link RemoteopenhabRestClient} and processes the same events, but they are
 * carried by the tunnel opened by the edge server instead of HTTP connections to the edge server.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelRestClient extends RemoteopenhabRestClient {

    static final int MAX_PENDING_EVENTS = 10000;

    private static final String REST_PATH = "/rest/";
    private static final String EVENTS_PATH = REST_PATH + "events";
    private static final String EVENT_NAME = "message";
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelRestClient.class);

    private final ScheduledExecutorService scheduler;
    private final Object lock = new Object();

    // Guarded by lock
    private final Deque<String> pendingEvents = new ArrayDeque<>();
    private @Nullable RemoteopenhabTunnelServerSocket socket;
    private boolean started;
    private boolean dispatching;

    public RemoteopenhabTunnelRestClient(final HttpClient httpClient, final ClientBuilder clientBuilder,
            final SseEventSourceFactory eventSourceFactory, final Gson jsonParser,
            final TranslationProvider i18nProvider, final ScheduledExecutorService scheduler) {
        super(httpClient, clientBuilder, eventSourceFactory, jsonParser, i18nProvider);
        this.scheduler = scheduler;
        setRestUrl(REST_PATH);
    }

    /**
     * Sets the tunnel carrying the requests and the events.
     *
     * @param socket the established tunnel, or null if the edge server is not connected
     */
    public void setSocket(@Nullable RemoteopenhabTunnelServerSocket socket) {
        synchronized (lock) {
            this.socket = socket;
            started = false;
            pendingEvents.clear();
        }
    }

    @Override
    public String executeUrl(HttpMethod httpMethod, String url, String acceptHeader, @Nullable String content,
            @Nullable String contentType, boolean provideAccessToken, boolean asyncReading, boolean retryIfEOF)
            throws RemoteopenhabException {
        RemoteopenhabTunnelServerSocket socket = getSocket();
        if (socket == null) {
            throw new RemoteopenhabException("@text/exception.tunnel-not-established");
        }
        logger.debug("Request {} {}", httpMethod, url);
        CompletableFuture<RemoteopenhabTunnelMessage> request = socket.request(httpMethod.asString(), url, content);
        try {
            RemoteopenhabTunnelMessage response = request.get(REQUEST_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            Integer status = response.status;
            if (status == null || status != HttpStatus.OK_200) {
                throw new RemoteopenhabException("@text/exception.http-call-failed", String.valueOf(status));
            }
            String body = response.body;
            return body == null ? "" : body;
        } catch (ExecutionException e) {
            throw new RemoteopenhabException(e);
        } catch (TimeoutException e) {
            request.cancel(false);
            throw new RemoteopenhabException(e);
        } catch (InterruptedException e) {
            request.cancel(false);
            Thread.currentThread().interrupt();
            throw new RemoteopenhabException(e);
        }
    }

    /**
     * Asks the edge server for its events.
     */
    @Override
    public void start() {
        RemoteopenhabTunnelServerSocket socket = getSocket();
        if (socket == null) {
            return;
        }
        // The edge server can send events before its response to the request is received
        synchronized (lock) {
            if (!socket.equals(this.socket)) {
                return;
            }
            started = true;
        }
        try {
            executeGetUrl(EVENTS_PATH, "application/json", false, false);
        } catch (RemoteopenhabException e) {
            // Without events, the states would silently become stale. Closing the tunnel makes the edge server
            // reconnect, which starts a new synchronization.
            logger.debug("Unable to get the events of the edge server: {}", e.getMessage());
            stop(false);
            socket.close(StatusCode.SERVER_ERROR, "Events not available");
        }
    }

    @Override
    public void stop(boolean waitingForCompletion) {
        synchronized (lock) {
            started = false;
            pendingEvents.clear();
        }
    }

    /**
     * Processes an event received from the edge server.
     *
     * The events are processed one after the other, outside the thread reading the tunnel, so that the responses to
     * the requests are still received while events are being processed.
     */
    public void onTunnelEvent(RemoteopenhabTunnelServerSocket socket, String event) {
        synchronized (lock) {
            if (!started || !socket.equals(this.socket)) {
                return;
            }
            if (pendingEvents.size() < MAX_PENDING_EVENTS) {
                pendingEvents.add(event);
                if (!dispatching) {
                    dispatching = true;
                    scheduler.execute(this::dispatchEvents);
                }
                return;
            }
        }
        // The edge server sends its events faster than they can be processed
        logger.debug("Too many events of the edge server are waiting to be processed");
        socket.close(StatusCode.POLICY_VIOLATION, "Too many pending events");
    }

    private void dispatchEvents() {
        while (true) {
            String event;
            synchronized (lock) {
                if (pendingEvents.isEmpty()) {
                    dispatching = false;
                    return;
                }
                event = pendingEvents.remove();
            }
            try {
                processEvent(EVENT_NAME, event);
            } catch (RuntimeException e) {
                // An unexpected event content must not stop the processing of the following events
                logger.debug("Failed to process an event of the edge server", e);
            }
        }
    }

    private @Nullable RemoteopenhabTunnelServerSocket getSocket() {
        synchronized (lock) {
            return socket;
        }
    }
}
