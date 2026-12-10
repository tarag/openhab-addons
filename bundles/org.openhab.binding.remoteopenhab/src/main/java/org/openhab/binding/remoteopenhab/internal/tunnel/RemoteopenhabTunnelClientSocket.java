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

import java.net.HttpURLConnection;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.Duration;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.websocket.api.Callback;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.eclipse.jetty.websocket.api.annotations.OnWebSocketClose;
import org.eclipse.jetty.websocket.api.annotations.OnWebSocketError;
import org.eclipse.jetty.websocket.api.annotations.OnWebSocketMessage;
import org.eclipse.jetty.websocket.api.annotations.OnWebSocketOpen;
import org.eclipse.jetty.websocket.api.annotations.WebSocket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;

/**
 * The edge server end of a tunnel to a central server.
 *
 * Once the tunnel is established, a heartbeat detects a central server that became unreachable, the requests of the
 * central server are answered and the events of the edge server can be sent.
 *
 * @author Gautier Taravella - Initial contribution
 */
@WebSocket
@NonNullByDefault
public class RemoteopenhabTunnelClientSocket implements RemoteopenhabTunnelEventForwarder.Sink {

    /**
     * Notified about the state of the tunnel. A tunnel that failed to open is not notified.
     */
    public interface Listener {
        void onTunnelEstablished(RemoteopenhabTunnelClientSocket socket);

        void onTunnelClosed(RemoteopenhabTunnelClientSocket socket);
    }

    /**
     * Answers the requests of the central server.
     */
    public interface RequestHandler {
        /**
         * @return the response to send to the central server
         */
        RemoteopenhabTunnelMessage handleRequest(RemoteopenhabTunnelMessage request,
                RemoteopenhabTunnelClientSocket socket);
    }

    static final Duration HEARTBEAT_INTERVAL = Duration.ofSeconds(20);
    static final Duration IDLE_TIMEOUT = Duration.ofSeconds(60);
    static final int MAX_CONCURRENT_REQUESTS = 8;
    static final int MAX_PENDING_EVENTS = 10000;
    // A longer body is sent in several frames. Once encoded, a frame stays far below MAX_FRAME_SIZE of the central
    // server end, even if every character of the body needs to be escaped.
    static final int MAX_BODY_PART_LENGTH = 256 * 1024;

    // The requests of the central server are short, except a command containing a long text
    private static final long MAX_FRAME_SIZE = 1024 * 1024;

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelClientSocket.class);

    private final Gson gson;
    private final PrivateKey privateKey;
    private final @Nullable String instanceId;
    private final String version;
    private final Listener listener;
    private final RequestHandler requestHandler;
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicInteger runningRequests = new AtomicInteger();
    private final AtomicInteger pendingEvents = new AtomicInteger();
    private final AtomicLong lastEventId = new AtomicLong();

    private volatile @Nullable Session session;
    private volatile boolean closeRequested;
    private volatile boolean authSent;
    private volatile boolean established;
    private volatile boolean awaitingPong;
    private volatile @Nullable ScheduledFuture<?> heartbeatJob;

    public RemoteopenhabTunnelClientSocket(Gson gson, PrivateKey privateKey, @Nullable String instanceId,
            String version, Listener listener, RequestHandler requestHandler, ScheduledExecutorService scheduler) {
        this.gson = gson;
        this.privateKey = privateKey;
        this.instanceId = instanceId;
        this.version = version;
        this.listener = listener;
        this.requestHandler = requestHandler;
        this.scheduler = scheduler;
    }

    @OnWebSocketOpen
    public void onOpen(Session session) {
        this.session = session;
        session.setIdleTimeout(IDLE_TIMEOUT);
        session.setMaxTextMessageSize(MAX_FRAME_SIZE);
        if (closeRequested) {
            close();
        }
    }

    @OnWebSocketMessage
    public void onText(String frame) {
        RemoteopenhabTunnelMessage message = RemoteopenhabTunnelMessage.parse(gson, frame);
        String type = message == null ? null : message.type;
        if (message == null || type == null) {
            close(StatusCode.POLICY_VIOLATION, "Invalid message");
            return;
        }
        switch (type) {
            case RemoteopenhabTunnelMessage.TYPE_CHALLENGE -> answerChallenge(message);
            case RemoteopenhabTunnelMessage.TYPE_WELCOME -> handleWelcome(message);
            case RemoteopenhabTunnelMessage.TYPE_PONG -> awaitingPong = false;
            case RemoteopenhabTunnelMessage.TYPE_REQUEST -> handleRequest(message);
            default -> logger.debug("Ignoring a message of unsupported type from the central server");
        }
    }

    @OnWebSocketClose
    public void onClose(int statusCode, @Nullable String reason) {
        logger.debug("Tunnel closed: {} {}", statusCode, reason);
        handleClosure();
    }

    @OnWebSocketError
    public void onError(Throwable cause) {
        logger.debug("Tunnel error: {}", cause.getMessage());
        handleClosure();
    }

    /**
     * Closes the tunnel, including when it is still being opened.
     */
    public void close() {
        closeRequested = true;
        close(StatusCode.NORMAL, "Closed by the edge server");
    }

    @Override
    public void sendEvent(String event) {
        Session session = this.session;
        if (!established || session == null || !session.isOpen()) {
            return;
        }
        for (RemoteopenhabTunnelMessage part : RemoteopenhabTunnelMessage.event(lastEventId.incrementAndGet(), event)
                .split(MAX_BODY_PART_LENGTH)) {
            if (pendingEvents.incrementAndGet() > MAX_PENDING_EVENTS) {
                // The central server does not read the events fast enough; it synchronizes again after reconnecting
                pendingEvents.decrementAndGet();
                logger.debug("Too many events are waiting to be sent to the central server");
                session.disconnect();
                return;
            }
            session.sendText(gson.toJson(part),
                    Callback.from(pendingEvents::decrementAndGet, e -> pendingEvents.decrementAndGet()));
        }
    }

    private void close(int statusCode, String reason) {
        Session session = this.session;
        if (session != null && session.isOpen()) {
            session.close(statusCode, reason, Callback.NOOP);
        }
    }

    private void answerChallenge(RemoteopenhabTunnelMessage message) {
        String nonce = message.nonce;
        if (authSent || nonce == null) {
            close(StatusCode.POLICY_VIOLATION, "Unexpected challenge");
            return;
        }
        try {
            String signature = RemoteopenhabTunnelKeys.sign(privateKey, nonce);
            authSent = true;
            send(RemoteopenhabTunnelMessage.auth(signature, instanceId, version));
        } catch (GeneralSecurityException e) {
            logger.debug("Unable to answer the challenge of the central server: {}", e.getMessage());
            close(StatusCode.POLICY_VIOLATION, "Invalid challenge");
        }
    }

    private void handleWelcome(RemoteopenhabTunnelMessage message) {
        Integer protocol = message.protocol;
        if (!authSent || established || protocol == null || protocol != RemoteopenhabTunnelMessage.PROTOCOL_VERSION) {
            close(StatusCode.POLICY_VIOLATION, "Unexpected welcome");
            return;
        }
        established = true;
        heartbeatJob = scheduler.scheduleWithFixedDelay(this::sendHeartbeat, HEARTBEAT_INTERVAL.toMillis(),
                HEARTBEAT_INTERVAL.toMillis(), TimeUnit.MILLISECONDS);
        if (closed.get()) {
            // The tunnel was closed while the heartbeat was being scheduled
            cancelHeartbeat();
            return;
        }
        listener.onTunnelEstablished(this);
    }

    private void handleRequest(RemoteopenhabTunnelMessage request) {
        if (!established) {
            close(StatusCode.POLICY_VIOLATION, "Unexpected request");
            return;
        }
        if (runningRequests.incrementAndGet() > MAX_CONCURRENT_REQUESTS) {
            runningRequests.decrementAndGet();
            send(RemoteopenhabTunnelMessage.response(request.id, HttpURLConnection.HTTP_UNAVAILABLE, null));
            return;
        }
        // The request is not handled by the thread reading the tunnel, so that the heartbeat is not delayed
        scheduler.execute(() -> {
            try {
                requestHandler.handleRequest(request, this).split(MAX_BODY_PART_LENGTH).forEach(this::send);
            } finally {
                runningRequests.decrementAndGet();
            }
        });
    }

    private void sendHeartbeat() {
        Session session = this.session;
        if (session == null || !session.isOpen()) {
            return;
        }
        if (awaitingPong) {
            logger.debug("No answer from the central server to the last heartbeat");
            session.disconnect();
            return;
        }
        awaitingPong = true;
        send(RemoteopenhabTunnelMessage.of(RemoteopenhabTunnelMessage.TYPE_PING));
    }

    private void handleClosure() {
        cancelHeartbeat();
        if (session != null && closed.compareAndSet(false, true)) {
            listener.onTunnelClosed(this);
        }
    }

    private void cancelHeartbeat() {
        ScheduledFuture<?> job = heartbeatJob;
        if (job != null) {
            job.cancel(false);
            heartbeatJob = null;
        }
    }

    private void send(RemoteopenhabTunnelMessage message) {
        Session session = this.session;
        if (session != null && session.isOpen()) {
            session.sendText(gson.toJson(message), Callback.from(() -> {
            }, e -> logger.debug("Failed to send a {} message: {}", message.type, e.getMessage())));
        }
    }
}
