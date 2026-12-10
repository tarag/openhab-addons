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

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.Duration;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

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
 * Once the tunnel is established, a heartbeat detects a central server that became unreachable.
 *
 * @author Gautier Taravella - Initial contribution
 */
@WebSocket
@NonNullByDefault
public class RemoteopenhabTunnelClientSocket {

    /**
     * Notified about the state of the tunnel. A tunnel that failed to open is not notified.
     */
    public interface Listener {
        void onTunnelEstablished(RemoteopenhabTunnelClientSocket socket);

        void onTunnelClosed(RemoteopenhabTunnelClientSocket socket);
    }

    static final Duration HEARTBEAT_INTERVAL = Duration.ofSeconds(20);
    static final Duration IDLE_TIMEOUT = Duration.ofSeconds(60);

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelClientSocket.class);

    private final Gson gson;
    private final PrivateKey privateKey;
    private final @Nullable String instanceId;
    private final String version;
    private final Listener listener;
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean closed = new AtomicBoolean();

    private volatile @Nullable Session session;
    private volatile boolean closeRequested;
    private volatile boolean authSent;
    private volatile boolean established;
    private volatile boolean awaitingPong;
    private volatile @Nullable ScheduledFuture<?> heartbeatJob;

    public RemoteopenhabTunnelClientSocket(Gson gson, PrivateKey privateKey, @Nullable String instanceId,
            String version, Listener listener, ScheduledExecutorService scheduler) {
        this.gson = gson;
        this.privateKey = privateKey;
        this.instanceId = instanceId;
        this.version = version;
        this.listener = listener;
        this.scheduler = scheduler;
    }

    @OnWebSocketOpen
    public void onOpen(Session session) {
        this.session = session;
        session.setIdleTimeout(IDLE_TIMEOUT);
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
