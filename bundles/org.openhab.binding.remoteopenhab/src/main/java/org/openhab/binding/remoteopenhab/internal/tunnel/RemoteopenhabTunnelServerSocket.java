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

import java.security.PublicKey;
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
 * The central server end of a tunnel opened by an edge server.
 *
 * The edge server must prove the possession of its private key before any other message is accepted.
 *
 * @author Gautier Taravella - Initial contribution
 */
@WebSocket
@NonNullByDefault
public class RemoteopenhabTunnelServerSocket {

    /**
     * Notified about the state of the tunnel of one edge server.
     */
    public interface Listener {
        void onEdgeAuthenticated(RemoteopenhabTunnelServerSocket socket, @Nullable String instanceId,
                @Nullable String version);

        void onEdgeDisconnected(RemoteopenhabTunnelServerSocket socket);
    }

    static final Duration AUTHENTICATION_TIMEOUT = Duration.ofSeconds(10);
    static final Duration IDLE_TIMEOUT = Duration.ofSeconds(60);

    private static final long MAX_HANDSHAKE_MESSAGE_SIZE = 4096;

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelServerSocket.class);

    private final Gson gson;
    private final PublicKey edgeKey;
    private final Listener listener;
    private final ScheduledExecutorService scheduler;
    private final String nonce = RemoteopenhabTunnelKeys.newNonce();
    private final AtomicBoolean disconnected = new AtomicBoolean();

    private volatile @Nullable Session session;
    private volatile boolean authenticated;
    private volatile long defaultMaxMessageSize;
    private volatile @Nullable ScheduledFuture<?> authenticationTimeoutJob;

    public RemoteopenhabTunnelServerSocket(Gson gson, PublicKey edgeKey, Listener listener,
            ScheduledExecutorService scheduler) {
        this.gson = gson;
        this.edgeKey = edgeKey;
        this.listener = listener;
        this.scheduler = scheduler;
    }

    @OnWebSocketOpen
    public void onOpen(Session session) {
        this.session = session;
        defaultMaxMessageSize = session.getMaxTextMessageSize();
        session.setMaxTextMessageSize(MAX_HANDSHAKE_MESSAGE_SIZE);
        // The idle timeout does not bound the authentication of a peer that keeps the connection busy
        authenticationTimeoutJob = scheduler.schedule(() -> {
            if (!authenticated) {
                close(StatusCode.POLICY_VIOLATION, "Authentication timeout");
            }
        }, AUTHENTICATION_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        send(RemoteopenhabTunnelMessage.challenge(nonce));
    }

    @OnWebSocketMessage
    public void onText(String frame) {
        RemoteopenhabTunnelMessage message = RemoteopenhabTunnelMessage.parse(gson, frame);
        if (message == null) {
            close(StatusCode.POLICY_VIOLATION, "Invalid message");
        } else if (!authenticated) {
            authenticate(message);
        } else if (RemoteopenhabTunnelMessage.TYPE_PING.equals(message.type)) {
            send(RemoteopenhabTunnelMessage.of(RemoteopenhabTunnelMessage.TYPE_PONG));
        } else {
            logger.debug("Ignoring a message of unsupported type from the edge server");
        }
    }

    @OnWebSocketClose
    public void onClose(int statusCode, @Nullable String reason) {
        logger.debug("Tunnel closed: {} {}", statusCode, reason);
        handleDisconnection();
    }

    @OnWebSocketError
    public void onError(Throwable cause) {
        logger.debug("Tunnel error: {}", cause.getMessage());
        handleDisconnection();
    }

    public void close(int statusCode, String reason) {
        Session session = this.session;
        if (session != null && session.isOpen()) {
            session.close(statusCode, reason, Callback.NOOP);
        }
    }

    private void authenticate(RemoteopenhabTunnelMessage message) {
        String signature = message.signature;
        Integer protocol = message.protocol;
        if (!RemoteopenhabTunnelMessage.TYPE_AUTH.equals(message.type) || signature == null
                || !RemoteopenhabTunnelKeys.verify(edgeKey, nonce, signature)) {
            close(StatusCode.POLICY_VIOLATION, "Authentication failed");
            return;
        }
        if (protocol == null || protocol != RemoteopenhabTunnelMessage.PROTOCOL_VERSION) {
            close(StatusCode.POLICY_VIOLATION, "Unsupported protocol version");
            return;
        }
        Session session = this.session;
        if (session == null) {
            return;
        }
        authenticated = true;
        cancelAuthenticationTimeout();
        session.setMaxTextMessageSize(defaultMaxMessageSize);
        session.setIdleTimeout(IDLE_TIMEOUT);
        send(RemoteopenhabTunnelMessage.welcome());
        listener.onEdgeAuthenticated(this, message.instanceId, message.version);
    }

    private void handleDisconnection() {
        cancelAuthenticationTimeout();
        if (authenticated && disconnected.compareAndSet(false, true)) {
            listener.onEdgeDisconnected(this);
        }
    }

    private void cancelAuthenticationTimeout() {
        ScheduledFuture<?> job = authenticationTimeoutJob;
        if (job != null) {
            job.cancel(false);
            authenticationTimeoutJob = null;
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
