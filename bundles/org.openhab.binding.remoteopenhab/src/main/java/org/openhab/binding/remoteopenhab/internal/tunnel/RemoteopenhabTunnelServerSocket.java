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

import java.io.IOException;
import java.security.PublicKey;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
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
 * The central server end of a tunnel opened by an edge server.
 *
 * The edge server must prove the possession of its private key before any other message is accepted. The central
 * server can then send requests to the edge server and receives its events.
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

        /**
         * @param event the event as a JSON object having the same properties as in the event stream of the REST API
         */
        void onEdgeEvent(RemoteopenhabTunnelServerSocket socket, String event);
    }

    static final Duration AUTHENTICATION_TIMEOUT = Duration.ofSeconds(10);
    static final Duration IDLE_TIMEOUT = Duration.ofSeconds(60);
    static final int MAX_PENDING_REQUESTS = 32;

    // The edge server end only accepts short requests
    static final int MAX_REQUEST_BODY_LENGTH = 128 * 1024;

    private static final long MAX_HANDSHAKE_MESSAGE_SIZE = 4096;
    // The edge server sends a long response or event as several frames
    private static final long MAX_FRAME_SIZE = 2 * 1024 * 1024;

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelServerSocket.class);

    private final Gson gson;
    private final PublicKey edgeKey;
    private final Listener listener;
    private final ScheduledExecutorService scheduler;
    private final long maxMessageLength;
    private final String nonce = RemoteopenhabTunnelKeys.newNonce();
    private final AtomicBoolean disconnected = new AtomicBoolean();
    private final AtomicLong lastRequestId = new AtomicLong();
    private final Map<Long, CompletableFuture<RemoteopenhabTunnelMessage>> pendingRequests = new ConcurrentHashMap<>();

    // Only used by the thread reading the tunnel
    private final Map<String, StringBuilder> partialBodies = new HashMap<>();
    private final Set<String> ignoredMessages = new HashSet<>();
    private long partialBodiesLength;
    private boolean tooLongMessageReported;

    private volatile @Nullable Session session;
    private volatile boolean authenticated;
    private volatile @Nullable ScheduledFuture<?> authenticationTimeoutJob;

    /**
     * @param maxMessageLength the maximum number of characters of the responses and events being received from the
     *            edge server; it bounds the memory used for an edge server
     */
    public RemoteopenhabTunnelServerSocket(Gson gson, PublicKey edgeKey, Listener listener,
            ScheduledExecutorService scheduler, long maxMessageLength) {
        this.gson = gson;
        this.edgeKey = edgeKey;
        this.listener = listener;
        this.scheduler = scheduler;
        this.maxMessageLength = maxMessageLength;
    }

    @OnWebSocketOpen
    public void onOpen(Session session) {
        this.session = session;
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
        String type = message == null ? null : message.type;
        if (message == null || type == null) {
            close(StatusCode.POLICY_VIOLATION, "Invalid message");
            return;
        }
        if (!authenticated) {
            authenticate(message);
            return;
        }
        switch (type) {
            case RemoteopenhabTunnelMessage.TYPE_PING ->
                send(RemoteopenhabTunnelMessage.of(RemoteopenhabTunnelMessage.TYPE_PONG));
            case RemoteopenhabTunnelMessage.TYPE_RESPONSE -> handleResponse(message);
            case RemoteopenhabTunnelMessage.TYPE_EVENT -> {
                String event = assemble(message);
                if (event != null) {
                    listener.onEdgeEvent(this, event);
                }
            }
            default -> logger.debug("Ignoring a message of unsupported type from the edge server");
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

    /**
     * Sends a request to the edge server.
     *
     * @return the future response; it fails if the tunnel is not established, is closed before the response is
     *         received or has too many pending requests. Cancelling it releases the request.
     */
    public CompletableFuture<RemoteopenhabTunnelMessage> request(String method, String path, @Nullable String body) {
        CompletableFuture<RemoteopenhabTunnelMessage> response = new CompletableFuture<>();
        if (!authenticated || disconnected.get()) {
            response.completeExceptionally(new IOException("The tunnel is not established"));
            return response;
        }
        if (body != null && body.length() > MAX_REQUEST_BODY_LENGTH) {
            response.completeExceptionally(new IOException("The request is too long"));
            return response;
        }
        if (pendingRequests.size() >= MAX_PENDING_REQUESTS) {
            response.completeExceptionally(new IOException("Too many pending requests"));
            return response;
        }
        long id = lastRequestId.incrementAndGet();
        pendingRequests.put(id, response);
        response.whenComplete((message, error) -> pendingRequests.remove(id));
        if (disconnected.get()) {
            // The tunnel was closed while the request was being registered
            response.completeExceptionally(new IOException("The tunnel is closed"));
            return response;
        }
        send(RemoteopenhabTunnelMessage.request(id, method, path, body));
        return response;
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
        session.setMaxTextMessageSize(MAX_FRAME_SIZE);
        session.setIdleTimeout(IDLE_TIMEOUT);
        send(RemoteopenhabTunnelMessage.welcome());
        listener.onEdgeAuthenticated(this, message.instanceId, message.version);
    }

    private void handleResponse(RemoteopenhabTunnelMessage message) {
        Long id = message.id;
        CompletableFuture<RemoteopenhabTunnelMessage> response = id == null ? null : pendingRequests.get(id);
        String key = getPartialBodyKey(message);
        boolean more = Boolean.TRUE.equals(message.more);
        if (response == null) {
            logger.debug("Ignoring a response of the edge server to an unknown or expired request");
            discardPartialBody(key);
            if (!more) {
                ignoredMessages.remove(key);
            }
            return;
        }
        String body = assemble(message);
        if (body != null) {
            message.body = body;
            message.more = null;
            response.complete(message);
        } else if (!more || ignoredMessages.contains(key)) {
            response.completeExceptionally(new IOException("The response is too long"));
        }
    }

    /**
     * Gathers the parts of a response or an event sent as several frames.
     *
     * @return the complete body, or null if more parts are expected or if the message is too long
     */
    private @Nullable String assemble(RemoteopenhabTunnelMessage message) {
        String part = message.body;
        boolean more = Boolean.TRUE.equals(message.more);
        String key = getPartialBodyKey(message);
        if (ignoredMessages.contains(key)) {
            if (!more) {
                ignoredMessages.remove(key);
            }
            return null;
        }
        StringBuilder partialBody = partialBodies.get(key);
        if (partialBody == null && !more) {
            return part == null ? "" : part;
        }
        int partLength = part == null ? 0 : part.length();
        if (partialBodiesLength + partLength > maxMessageLength) {
            discardPartialBody(key);
            if (more) {
                ignoredMessages.add(key);
            }
            if (tooLongMessageReported) {
                logger.debug("Ignoring a message of the edge server exceeding the maximum message size");
            } else {
                tooLongMessageReported = true;
                logger.warn(
                        "A message of the edge server {} is ignored because it exceeds {} characters. Consider raising the maximum message size of its bridge.",
                        RemoteopenhabTunnelKeys.fingerprint(edgeKey), maxMessageLength);
            }
            return null;
        }
        if (partialBody == null) {
            partialBody = new StringBuilder();
            partialBodies.put(key, partialBody);
        }
        partialBody.append(part == null ? "" : part);
        partialBodiesLength += partLength;
        if (more) {
            return null;
        }
        discardPartialBody(key);
        return partialBody.toString();
    }

    private String getPartialBodyKey(RemoteopenhabTunnelMessage message) {
        return message.type + ":" + message.id;
    }

    private void discardPartialBody(String key) {
        StringBuilder partialBody = partialBodies.remove(key);
        if (partialBody != null) {
            partialBodiesLength -= partialBody.length();
        }
    }

    private void handleDisconnection() {
        cancelAuthenticationTimeout();
        if (disconnected.compareAndSet(false, true)) {
            IOException closed = new IOException("The tunnel is closed");
            List.copyOf(pendingRequests.values()).forEach(response -> response.completeExceptionally(closed));
            if (authenticated) {
                listener.onEdgeDisconnected(this);
            }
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
