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
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.Consumer;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.ee10.websocket.server.JettyServerUpgradeRequest;
import org.eclipse.jetty.ee10.websocket.server.JettyServerUpgradeResponse;
import org.openhab.core.common.ThreadPoolManager;
import org.openhab.core.io.websocket.WebSocketAdapter;
import org.osgi.service.component.annotations.Component;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.core.SecurityContext;

/**
 * The entry point of the central server for the tunnels opened by the edge servers, available on the path
 * /ws/remoteopenhab.
 *
 * A tunnel is only opened for an edge server whose public key is registered by a bridge. The openHAB user provided
 * by the common WebSocket servlet is not considered: with the default API security settings, a request without
 * credentials is granted the user role.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
@Component(immediate = true, service = { WebSocketAdapter.class, RemoteopenhabTunnelAdapter.class })
public class RemoteopenhabTunnelAdapter implements WebSocketAdapter {

    public static final String ADAPTER_ID = "remoteopenhab";
    public static final String HEADER_PUBLIC_KEY = "X-Remoteopenhab-Key";

    private static final int MAX_ENCODED_KEY_LENGTH = 128;

    private record Edge(RemoteopenhabTunnelServerSocket.Listener listener, long maxMessageLength) {
    }

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelAdapter.class);

    private final Gson gson = new Gson();
    private final ScheduledExecutorService scheduler = ThreadPoolManager
            .getScheduledPool(ThreadPoolManager.THREAD_POOL_NAME_COMMON);
    private final Map<String, Edge> edges = new ConcurrentHashMap<>();

    private volatile @Nullable Consumer<PublicKey> pairingListener;

    @Override
    public String getId() {
        return ADAPTER_ID;
    }

    /**
     * Registers the edge server allowed to open a tunnel with the given public key.
     *
     * @param maxMessageLength the maximum number of characters of the responses and events being received from the
     *            edge server
     * @return false if the public key is already registered
     */
    public boolean registerEdge(PublicKey edgeKey, RemoteopenhabTunnelServerSocket.Listener listener,
            long maxMessageLength) {
        return edges.putIfAbsent(RemoteopenhabTunnelKeys.encode(edgeKey), new Edge(listener, maxMessageLength)) == null;
    }

    public void unregisterEdge(PublicKey edgeKey, RemoteopenhabTunnelServerSocket.Listener listener) {
        edges.computeIfPresent(RemoteopenhabTunnelKeys.encode(edgeKey),
                (key, edge) -> edge.listener().equals(listener) ? null : edge);
    }

    /**
     * Sets the listener notified about the public keys of the unregistered edge servers trying to open a tunnel.
     *
     * @param pairingListener the listener, or null to ignore the unregistered edge servers
     */
    public void setPairingListener(@Nullable Consumer<PublicKey> pairingListener) {
        this.pairingListener = pairingListener;
    }

    @Override
    public @Nullable Object createWebSocket(JettyServerUpgradeRequest servletUpgradeRequest,
            JettyServerUpgradeResponse servletUpgradeResponse, SecurityContext securityContext) {
        try {
            String encodedKey = servletUpgradeRequest.getHeader(HEADER_PUBLIC_KEY);
            PublicKey edgeKey = encodedKey == null || encodedKey.length() > MAX_ENCODED_KEY_LENGTH ? null
                    : decodeKey(encodedKey);
            if (edgeKey == null) {
                servletUpgradeResponse.sendError(HttpServletResponse.SC_BAD_REQUEST, "Missing or invalid edge key");
                return null;
            }
            Edge edge = edges.get(RemoteopenhabTunnelKeys.encode(edgeKey));
            if (edge == null) {
                Consumer<PublicKey> pairingListener = this.pairingListener;
                if (pairingListener != null) {
                    pairingListener.accept(edgeKey);
                }
                servletUpgradeResponse.sendForbidden("Edge server not approved");
                return null;
            }
            return new RemoteopenhabTunnelServerSocket(gson, edgeKey, edge.listener(), scheduler,
                    edge.maxMessageLength());
        } catch (IOException e) {
            logger.debug("Failed to refuse a tunnel request from {}: {}",
                    servletUpgradeRequest.getRemoteSocketAddress(), e.getMessage());
            return null;
        }
    }

    private @Nullable PublicKey decodeKey(String encodedKey) {
        try {
            return RemoteopenhabTunnelKeys.decodePublicKey(encodedKey);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }
}
