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
package org.openhab.binding.remoteopenhab.internal.handler;

import static org.openhab.binding.remoteopenhab.internal.RemoteopenhabBindingConstants.*;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.openhab.binding.remoteopenhab.internal.RemoteopenhabChannelTypeProvider;
import org.openhab.binding.remoteopenhab.internal.RemoteopenhabCommandDescriptionOptionProvider;
import org.openhab.binding.remoteopenhab.internal.RemoteopenhabStateDescriptionOptionProvider;
import org.openhab.binding.remoteopenhab.internal.config.RemoteopenhabEdgeConfiguration;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelAdapter;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelKeys;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelRestClient;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelServerSocket;
import org.openhab.core.i18n.LocaleProvider;
import org.openhab.core.i18n.TranslationProvider;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;

/**
 * The {@link RemoteopenhabEdgeBridgeHandler} represents, on a central server, an edge openHAB server which connects
 * by itself to this server.
 *
 * It behaves like the bridge of a remote openHAB server reached through its REST API, except that the requests and
 * the events are carried by the tunnel opened by the edge server. The edge server is synchronized each time its
 * tunnel is established.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabEdgeBridgeHandler extends RemoteopenhabBridgeHandler
        implements RemoteopenhabTunnelServerSocket.Listener {

    // The information declared by an edge server is not trusted
    private static final Pattern EDGE_INFO_PATTERN = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private static final long CHARACTERS_PER_MEGABYTE = 1024 * 1024;

    private final RemoteopenhabTunnelAdapter tunnelAdapter;
    private final RemoteopenhabTunnelRestClient tunnelClient;
    private final Object lock = new Object();
    private final Object synchronizationLock = new Object();

    // Guarded by lock. The status changes caused by the tunnel are also made while holding the lock, so that the
    // status always matches the tunnel which was last accepted or closed.
    private @Nullable PublicKey registeredKey;
    private @Nullable RemoteopenhabTunnelServerSocket socket;

    public RemoteopenhabEdgeBridgeHandler(Bridge bridge, HttpClient httpClient,
            RemoteopenhabChannelTypeProvider channelTypeProvider,
            RemoteopenhabStateDescriptionOptionProvider stateDescriptionProvider,
            RemoteopenhabCommandDescriptionOptionProvider commandDescriptionProvider, TranslationProvider i18nProvider,
            LocaleProvider localeProvider, RemoteopenhabTunnelAdapter tunnelAdapter,
            RemoteopenhabTunnelRestClient tunnelClient) {
        super(bridge, httpClient, channelTypeProvider, stateDescriptionProvider, commandDescriptionProvider,
                i18nProvider, localeProvider, tunnelClient);
        this.tunnelAdapter = tunnelAdapter;
        this.tunnelClient = tunnelClient;
    }

    @Override
    public void initialize() {
        RemoteopenhabEdgeConfiguration config = getConfigAs(RemoteopenhabEdgeConfiguration.class);
        PublicKey edgeKey;
        try {
            edgeKey = RemoteopenhabTunnelKeys.decodePublicKey(config.publicKey.trim());
        } catch (GeneralSecurityException e) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "@text/offline.config-error-invalid-public-key");
            return;
        }
        if (config.maxMessageSize < 1) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "@text/offline.config-error-invalid-max-message-size");
            return;
        }
        updateProperty(PROPERTY_FINGERPRINT, RemoteopenhabTunnelKeys.fingerprint(edgeKey));
        synchronized (lock) {
            registeredKey = edgeKey;
            updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, "@text/offline.comm-error-edge-not-connected");
        }
        if (!tunnelAdapter.registerEdge(edgeKey, this, config.maxMessageSize * CHARACTERS_PER_MEGABYTE)) {
            synchronized (lock) {
                registeredKey = null;
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "@text/offline.config-error-duplicate-public-key");
            }
        }
    }

    @Override
    public void dispose() {
        PublicKey edgeKey;
        RemoteopenhabTunnelServerSocket socket;
        synchronized (lock) {
            edgeKey = registeredKey;
            registeredKey = null;
            socket = this.socket;
            this.socket = null;
            tunnelClient.setSocket(null);
        }
        if (edgeKey != null) {
            tunnelAdapter.unregisterEdge(edgeKey, this);
        }
        if (socket != null) {
            socket.close(StatusCode.NORMAL, "Bridge disposed");
        }
        super.dispose();
    }

    @Override
    public void onEdgeAuthenticated(RemoteopenhabTunnelServerSocket socket, @Nullable String instanceId,
            @Nullable String version) {
        RemoteopenhabTunnelServerSocket previousSocket;
        synchronized (lock) {
            if (registeredKey == null) {
                previousSocket = socket;
            } else {
                previousSocket = this.socket;
                this.socket = socket;
                tunnelClient.setSocket(socket);
                updateProperty(PROPERTY_EDGE_INSTANCE_ID, sanitize(instanceId));
                updateProperty(PROPERTY_EDGE_VERSION, sanitize(version));
                updateStatus(ThingStatus.UNKNOWN);
            }
        }
        if (socket.equals(previousSocket)) {
            socket.close(StatusCode.NORMAL, "Bridge disposed");
            return;
        }
        if (previousSocket != null) {
            previousSocket.close(StatusCode.NORMAL, "Replaced by a new connection");
        }
        scheduler.execute(() -> synchronize(socket));
    }

    @Override
    public void onEdgeDisconnected(RemoteopenhabTunnelServerSocket socket) {
        synchronized (lock) {
            if (socket.equals(this.socket)) {
                this.socket = null;
                tunnelClient.setSocket(null);
                updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, "@text/offline.comm-error-edge-not-connected");
            }
        }
    }

    @Override
    public void onEdgeEvent(RemoteopenhabTunnelServerSocket socket, String event) {
        tunnelClient.onTunnelEvent(socket, event);
    }

    /**
     * Gets the items of the edge server through the given tunnel and asks for its events. The bridge becomes online
     * if this succeeds.
     */
    private void synchronize(RemoteopenhabTunnelServerSocket socket) {
        // A synchronization modifies the channels: only one runs at a time
        synchronized (synchronizationLock) {
            synchronized (lock) {
                if (!socket.equals(this.socket)) {
                    return;
                }
            }
            checkConnection(false);
            boolean failed;
            synchronized (lock) {
                // The tunnel may have been closed while the status was being updated by the synchronization
                if (this.socket == null && registeredKey != null) {
                    updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, "@text/offline.comm-error-edge-not-connected");
                }
                failed = socket.equals(this.socket) && getThing().getStatus() != ThingStatus.ONLINE;
            }
            if (failed) {
                // The edge server reconnects after a delay, which starts a new synchronization
                socket.close(StatusCode.SERVER_ERROR, "Synchronization failed");
            }
        }
    }

    private @Nullable String sanitize(@Nullable String edgeInfo) {
        return edgeInfo != null && EDGE_INFO_PATTERN.matcher(edgeInfo).matches() ? edgeInfo : null;
    }
}
