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

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.websocket.api.exceptions.UpgradeException;
import org.eclipse.jetty.websocket.client.ClientUpgradeRequest;
import org.eclipse.jetty.websocket.client.WebSocketClient;
import org.openhab.binding.remoteopenhab.internal.config.RemoteopenhabUplinkConfiguration;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelAdapter;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelClientSocket;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelKeys;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelRequestRouter;
import org.openhab.core.OpenHAB;
import org.openhab.core.id.InstanceUUID;
import org.openhab.core.storage.Storage;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.binding.BaseThingHandler;
import org.openhab.core.types.Command;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;

import jakarta.servlet.http.HttpServletResponse;

/**
 * The {@link RemoteopenhabUplinkHandler} keeps, on an edge server, a tunnel open to a central openHAB server. The
 * central server uses the tunnel to request the items and things of this server, to send commands to its items and
 * to receive its events.
 *
 * The edge server is identified by a key pair generated for the thing. As long as the central server has not
 * approved its public key, the connection is retried at a short and fixed interval, so that the central server
 * only has to accept unknown edge servers during a short period.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabUplinkHandler extends BaseThingHandler implements RemoteopenhabTunnelClientSocket.Listener {

    private static final Duration APPROVAL_RETRY_DELAY = Duration.ofSeconds(15);
    private static final Duration MIN_RETRY_DELAY = Duration.ofSeconds(5);
    private static final Duration MAX_RETRY_DELAY = Duration.ofMinutes(5);
    // A tunnel closed sooner is considered as a failed connection attempt
    private static final Duration STABLE_TUNNEL_DURATION = Duration.ofMinutes(1);
    private static final int RETRY_JITTER_DIVISOR = 5;

    private static final String STORAGE_PRIVATE_KEY_SUFFIX = "#privateKey";
    private static final String STORAGE_PUBLIC_KEY_SUFFIX = "#publicKey";

    private record Target(URI uri, KeyPair keyPair, String fingerprint) {
    }

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabUplinkHandler.class);

    private final WebSocketClient webSocketClient;
    private final Storage<String> keyStorage;
    private final Gson gson;
    private final RemoteopenhabTunnelRequestRouter requestRouter;
    private final Object lock = new Object();

    // Guarded by lock. The status is also updated while holding the lock, so that it always matches the tunnel
    // which was last opened or closed.
    private @Nullable Target target;
    private @Nullable RemoteopenhabTunnelClientSocket socket;
    private @Nullable ScheduledFuture<?> connectJob;
    private Duration retryDelay = MIN_RETRY_DELAY;
    private @Nullable Instant establishmentTime;

    private volatile boolean allowCommands;

    public RemoteopenhabUplinkHandler(Thing thing, WebSocketClient webSocketClient, Storage<String> keyStorage,
            Gson gson, RemoteopenhabTunnelRequestRouter requestRouter) {
        super(thing);
        this.webSocketClient = webSocketClient;
        this.keyStorage = keyStorage;
        this.gson = gson;
        this.requestRouter = requestRouter;
    }

    @Override
    public void initialize() {
        RemoteopenhabUplinkConfiguration config = getConfigAs(RemoteopenhabUplinkConfiguration.class);
        URI uri = parseUrl(config.url);
        if (uri == null) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "@text/offline.config-error-invalid-url");
            return;
        }
        KeyPair keyPair;
        try {
            keyPair = loadOrCreateKeyPair();
        } catch (GeneralSecurityException e) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "@text/offline.config-error-invalid-stored-key");
            return;
        }
        allowCommands = config.allowCommands;
        String fingerprint = RemoteopenhabTunnelKeys.fingerprint(keyPair.getPublic());
        updateProperty(PROPERTY_FINGERPRINT, fingerprint);
        updateProperty(PROPERTY_PUBLIC_KEY, RemoteopenhabTunnelKeys.encode(keyPair.getPublic()));
        synchronized (lock) {
            target = new Target(uri, keyPair, fingerprint);
            retryDelay = MIN_RETRY_DELAY;
            updateStatus(ThingStatus.UNKNOWN);
            scheduleConnect(Duration.ZERO);
        }
    }

    @Override
    public void dispose() {
        ScheduledFuture<?> connectJob;
        RemoteopenhabTunnelClientSocket socket;
        synchronized (lock) {
            target = null;
            connectJob = this.connectJob;
            this.connectJob = null;
            socket = this.socket;
            this.socket = null;
        }
        if (connectJob != null) {
            connectJob.cancel(false);
        }
        if (socket != null) {
            requestRouter.stopEvents(socket);
            socket.close();
        }
        super.dispose();
    }

    @Override
    public void handleRemoval() {
        String thingUID = getThing().getUID().getAsString();
        keyStorage.remove(thingUID + STORAGE_PRIVATE_KEY_SUFFIX);
        keyStorage.remove(thingUID + STORAGE_PUBLIC_KEY_SUFFIX);
        super.handleRemoval();
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
        // The thing has no channel
    }

    @Override
    public void onTunnelEstablished(RemoteopenhabTunnelClientSocket socket) {
        synchronized (lock) {
            if (socket.equals(this.socket)) {
                establishmentTime = Instant.now();
                updateStatus(ThingStatus.ONLINE);
            }
        }
    }

    @Override
    public void onTunnelClosed(RemoteopenhabTunnelClientSocket socket) {
        requestRouter.stopEvents(socket);
        synchronized (lock) {
            if (socket.equals(this.socket)) {
                this.socket = null;
                Instant establishmentTime = this.establishmentTime;
                if (establishmentTime != null
                        && Duration.between(establishmentTime, Instant.now()).compareTo(STABLE_TUNNEL_DURATION) >= 0) {
                    retryDelay = MIN_RETRY_DELAY;
                }
                this.establishmentTime = null;
                updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, "@text/offline.comm-error-central-disconnected");
                scheduleConnect(nextRetryDelay());
            }
        }
    }

    private void connect() {
        Target target;
        RemoteopenhabTunnelClientSocket socket;
        synchronized (lock) {
            target = this.target;
            if (target == null) {
                return;
            }
            connectJob = null;
            socket = new RemoteopenhabTunnelClientSocket(gson, target.keyPair().getPrivate(), InstanceUUID.get(),
                    OpenHAB.getVersion(), this,
                    (request, tunnel) -> requestRouter.route(request, tunnel, allowCommands), scheduler);
            this.socket = socket;
        }
        ClientUpgradeRequest request = new ClientUpgradeRequest(target.uri());
        request.setHeader(RemoteopenhabTunnelAdapter.HEADER_PUBLIC_KEY,
                RemoteopenhabTunnelKeys.encode(target.keyPair().getPublic()));
        try {
            webSocketClient.connect(socket, request).whenComplete((session, error) -> {
                if (error != null) {
                    handleConnectFailure(socket, target, error);
                }
            });
        } catch (IOException | IllegalStateException e) {
            handleConnectFailure(socket, target, e);
        }
    }

    private void handleConnectFailure(RemoteopenhabTunnelClientSocket socket, Target target, Throwable error) {
        logger.debug("Unable to open a tunnel to {}: {}", target.uri(), error.getMessage());
        synchronized (lock) {
            if (!socket.equals(this.socket)) {
                return;
            }
            this.socket = null;
            if (isNotApproved(error)) {
                updateStatus(ThingStatusDetail.AUTHORIZATION_PENDING,
                        "@text/offline.authorization-pending [\"" + target.fingerprint() + "\"]");
                scheduleConnect(APPROVAL_RETRY_DELAY);
            } else {
                updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, "@text/offline.comm-error-central-unreachable");
                scheduleConnect(nextRetryDelay());
            }
        }
    }

    private boolean isNotApproved(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof UpgradeException upgradeException
                    && upgradeException.getResponseStatusCode() == HttpServletResponse.SC_FORBIDDEN) {
                return true;
            }
        }
        return false;
    }

    // Must be called while holding the lock
    private void scheduleConnect(Duration delay) {
        ScheduledFuture<?> connectJob = this.connectJob;
        if (connectJob != null) {
            connectJob.cancel(false);
        }
        this.connectJob = scheduler.schedule(this::connect, delay.toMillis(), TimeUnit.MILLISECONDS);
    }

    // Must be called while holding the lock
    private Duration nextRetryDelay() {
        Duration delay = retryDelay;
        Duration doubled = delay.multipliedBy(2);
        retryDelay = doubled.compareTo(MAX_RETRY_DELAY) > 0 ? MAX_RETRY_DELAY : doubled;
        // The jitter prevents all edge servers from reconnecting at the same time after a central server outage
        return delay.plusMillis(ThreadLocalRandom.current().nextLong(delay.toMillis() / RETRY_JITTER_DIVISOR + 1));
    }

    private @Nullable URI parseUrl(String url) {
        try {
            URI uri = new URI(url.trim());
            String scheme = uri.getScheme();
            boolean webSocketScheme = "wss".equalsIgnoreCase(scheme) || "ws".equalsIgnoreCase(scheme);
            return webSocketScheme && uri.getHost() != null ? uri : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private KeyPair loadOrCreateKeyPair() throws GeneralSecurityException {
        String thingUID = getThing().getUID().getAsString();
        String privateKey = keyStorage.get(thingUID + STORAGE_PRIVATE_KEY_SUFFIX);
        String publicKey = keyStorage.get(thingUID + STORAGE_PUBLIC_KEY_SUFFIX);
        if (privateKey != null && publicKey != null) {
            return new KeyPair(RemoteopenhabTunnelKeys.decodePublicKey(publicKey),
                    RemoteopenhabTunnelKeys.decodePrivateKey(privateKey));
        }
        KeyPair keyPair = RemoteopenhabTunnelKeys.generateKeyPair();
        keyStorage.put(thingUID + STORAGE_PRIVATE_KEY_SUFFIX, RemoteopenhabTunnelKeys.encode(keyPair.getPrivate()));
        keyStorage.put(thingUID + STORAGE_PUBLIC_KEY_SUFFIX, RemoteopenhabTunnelKeys.encode(keyPair.getPublic()));
        return keyPair;
    }
}
