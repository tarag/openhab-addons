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
package org.openhab.binding.remoteopenhab.internal.discovery;

import static org.openhab.binding.remoteopenhab.internal.RemoteopenhabBindingConstants.*;

import java.security.PublicKey;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.binding.remoteopenhab.internal.config.RemoteopenhabEdgeConfiguration;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelAdapter;
import org.openhab.binding.remoteopenhab.internal.tunnel.RemoteopenhabTunnelKeys;
import org.openhab.core.config.discovery.AbstractDiscoveryService;
import org.openhab.core.config.discovery.DiscoveryResultBuilder;
import org.openhab.core.config.discovery.DiscoveryService;
import org.openhab.core.i18n.LocaleProvider;
import org.openhab.core.i18n.TranslationProvider;
import org.openhab.core.thing.ThingUID;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;

/**
 * The {@link RemoteopenhabEdgeDiscoveryService} adds to the inbox the edge servers trying to connect to this server
 * without being approved yet.
 *
 * Anyone able to reach this server can pretend to be an edge server. The unknown edge servers are therefore only
 * considered while a scan is running, and their number is limited for each scan.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
@Component(service = DiscoveryService.class, configurationPid = "discovery.remoteopenhab")
public class RemoteopenhabEdgeDiscoveryService extends AbstractDiscoveryService {

    private static final int SCAN_TIMEOUT_SECONDS = 60;
    private static final int MAX_EDGES_PER_SCAN = 10;
    private static final int THING_ID_LENGTH = 16;

    private final RemoteopenhabTunnelAdapter tunnelAdapter;
    private final Set<String> discoveredFingerprints = new HashSet<>();

    @Activate
    public RemoteopenhabEdgeDiscoveryService(final @Reference RemoteopenhabTunnelAdapter tunnelAdapter,
            final @Reference TranslationProvider i18nProvider, final @Reference LocaleProvider localeProvider) {
        super(Set.of(BRIDGE_TYPE_EDGE), SCAN_TIMEOUT_SECONDS, false);
        this.tunnelAdapter = tunnelAdapter;
        this.i18nProvider = i18nProvider;
        this.localeProvider = localeProvider;
    }

    @Override
    @Deactivate
    protected void deactivate() {
        tunnelAdapter.setPairingListener(null);
        super.deactivate();
    }

    @Override
    protected void startScan() {
        removeOlderResults(Instant.now());
        synchronized (discoveredFingerprints) {
            discoveredFingerprints.clear();
        }
        tunnelAdapter.setPairingListener(this::onUnknownEdge);
    }

    @Override
    protected synchronized void stopScan() {
        tunnelAdapter.setPairingListener(null);
        super.stopScan();
    }

    private void onUnknownEdge(PublicKey edgeKey) {
        String fingerprint = RemoteopenhabTunnelKeys.fingerprint(edgeKey);
        synchronized (discoveredFingerprints) {
            if (discoveredFingerprints.contains(fingerprint) || discoveredFingerprints.size() >= MAX_EDGES_PER_SCAN) {
                return;
            }
            discoveredFingerprints.add(fingerprint);
        }
        String thingId = fingerprint.replace("-", "").substring(0, THING_ID_LENGTH);
        String encodedKey = RemoteopenhabTunnelKeys.encode(edgeKey);
        thingDiscovered(DiscoveryResultBuilder.create(new ThingUID(BRIDGE_TYPE_EDGE, thingId))
                .withProperty(RemoteopenhabEdgeConfiguration.PUBLIC_KEY, encodedKey)
                .withProperty(PROPERTY_FINGERPRINT, fingerprint)
                .withRepresentationProperty(RemoteopenhabEdgeConfiguration.PUBLIC_KEY)
                .withLabel("@text/discovery.edge.label [\"" + fingerprint + "\"]").build());
    }
}
