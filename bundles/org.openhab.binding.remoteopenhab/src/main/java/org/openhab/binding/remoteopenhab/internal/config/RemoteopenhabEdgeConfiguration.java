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
package org.openhab.binding.remoteopenhab.internal.config;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * The {@link RemoteopenhabEdgeConfiguration} holds the configuration of an edge server bridge, that is a remote
 * openHAB server which connects by itself to this server.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabEdgeConfiguration {
    public static final String PUBLIC_KEY = "publicKey";

    public String publicKey = "";
    public int maxMessageSize = 32;
}
