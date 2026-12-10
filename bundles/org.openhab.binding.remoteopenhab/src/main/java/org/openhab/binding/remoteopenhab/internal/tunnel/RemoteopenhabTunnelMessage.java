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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;

/**
 * A message exchanged as a JSON text frame through the tunnel between an edge server and a central server.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelMessage {

    public static final int PROTOCOL_VERSION = 1;

    public static final String TYPE_CHALLENGE = "challenge";
    public static final String TYPE_AUTH = "auth";
    public static final String TYPE_WELCOME = "welcome";
    public static final String TYPE_PING = "ping";
    public static final String TYPE_PONG = "pong";
    public static final String TYPE_REQUEST = "request";
    public static final String TYPE_RESPONSE = "response";
    public static final String TYPE_EVENT = "event";

    public @Nullable String type;
    public @Nullable String nonce;
    public @Nullable String signature;
    public @Nullable Integer protocol;
    public @Nullable String instanceId;
    public @Nullable String version;
    public @Nullable Long id;
    public @Nullable String method;
    public @Nullable String path;
    public @Nullable Integer status;
    public @Nullable String body;
    public @Nullable Boolean more;

    public static RemoteopenhabTunnelMessage of(String type) {
        RemoteopenhabTunnelMessage message = new RemoteopenhabTunnelMessage();
        message.type = type;
        return message;
    }

    public static RemoteopenhabTunnelMessage challenge(String nonce) {
        RemoteopenhabTunnelMessage message = of(TYPE_CHALLENGE);
        message.nonce = nonce;
        return message;
    }

    public static RemoteopenhabTunnelMessage auth(String signature, @Nullable String instanceId,
            @Nullable String version) {
        RemoteopenhabTunnelMessage message = of(TYPE_AUTH);
        message.signature = signature;
        message.protocol = PROTOCOL_VERSION;
        message.instanceId = instanceId;
        message.version = version;
        return message;
    }

    public static RemoteopenhabTunnelMessage welcome() {
        RemoteopenhabTunnelMessage message = of(TYPE_WELCOME);
        message.protocol = PROTOCOL_VERSION;
        return message;
    }

    /**
     * Builds a request from the central server, expressed with the vocabulary of the openHAB REST API.
     */
    public static RemoteopenhabTunnelMessage request(long id, String method, String path, @Nullable String body) {
        RemoteopenhabTunnelMessage message = of(TYPE_REQUEST);
        message.id = id;
        message.method = method;
        message.path = path;
        message.body = body;
        return message;
    }

    public static RemoteopenhabTunnelMessage response(@Nullable Long id, int status, @Nullable String body) {
        RemoteopenhabTunnelMessage message = of(TYPE_RESPONSE);
        message.id = id;
        message.status = status;
        message.body = body;
        return message;
    }

    /**
     * Builds the notification of an event of the edge server.
     *
     * @param id an identifier of the event, unique for the tunnel
     * @param event the event as a JSON object having the same properties as in the event stream of the REST API
     */
    public static RemoteopenhabTunnelMessage event(long id, String event) {
        RemoteopenhabTunnelMessage message = of(TYPE_EVENT);
        message.id = id;
        message.body = event;
        return message;
    }

    /**
     * Splits a response or an event whose body is too long to be sent as a single frame.
     *
     * @param maxBodyLength the maximum number of characters of the body of each part
     * @return the parts to send in this order: they share the identifier of this message and all of them except the
     *         last one are marked as being followed by more parts
     */
    public List<RemoteopenhabTunnelMessage> split(int maxBodyLength) {
        String body = this.body;
        if (body == null || body.length() <= maxBodyLength) {
            return List.of(this);
        }
        List<RemoteopenhabTunnelMessage> parts = new ArrayList<>();
        int start = 0;
        while (start < body.length()) {
            int end = Math.min(start + maxBodyLength, body.length());
            // The two halves of a character outside the Basic Multilingual Plane cannot be encoded separately
            if (end < body.length() && Character.isHighSurrogate(body.charAt(end - 1))) {
                end--;
            }
            RemoteopenhabTunnelMessage part = of(Objects.requireNonNull(type));
            part.id = id;
            part.status = status;
            part.body = body.substring(start, end);
            part.more = end < body.length() ? Boolean.TRUE : null;
            parts.add(part);
            start = end;
        }
        return parts;
    }

    /**
     * Parses a received frame.
     *
     * @return the message, or null if the frame is not a JSON object having a type
     */
    public static @Nullable RemoteopenhabTunnelMessage parse(Gson gson, String frame) {
        try {
            RemoteopenhabTunnelMessage message = gson.fromJson(frame, RemoteopenhabTunnelMessage.class);
            return message == null || message.type == null ? null : message;
        } catch (JsonSyntaxException e) {
            return null;
        }
    }
}
