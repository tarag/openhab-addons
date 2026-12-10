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

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link RemoteopenhabTunnelMessage}.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelMessageTest {

    @Test
    public void shortMessageIsNotSplit() {
        RemoteopenhabTunnelMessage message = RemoteopenhabTunnelMessage.response(1L, 200, "12345");

        RemoteopenhabTunnelMessage withoutBody = RemoteopenhabTunnelMessage.response(1L, 404, null);

        assertEquals(List.of(message), message.split(5));
        assertEquals(List.of(withoutBody), withoutBody.split(5));
    }

    @Test
    public void longMessageIsSplitIntoOrderedParts() {
        List<RemoteopenhabTunnelMessage> parts = RemoteopenhabTunnelMessage.response(7L, 200, "1234567890ab").split(5);

        assertEquals(List.of("12345", "67890", "ab"), parts.stream().map(part -> part.body).toList());
        assertEquals(List.of(true, true, false), parts.stream().map(part -> Boolean.TRUE.equals(part.more)).toList());
        for (RemoteopenhabTunnelMessage part : parts) {
            assertEquals(RemoteopenhabTunnelMessage.TYPE_RESPONSE, part.type);
            assertEquals(7L, part.id);
            assertEquals(200, part.status);
        }
    }

    @Test
    public void characterMadeOfTwoCodeUnitsIsNotSplit() {
        String body = "abcd😀efgh😀";

        List<RemoteopenhabTunnelMessage> parts = RemoteopenhabTunnelMessage.event(1L, body).split(5);

        for (RemoteopenhabTunnelMessage part : parts) {
            String partBody = Objects.requireNonNull(part.body);
            assertTrue(partBody.length() <= 5);
            assertFalse(Character.isHighSurrogate(partBody.charAt(partBody.length() - 1)), partBody);
            assertFalse(Character.isLowSurrogate(partBody.charAt(0)), partBody);
        }
        assertEquals(body, parts.stream().map(part -> part.body).collect(Collectors.joining()));
    }
}
