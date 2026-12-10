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
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledExecutorService;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabItem;
import org.openhab.binding.remoteopenhab.internal.exceptions.RemoteopenhabException;
import org.openhab.binding.remoteopenhab.internal.listener.RemoteopenhabItemsDataListener;
import org.openhab.core.i18n.TranslationProvider;
import org.openhab.core.library.types.OnOffType;
import org.osgi.service.jakartars.client.SseEventSourceFactory;

import com.google.gson.Gson;

import jakarta.ws.rs.client.ClientBuilder;

/**
 * Tests for {@link RemoteopenhabTunnelRestClient}.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelRestClientTest {

    private static final String STATE_EVENT = """
            {"topic":"openhab/items/Light/state","payload":"{\\"type\\":\\"OnOff\\",\\"value\\":\\"ON\\"}",\
            "type":"ItemStateEvent"}""";

    private final ScheduledExecutorService scheduler = mock(ScheduledExecutorService.class);
    private final RemoteopenhabTunnelServerSocket socket = mock(RemoteopenhabTunnelServerSocket.class);
    private final RemoteopenhabItemsDataListener itemsListener = mock(RemoteopenhabItemsDataListener.class);
    private final List<Runnable> scheduledTasks = new ArrayList<>();

    private final RemoteopenhabTunnelRestClient client = new RemoteopenhabTunnelRestClient(mock(HttpClient.class),
            mock(ClientBuilder.class), mock(SseEventSourceFactory.class), new Gson(), mock(TranslationProvider.class),
            scheduler);

    @BeforeEach
    public void setUp() {
        doAnswer(invocation -> {
            scheduledTasks.add(invocation.getArgument(0));
            return null;
        }).when(scheduler).execute(any());
        client.addItemsDataListener(itemsListener);
        respond(200, null);
    }

    @Test
    public void requestsAreSentThroughTheTunnelWithTheRestVocabulary() throws RemoteopenhabException {
        client.setSocket(socket);
        respond(200, "[{\"name\":\"Light\",\"type\":\"Switch\",\"state\":\"ON\"}]");

        List<RemoteopenhabItem> items = client.getRemoteItems("name,type,state");

        verify(socket).request("GET", "/rest/items?recursive=false&fields=name,type,state", null);
        assertEquals(1, items.size());
        assertEquals("Light", items.get(0).name);
        assertEquals("ON", items.get(0).state);
    }

    @Test
    public void commandIsSentAsTheBodyOfThePostRequest() throws RemoteopenhabException {
        client.setSocket(socket);

        client.sendCommandToRemoteItem("Light", OnOffType.OFF);

        verify(socket).request("POST", "/rest/items/Light", "OFF");
    }

    @Test
    public void requestFailsWithoutTunnel() {
        assertThrows(RemoteopenhabException.class, () -> client.getRemoteItemState("Light"));

        verify(socket, never()).request(any(), any(), any());
    }

    @Test
    public void errorStatusFailsTheRequest() {
        client.setSocket(socket);
        respond(404, null);

        assertThrows(RemoteopenhabException.class, () -> client.getRemoteItemState("Unknown"));
    }

    @Test
    public void closedTunnelFailsTheRequest() {
        client.setSocket(socket);
        when(socket.request(any(), any(), any()))
                .thenReturn(CompletableFuture.failedFuture(new IOException("The tunnel is closed")));

        assertThrows(RemoteopenhabException.class, () -> client.getRemoteItemState("Light"));
    }

    @Test
    public void eventsAreProcessedOnceStarted() {
        client.setSocket(socket);

        client.onTunnelEvent(socket, STATE_EVENT);
        assertTrue(scheduledTasks.isEmpty(), "An event received before the start must be ignored");

        client.start();
        verify(socket).request("GET", "/rest/events", null);
        client.onTunnelEvent(socket, STATE_EVENT);
        client.onTunnelEvent(socket, STATE_EVENT);
        assertEquals(1, scheduledTasks.size(), "The pending events must be processed by a single task");
        verify(itemsListener, never()).onItemStateEvent(any(), any(), any(), anyBoolean());

        scheduledTasks.remove(0).run();

        verify(itemsListener, times(2)).onItemStateEvent("Light", "OnOff", "ON", false);
    }

    @Test
    public void eventsAreIgnoredAfterStopOrFromAnotherTunnel() {
        client.setSocket(socket);
        client.start();

        client.onTunnelEvent(mock(RemoteopenhabTunnelServerSocket.class), STATE_EVENT);
        client.stop(false);
        client.onTunnelEvent(socket, STATE_EVENT);

        assertTrue(scheduledTasks.isEmpty());
    }

    @Test
    public void pendingEventsAreDroppedWhenTheTunnelChanges() {
        client.setSocket(socket);
        client.start();
        client.onTunnelEvent(socket, STATE_EVENT);

        client.setSocket(null);
        scheduledTasks.remove(0).run();

        verify(itemsListener, never()).onItemStateEvent(any(), any(), any(), anyBoolean());
    }

    @Test
    public void invalidEventDoesNotStopTheFollowingEvents() {
        client.setSocket(socket);
        client.start();
        client.onTunnelEvent(socket, "not json");
        client.onTunnelEvent(socket, "{\"type\":\"ItemStateEvent\",\"topic\":\"openhab/items/Light/state\"}");
        client.onTunnelEvent(socket, STATE_EVENT);

        scheduledTasks.remove(0).run();

        verify(itemsListener).onItemStateEvent("Light", "OnOff", "ON", false);
    }

    @Test
    public void tunnelIsClosedWhenTooManyEventsArePending() {
        client.setSocket(socket);
        client.start();
        for (int i = 0; i < RemoteopenhabTunnelRestClient.MAX_PENDING_EVENTS; i++) {
            client.onTunnelEvent(socket, STATE_EVENT);
        }
        verify(socket, never()).close(anyInt(), any());

        client.onTunnelEvent(socket, STATE_EVENT);

        verify(socket).close(eq(StatusCode.POLICY_VIOLATION), any());
    }

    @Test
    public void tunnelIsClosedWhenEventsCannotBeRequested() {
        client.setSocket(socket);
        respond(503, null);

        client.start();
        client.onTunnelEvent(socket, STATE_EVENT);

        verify(socket).close(eq(StatusCode.SERVER_ERROR), any());
        assertTrue(scheduledTasks.isEmpty());
    }

    private void respond(int status, @Nullable String body) {
        when(socket.request(any(), any(), any())).thenAnswer(
                invocation -> CompletableFuture.completedFuture(RemoteopenhabTunnelMessage.response(1L, status, body)));
    }
}
