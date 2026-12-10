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

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.atomic.AtomicBoolean;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.websocket.api.Session;
import org.eclipse.jetty.websocket.api.StatusCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import com.google.gson.Gson;

/**
 * Tests the establishment of a tunnel between {@link RemoteopenhabTunnelClientSocket} (edge server) and
 * {@link RemoteopenhabTunnelServerSocket} (central server), without any network.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelHandshakeTest {

    private static final String INSTANCE_ID = "5b6b3a3c-7a5f-4d0e-9f5e-0123456789ab";
    private static final String VERSION = "5.3.0";
    private static final String PING_FRAME = "{\"type\":\"ping\"}";
    private static final int PART_LENGTH = RemoteopenhabTunnelClientSocket.MAX_BODY_PART_LENGTH;
    private static final long MAX_MESSAGE_LENGTH = 3L * PART_LENGTH + 100;

    private final Gson gson = new Gson();
    private final KeyPair edgeKeyPair = RemoteopenhabTunnelKeys.generateKeyPair();
    private final ScheduledExecutorService scheduler = mock(ScheduledExecutorService.class);
    private final RemoteopenhabTunnelServerSocket.Listener serverListener = mock(
            RemoteopenhabTunnelServerSocket.Listener.class);
    private final RemoteopenhabTunnelClientSocket.Listener clientListener = mock(
            RemoteopenhabTunnelClientSocket.Listener.class);
    private final RemoteopenhabTunnelClientSocket.RequestHandler requestHandler = mock(
            RemoteopenhabTunnelClientSocket.RequestHandler.class);
    private final Session serverSession = mock(Session.class);
    private final Session clientSession = mock(Session.class);
    private final AtomicBoolean open = new AtomicBoolean(true);
    private final List<String> framesFromServer = new ArrayList<>();
    private final List<String> framesFromClient = new ArrayList<>();

    private final RemoteopenhabTunnelServerSocket serverSocket = new RemoteopenhabTunnelServerSocket(gson,
            edgeKeyPair.getPublic(), serverListener, scheduler, MAX_MESSAGE_LENGTH);
    private RemoteopenhabTunnelClientSocket clientSocket = newClientSocket(edgeKeyPair.getPrivate());

    @BeforeEach
    public void setUp() {
        doReturn(mock(ScheduledFuture.class)).when(scheduler).schedule(any(Runnable.class), anyLong(), any());
        doReturn(mock(ScheduledFuture.class)).when(scheduler).scheduleWithFixedDelay(any(Runnable.class), anyLong(),
                anyLong(), any());
        doAnswer(invocation -> {
            invocation.<Runnable> getArgument(0).run();
            return null;
        }).when(scheduler).execute(any());
        when(serverSession.isOpen()).thenAnswer(invocation -> open.get());
        when(clientSession.isOpen()).thenAnswer(invocation -> open.get());
        when(serverSession.getMaxTextMessageSize()).thenReturn(65536L);
        doAnswer(invocation -> {
            framesFromServer.add(invocation.getArgument(0));
            return null;
        }).when(serverSession).sendText(anyString(), any());
        doAnswer(invocation -> {
            framesFromClient.add(invocation.getArgument(0));
            return null;
        }).when(clientSession).sendText(anyString(), any());
        doAnswer(invocation -> {
            if (open.compareAndSet(true, false)) {
                serverSocket.onClose(invocation.getArgument(0), invocation.getArgument(1));
            }
            return null;
        }).when(serverSession).close(anyInt(), any(), any());
        doAnswer(invocation -> {
            if (open.compareAndSet(true, false)) {
                clientSocket.onClose(invocation.getArgument(0), invocation.getArgument(1));
            }
            return null;
        }).when(clientSession).close(anyInt(), any(), any());
    }

    @Test
    public void edgeWithRegisteredKeyEstablishesTunnel() {
        connect();

        verify(serverListener).onEdgeAuthenticated(serverSocket, INSTANCE_ID, VERSION);
        verify(clientListener).onTunnelEstablished(clientSocket);
        verify(serverSession).setIdleTimeout(RemoteopenhabTunnelServerSocket.IDLE_TIMEOUT);
        assertTrue(open.get());
    }

    @Test
    public void edgeWithAnotherKeyIsRejected() {
        clientSocket = newClientSocket(RemoteopenhabTunnelKeys.generateKeyPair().getPrivate());

        connect();

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(serverListener, never()).onEdgeAuthenticated(any(), any(), any());
        verify(serverListener, never()).onEdgeDisconnected(any());
        verify(clientListener, never()).onTunnelEstablished(any());
        verify(clientListener).onTunnelClosed(clientSocket);
    }

    @Test
    public void messageBeforeAuthenticationClosesTunnel() {
        serverSocket.onOpen(serverSession);

        serverSocket.onText(PING_FRAME);

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(serverListener, never()).onEdgeAuthenticated(any(), any(), any());
        assertEquals(1, framesFromServer.size(), "Only the challenge is expected from the central server");
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "not json", "null", "[]", "{}", "{\"type\":null}" })
    public void invalidFrameClosesTunnel(String frame) {
        serverSocket.onOpen(serverSession);

        serverSocket.onText(frame);

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(serverListener, never()).onEdgeAuthenticated(any(), any(), any());
    }

    @Test
    public void unsupportedProtocolVersionIsRejected() throws GeneralSecurityException {
        serverSocket.onOpen(serverSession);
        RemoteopenhabTunnelMessage challenge = Objects
                .requireNonNull(RemoteopenhabTunnelMessage.parse(gson, framesFromServer.get(0)));
        String nonce = Objects.requireNonNull(challenge.nonce);
        RemoteopenhabTunnelMessage auth = RemoteopenhabTunnelMessage
                .auth(RemoteopenhabTunnelKeys.sign(edgeKeyPair.getPrivate(), nonce), INSTANCE_ID, VERSION);
        auth.protocol = RemoteopenhabTunnelMessage.PROTOCOL_VERSION + 1;

        serverSocket.onText(gson.toJson(auth));

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(serverListener, never()).onEdgeAuthenticated(any(), any(), any());
    }

    @Test
    public void authenticationTimeoutClosesUnauthenticatedTunnel() {
        serverSocket.onOpen(serverSession);

        scheduledTask().run();

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
    }

    @Test
    public void authenticationTimeoutKeepsEstablishedTunnel() {
        connect();

        scheduledTask().run();

        assertTrue(open.get());
    }

    @Test
    public void heartbeatIsAnsweredByCentralServer() {
        connect();
        Runnable heartbeat = heartbeatTask();

        heartbeat.run();
        heartbeat.run();

        assertEquals(2, framesFromClient.stream().filter(PING_FRAME::equals).count());
        verify(clientSession, never()).disconnect();
    }

    @Test
    public void unansweredHeartbeatDisconnectsEdge() {
        connect();
        Runnable heartbeat = heartbeatTask();
        doNothing().when(clientSession).sendText(anyString(), any());

        heartbeat.run();
        verify(clientSession, never()).disconnect();
        heartbeat.run();

        verify(clientSession).disconnect();
    }

    @Test
    public void closedTunnelIsNotifiedOnceToEachEnd() {
        connect();

        serverSocket.close(StatusCode.NORMAL, "Closed by the test");
        clientSocket.onClose(StatusCode.NORMAL, "Closed by the test");
        serverSocket.onError(new IllegalStateException("Late error"));
        clientSocket.onError(new IllegalStateException("Late error"));

        verify(serverListener).onEdgeDisconnected(serverSocket);
        verify(clientListener).onTunnelClosed(clientSocket);
    }

    @Test
    public void closeRequestedWhileOpeningClosesTunnel() {
        clientSocket.close();

        clientSocket.onOpen(clientSession);

        verify(clientSession).close(eq(StatusCode.NORMAL), any(), any());
        verify(clientListener, never()).onTunnelEstablished(any());
    }

    @Test
    public void welcomeWithoutChallengeIsRejectedByEdge() {
        clientSocket.onOpen(clientSession);

        clientSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.welcome()));

        verify(clientSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(clientListener, never()).onTunnelEstablished(any());
    }

    @Test
    public void secondChallengeIsRejectedByEdge() {
        clientSocket.onOpen(clientSession);
        clientSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.challenge(RemoteopenhabTunnelKeys.newNonce())));

        clientSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.challenge(RemoteopenhabTunnelKeys.newNonce())));

        verify(clientSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        assertEquals(1, framesFromClient.size(), "Only one challenge must be signed");
    }

    @Test
    public void requestOfCentralServerIsAnsweredByEdge() throws Exception {
        when(requestHandler.handleRequest(any(), any())).thenAnswer(invocation -> {
            RemoteopenhabTunnelMessage request = invocation.getArgument(0);
            return RemoteopenhabTunnelMessage.response(request.id, 200, request.method + " " + request.path);
        });
        connect();

        CompletableFuture<RemoteopenhabTunnelMessage> response = serverSocket.request("GET", "/rest/items", null);

        assertTrue(response.isDone());
        assertEquals(200, response.get().status);
        assertEquals("GET /rest/items", response.get().body);
    }

    @Test
    public void requestFailsWhenTunnelIsNotEstablished() {
        serverSocket.onOpen(serverSession);

        CompletableFuture<RemoteopenhabTunnelMessage> response = serverSocket.request("GET", "/rest/items", null);

        assertTrue(response.isCompletedExceptionally());
        assertEquals(1, framesFromServer.size(), "Only the challenge is expected from the central server");
    }

    @Test
    public void pendingRequestFailsWhenTunnelIsClosed() {
        connectWithSilentEdge();
        CompletableFuture<RemoteopenhabTunnelMessage> response = serverSocket.request("GET", "/rest/items", null);
        assertFalse(response.isDone());

        serverSocket.onClose(StatusCode.NORMAL, "Closed by the test");

        assertTrue(response.isCompletedExceptionally());
    }

    @Test
    public void pendingRequestsAreLimited() {
        connectWithSilentEdge();
        for (int i = 0; i < RemoteopenhabTunnelServerSocket.MAX_PENDING_REQUESTS; i++) {
            assertFalse(serverSocket.request("GET", "/rest/items", null).isDone());
        }

        CompletableFuture<RemoteopenhabTunnelMessage> rejected = serverSocket.request("GET", "/rest/items", null);

        assertTrue(rejected.isCompletedExceptionally());
    }

    @Test
    public void cancelledRequestIsReleasedAndItsLateResponseIgnored() {
        connectWithSilentEdge();
        CompletableFuture<RemoteopenhabTunnelMessage> cancelled = serverSocket.request("GET", "/rest/items", null);
        RemoteopenhabTunnelMessage request = Objects.requireNonNull(
                RemoteopenhabTunnelMessage.parse(gson, framesFromServer.get(framesFromServer.size() - 1)));
        cancelled.cancel(false);
        for (int i = 0; i < RemoteopenhabTunnelServerSocket.MAX_PENDING_REQUESTS; i++) {
            assertFalse(serverSocket.request("GET", "/rest/items", null).isDone());
        }

        serverSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.response(request.id, 200, "late")));

        assertTrue(cancelled.isCancelled());
        assertTrue(open.get());
    }

    @Test
    public void requestBeforeEstablishmentIsRejectedByEdge() {
        clientSocket.onOpen(clientSession);

        clientSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.request(1, "GET", "/rest/items", null)));

        verify(clientSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(requestHandler, never()).handleRequest(any(), any());
    }

    @Test
    public void concurrentRequestsAreLimitedByEdge() {
        // The requests are accepted but never executed
        doNothing().when(scheduler).execute(any());
        connect();
        for (int i = 0; i < RemoteopenhabTunnelClientSocket.MAX_CONCURRENT_REQUESTS; i++) {
            assertFalse(serverSocket.request("GET", "/rest/items", null).isDone());
        }

        CompletableFuture<RemoteopenhabTunnelMessage> rejected = serverSocket.request("GET", "/rest/items", null);

        assertEquals(503, rejected.join().status);
    }

    @Test
    public void eventOfEdgeIsReceivedByCentralServer() {
        connect();

        clientSocket.sendEvent("{\"type\":\"ItemStateEvent\"}");

        verify(serverListener).onEdgeEvent(serverSocket, "{\"type\":\"ItemStateEvent\"}");
    }

    @Test
    public void eventIsNotSentBeforeEstablishment() {
        clientSocket.onOpen(clientSession);

        clientSocket.sendEvent("{\"type\":\"ItemStateEvent\"}");

        assertTrue(framesFromClient.isEmpty());
    }

    @Test
    public void eventBeforeAuthenticationClosesTunnel() {
        serverSocket.onOpen(serverSession);

        serverSocket.onText(gson.toJson(RemoteopenhabTunnelMessage.event(1, "{}")));

        verify(serverSession).close(eq(StatusCode.POLICY_VIOLATION), any(), any());
        verify(serverListener, never()).onEdgeEvent(any(), any());
    }

    @Test
    public void edgeNotSendingItsEventsFastEnoughDisconnects() {
        connect();
        // The frames are accepted but never written
        doNothing().when(clientSession).sendText(anyString(), any());
        for (int i = 0; i < RemoteopenhabTunnelClientSocket.MAX_PENDING_EVENTS; i++) {
            clientSocket.sendEvent("{}");
        }
        verify(clientSession, never()).disconnect();

        clientSocket.sendEvent("{}");

        verify(clientSession).disconnect();
    }

    @Test
    public void longResponseIsSentAsSeveralFrames() {
        String body = "x".repeat(3 * PART_LENGTH + 10);
        when(requestHandler.handleRequest(any(), any())).thenAnswer(invocation -> RemoteopenhabTunnelMessage
                .response(invocation.<RemoteopenhabTunnelMessage> getArgument(0).id, 200, body));
        connect();
        int framesBefore = framesFromClient.size();

        RemoteopenhabTunnelMessage response = serverSocket.request("GET", "/rest/items", null).join();

        assertEquals(4, framesFromClient.size() - framesBefore);
        assertEquals(200, response.status);
        assertEquals(body, response.body);
        assertNull(response.more);
    }

    @Test
    public void tooLongResponseFailsTheRequestAndKeepsTheTunnel() {
        when(requestHandler.handleRequest(any(), any())).thenAnswer(invocation -> {
            RemoteopenhabTunnelMessage request = invocation.getArgument(0);
            int length = "/big".equals(request.path) ? 4 * PART_LENGTH : 10;
            return RemoteopenhabTunnelMessage.response(request.id, 200, "x".repeat(length));
        });
        connect();

        CompletableFuture<RemoteopenhabTunnelMessage> tooLong = serverSocket.request("GET", "/big", null);
        CompletableFuture<RemoteopenhabTunnelMessage> next = serverSocket.request("GET", "/small", null);

        assertTrue(tooLong.isCompletedExceptionally());
        assertEquals("x".repeat(10), next.join().body);
        assertTrue(open.get());
    }

    @Test
    public void partsOfSeveralResponsesCanBeInterleaved() {
        connectWithSilentEdge();
        CompletableFuture<RemoteopenhabTunnelMessage> first = serverSocket.request("GET", "/first", null);
        CompletableFuture<RemoteopenhabTunnelMessage> second = serverSocket.request("GET", "/second", null);
        long firstId = lastRequestId() - 1;
        long secondId = lastRequestId();

        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(firstId, 200, "first "), true));
        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(secondId, 200, "second "), true));
        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(secondId, 200, "response"), false));
        assertFalse(first.isDone());
        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(firstId, 200, "response"), false));

        assertEquals("first response", first.join().body);
        assertEquals("second response", second.join().body);
    }

    @Test
    public void partsOfAnExpiredRequestDoNotUseTheMessageBudget() {
        connectWithSilentEdge();
        CompletableFuture<RemoteopenhabTunnelMessage> expired = serverSocket.request("GET", "/expired", null);
        long expiredId = lastRequestId();
        serverSocket
                .onText(part(RemoteopenhabTunnelMessage.response(expiredId, 200, "x".repeat(3 * PART_LENGTH)), true));
        expired.cancel(false);
        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(expiredId, 200, "x".repeat(PART_LENGTH)), true));

        CompletableFuture<RemoteopenhabTunnelMessage> next = serverSocket.request("GET", "/next", null);
        serverSocket.onText(
                part(RemoteopenhabTunnelMessage.response(lastRequestId(), 200, "x".repeat(3 * PART_LENGTH)), true));
        serverSocket.onText(part(RemoteopenhabTunnelMessage.response(lastRequestId(), 200, "end"), false));

        assertEquals(3 * PART_LENGTH + 3, Objects.requireNonNull(next.join().body).length());
    }

    @Test
    public void tooLongRequestIsNotSent() {
        connect();
        int framesBefore = framesFromServer.size();

        CompletableFuture<RemoteopenhabTunnelMessage> response = serverSocket.request("POST", "/rest/items/Text",
                "x".repeat(RemoteopenhabTunnelServerSocket.MAX_REQUEST_BODY_LENGTH + 1));

        assertTrue(response.isCompletedExceptionally());
        assertEquals(framesBefore, framesFromServer.size());
    }

    @Test
    public void longEventIsSentAsSeveralFrames() {
        connect();
        String event = "{\"payload\":\"" + "x".repeat(2 * PART_LENGTH) + "\"}";

        clientSocket.sendEvent(event);
        clientSocket.sendEvent("{}");

        verify(serverListener).onEdgeEvent(serverSocket, event);
        verify(serverListener).onEdgeEvent(serverSocket, "{}");
    }

    @Test
    public void tooLongEventIsIgnoredAndTheFollowingEventsAreReceived() {
        connect();

        clientSocket.sendEvent("x".repeat(4 * PART_LENGTH));
        clientSocket.sendEvent("{}");

        verify(serverListener, times(1)).onEdgeEvent(any(), any());
        verify(serverListener).onEdgeEvent(serverSocket, "{}");
        assertTrue(open.get());
    }

    private RemoteopenhabTunnelClientSocket newClientSocket(PrivateKey privateKey) {
        return new RemoteopenhabTunnelClientSocket(gson, privateKey, INSTANCE_ID, VERSION, clientListener,
                requestHandler, scheduler);
    }

    /**
     * Links both ends, so that a frame sent by one end is immediately received by the other end, then opens them.
     */
    private void connect() {
        doAnswer(invocation -> {
            framesFromServer.add(invocation.getArgument(0));
            clientSocket.onText(invocation.getArgument(0));
            return null;
        }).when(serverSession).sendText(anyString(), any());
        doAnswer(invocation -> {
            framesFromClient.add(invocation.getArgument(0));
            serverSocket.onText(invocation.getArgument(0));
            return null;
        }).when(clientSession).sendText(anyString(), any());
        doAnswer(invocation -> {
            if (open.compareAndSet(true, false)) {
                serverSocket.onClose(invocation.getArgument(0), invocation.getArgument(1));
                clientSocket.onClose(invocation.getArgument(0), invocation.getArgument(1));
            }
            return null;
        }).when(serverSession).close(anyInt(), any(), any());
        clientSocket.onOpen(clientSession);
        serverSocket.onOpen(serverSession);
    }

    /**
     * Establishes the tunnel, then makes the edge server stop receiving the frames of the central server.
     */
    private void connectWithSilentEdge() {
        connect();
        doAnswer(invocation -> {
            framesFromServer.add(invocation.getArgument(0));
            return null;
        }).when(serverSession).sendText(anyString(), any());
    }

    private long lastRequestId() {
        return Objects.requireNonNull(Objects.requireNonNull(
                RemoteopenhabTunnelMessage.parse(gson, framesFromServer.get(framesFromServer.size() - 1))).id);
    }

    private String part(RemoteopenhabTunnelMessage message, boolean more) {
        message.more = more ? Boolean.TRUE : null;
        return gson.toJson(message);
    }

    private Runnable scheduledTask() {
        ArgumentCaptor<Runnable> task = ArgumentCaptor.forClass(Runnable.class);
        verify(scheduler).schedule(task.capture(), anyLong(), any());
        return task.getValue();
    }

    private Runnable heartbeatTask() {
        ArgumentCaptor<Runnable> task = ArgumentCaptor.forClass(Runnable.class);
        verify(scheduler).scheduleWithFixedDelay(task.capture(), anyLong(), anyLong(), any());
        return task.getValue();
    }
}
