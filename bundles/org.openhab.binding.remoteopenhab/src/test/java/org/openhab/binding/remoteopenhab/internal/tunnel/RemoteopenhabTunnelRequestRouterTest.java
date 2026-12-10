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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.openhab.binding.remoteopenhab.internal.RemoteopenhabBindingConstants;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabItem;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabRestApi;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabStateDescription;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabStatusInfo;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabThing;
import org.openhab.core.OpenHAB;
import org.openhab.core.events.Event;
import org.openhab.core.events.EventPublisher;
import org.openhab.core.i18n.LocaleProvider;
import org.openhab.core.i18n.TimeZoneProvider;
import org.openhab.core.items.GroupItem;
import org.openhab.core.items.ItemRegistry;
import org.openhab.core.items.events.ItemCommandEvent;
import org.openhab.core.library.items.DateTimeItem;
import org.openhab.core.library.items.NumberItem;
import org.openhab.core.library.items.SwitchItem;
import org.openhab.core.library.types.DateTimeType;
import org.openhab.core.library.types.DecimalType;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingRegistry;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingTypeUID;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.thing.binding.builder.ThingBuilder;
import org.openhab.core.thing.binding.builder.ThingStatusInfoBuilder;
import org.openhab.core.thing.type.ChannelKind;
import org.openhab.core.types.StateDescriptionFragmentBuilder;
import org.openhab.core.types.StateOption;

import com.google.gson.Gson;

/**
 * Tests for {@link RemoteopenhabTunnelRequestRouter}.
 *
 * The responses are parsed with the classes used by the binding on a central server.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
public class RemoteopenhabTunnelRequestRouterTest {

    private static final ThingTypeUID THING_TYPE_UID = new ThingTypeUID("astro", "sun");
    private static final ThingUID THING_UID = new ThingUID(THING_TYPE_UID, "local");

    private final Gson gson = new Gson();
    private final ItemRegistry itemRegistry = mock(ItemRegistry.class);
    private final ThingRegistry thingRegistry = mock(ThingRegistry.class);
    private final EventPublisher eventPublisher = mock(EventPublisher.class);
    private final LocaleProvider localeProvider = mock(LocaleProvider.class);
    private final TimeZoneProvider timeZoneProvider = mock(TimeZoneProvider.class);
    private final RemoteopenhabTunnelEventForwarder eventForwarder = mock(RemoteopenhabTunnelEventForwarder.class);
    private final RemoteopenhabTunnelEventForwarder.Sink eventSink = mock(RemoteopenhabTunnelEventForwarder.Sink.class);

    private final RemoteopenhabTunnelRequestRouter router = new RemoteopenhabTunnelRequestRouter(itemRegistry,
            thingRegistry, eventPublisher, localeProvider, timeZoneProvider, eventForwarder);

    private final SwitchItem light = new SwitchItem("Light");
    private final NumberItem mode = new NumberItem("Mode");
    private final DateTimeItem sunrise = new DateTimeItem("Sunrise");
    private final GroupItem lights = new GroupItem("Lights", new SwitchItem("LightsBase"));
    private final GroupItem plainGroup = new GroupItem("PlainGroup");

    @BeforeEach
    public void setUp() {
        when(localeProvider.getLocale()).thenReturn(Locale.ENGLISH);
        when(timeZoneProvider.getTimeZone()).thenReturn(ZoneId.of("Europe/Paris"));

        light.setState(OnOffType.ON);
        mode.setState(new DecimalType(2));
        mode.setStateDescriptionService((itemName, locale) -> StateDescriptionFragmentBuilder.create().withPattern("%d")
                .withReadOnly(true).withOptions(List.of(new StateOption("1", "Day"), new StateOption("2", null)))
                .build().toStateDescription());
        sunrise.setState(new DateTimeType(ZonedDateTime.parse("2026-12-10T07:30:00Z")));
        when(itemRegistry.getItems()).thenReturn(List.of(light, mode, sunrise, lights, plainGroup));
        when(itemRegistry.get("Light")).thenReturn(light);
        when(itemRegistry.get("Sunrise")).thenReturn(sunrise);

        Thing thing = ThingBuilder.create(THING_TYPE_UID, THING_UID).withLabel("Sun")
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, "rise")).withKind(ChannelKind.TRIGGER)
                        .withLabel("Rise").build())
                .withChannel(ChannelBuilder.create(new ChannelUID(THING_UID, "elevation"), "Number").build()).build();
        thing.setStatusInfo(ThingStatusInfoBuilder.create(ThingStatus.OFFLINE, ThingStatusDetail.COMMUNICATION_ERROR)
                .withDescription("Unreachable").build());
        when(thingRegistry.getAll()).thenReturn(List.of(thing));
        when(thingRegistry.get(THING_UID)).thenReturn(thing);
    }

    @Test
    public void rootDescribesTheApiWithoutLinks() {
        RemoteopenhabTunnelMessage response;
        // The version of openHAB is read from its bundle, which does not exist in a unit test
        try (MockedStatic<OpenHAB> openHAB = mockStatic(OpenHAB.class)) {
            openHAB.when(OpenHAB::getVersion).thenReturn("5.3.0");
            openHAB.when(OpenHAB::buildString).thenReturn("Build #1");
            response = route("GET", "/rest/", null);
        }

        assertEquals(200, response.status);
        RemoteopenhabRestApi root = parse(response, RemoteopenhabRestApi.class);
        assertNotNull(root.version);
        assertEquals(0, root.links.length);
        assertEquals("5.3.0", Objects.requireNonNull(root.runtimeInfo).version);
    }

    @Test
    public void itemsAreReturnedWithTheRequestedFields() {
        RemoteopenhabTunnelMessage response = route("GET",
                "/rest/items?recursive=false&fields=name,type,groupType,state,stateDescription", null);

        assertEquals(200, response.status);
        RemoteopenhabItem[] items = parse(response, RemoteopenhabItem[].class);
        assertEquals(5, items.length);

        assertEquals("Light", items[0].name);
        assertEquals("Switch", items[0].type);
        assertEquals("ON", items[0].state);

        assertEquals("2", items[1].state);
        RemoteopenhabStateDescription stateDescription = Objects.requireNonNull(items[1].stateDescription);
        assertEquals("%d", stateDescription.pattern);
        assertTrue(stateDescription.readOnly);
        assertEquals("1", Objects.requireNonNull(stateDescription.options).get(0).value);
        assertEquals("Day", Objects.requireNonNull(stateDescription.options).get(0).label);
        assertEquals("", Objects.requireNonNull(stateDescription.options).get(1).label);

        assertEquals("2026-12-10T08:30:00.000+0100", items[2].state);

        assertEquals("Group", items[3].type);
        assertEquals("Switch", items[3].groupType);
        assertEquals("", items[4].groupType);
    }

    @Test
    public void fieldsNotRequestedAreOmitted() {
        RemoteopenhabTunnelMessage response = route("GET", "/rest/items?fields=name,type", null);

        RemoteopenhabItem[] items = parse(response, RemoteopenhabItem[].class);
        assertEquals("", items[0].state);
        assertNull(items[1].stateDescription);
        assertEquals("", items[3].groupType);
    }

    @Test
    public void itemStateIsReturnedAsPlainText() {
        assertEquals("ON", route("GET", "/rest/items/Light/state", null).body);
        assertEquals("2026-12-10T08:30:00.000+0100", route("GET", "/rest/items/Sunrise/state", null).body);
        assertEquals(404, route("GET", "/rest/items/Unknown/state", null).status);
    }

    @Test
    public void commandIsPostedToTheItem() {
        RemoteopenhabTunnelMessage response = route("POST", "/rest/items/Light", "OFF");

        assertEquals(200, response.status);
        ArgumentCaptor<Event> event = ArgumentCaptor.forClass(Event.class);
        verify(eventPublisher).post(event.capture());
        ItemCommandEvent commandEvent = (ItemCommandEvent) event.getValue();
        assertEquals("Light", commandEvent.getItemName());
        assertEquals(OnOffType.OFF, commandEvent.getItemCommand());
        assertEquals(RemoteopenhabBindingConstants.TUNNEL_COMMAND_SOURCE, commandEvent.getSource());
    }

    @ParameterizedTest
    @CsvSource(value = { "/rest/items/Light,NOT_A_COMMAND,400", "/rest/items/Light,,400",
            "/rest/items/Unknown,ON,404" })
    public void invalidCommandIsRejected(String path, @Nullable String command, int expectedStatus) {
        assertEquals(expectedStatus, route("POST", path, command).status);
        verify(eventPublisher, never()).post(any());
    }

    @Test
    public void commandIsRefusedWhenCommandsAreNotAllowed() {
        RemoteopenhabTunnelMessage response = router
                .route(RemoteopenhabTunnelMessage.request(1, "POST", "/rest/items/Light", "OFF"), eventSink, false);

        assertEquals(403, response.status);
        verify(eventPublisher, never()).post(any());
    }

    @Test
    public void thingsAreReturnedWithStatusAndChannels() {
        RemoteopenhabTunnelMessage response = route("GET", "/rest/things", null);

        assertEquals(200, response.status);
        RemoteopenhabThing[] things = parse(response, RemoteopenhabThing[].class);
        assertEquals(1, things.length);
        assertEquals("astro:sun:local", things[0].uid);
        assertEquals("Sun", things[0].label);
        RemoteopenhabStatusInfo statusInfo = Objects.requireNonNull(things[0].statusInfo);
        assertEquals("OFFLINE", statusInfo.status);
        assertEquals("COMMUNICATION_ERROR", statusInfo.statusDetail);
        assertEquals("Unreachable", statusInfo.description);
        assertEquals(2, things[0].channels.size());
        assertEquals("astro:sun:local:rise", things[0].channels.get(0).uid);
        assertEquals("TRIGGER", things[0].channels.get(0).kind);
        assertEquals("Rise", things[0].channels.get(0).label);
        assertEquals("STATE", things[0].channels.get(1).kind);
    }

    @Test
    public void thingIsReturnedByUid() {
        RemoteopenhabTunnelMessage response = route("GET", "/rest/things/astro:sun:local", null);

        assertEquals(200, response.status);
        assertEquals("astro:sun:local", parse(response, RemoteopenhabThing.class).uid);
        assertEquals(404, route("GET", "/rest/things/astro:sun:other", null).status);
        assertEquals(404, route("GET", "/rest/things/not-a-uid", null).status);
    }

    @Test
    public void eventsAreSentToTheTunnelOnceRequested() {
        verify(eventForwarder, never()).addSink(any());

        RemoteopenhabTunnelMessage response = route("GET", "/rest/events?topics=openhab/items/*/*,openhab/things/*/*",
                null);

        assertEquals(200, response.status);
        verify(eventForwarder).addSink(eventSink);

        router.stopEvents(eventSink);
        verify(eventForwarder).removeSink(eventSink);
    }

    @ParameterizedTest
    @CsvSource({ "GET,/rest/persistence/items,404", "GET,/rest/items/Light,404", "DELETE,/rest/items/Light,404",
            "PUT,/rest/items/Light/state,404", "POST,/rest/things,404", "GET,/other,404", "GET,/,404",
            "GET,/rest/../rest/items,404", "GET,/rest/items/a b,400", "GET,::,400" })
    public void unsupportedRequestIsRejected(String method, String path, int expectedStatus) {
        assertEquals(expectedStatus, route(method, path, "ON").status);
        verify(eventPublisher, never()).post(any());
        verify(eventForwarder, never()).addSink(any());
    }

    @Test
    public void incompleteRequestIsRejected() {
        RemoteopenhabTunnelMessage request = RemoteopenhabTunnelMessage.of(RemoteopenhabTunnelMessage.TYPE_REQUEST);
        request.id = 7L;

        RemoteopenhabTunnelMessage response = router.route(request, eventSink, true);

        assertEquals(400, response.status);
        assertEquals(7L, response.id);
    }

    @Test
    public void failureOfARegistryIsAnswered() {
        when(itemRegistry.getItems()).thenThrow(new IllegalStateException("Registry not available"));

        assertEquals(500, route("GET", "/rest/items", null).status);
    }

    private <T> T parse(RemoteopenhabTunnelMessage response, Class<T> type) {
        return Objects.requireNonNull(gson.fromJson(response.body, type));
    }

    private RemoteopenhabTunnelMessage route(String method, String path, @Nullable String body) {
        RemoteopenhabTunnelMessage response = router.route(RemoteopenhabTunnelMessage.request(1, method, path, body),
                eventSink, true);
        assertEquals(RemoteopenhabTunnelMessage.TYPE_RESPONSE, response.type);
        assertEquals(1L, response.id);
        return response;
    }
}
