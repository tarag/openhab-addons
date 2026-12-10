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

import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabEvent;
import org.openhab.core.events.Event;
import org.openhab.core.events.EventSubscriber;
import org.openhab.core.items.events.GroupItemStateChangedEvent;
import org.openhab.core.items.events.ItemAddedEvent;
import org.openhab.core.items.events.ItemRemovedEvent;
import org.openhab.core.items.events.ItemStateChangedEvent;
import org.openhab.core.items.events.ItemStateEvent;
import org.openhab.core.items.events.ItemUpdatedEvent;
import org.openhab.core.thing.events.ChannelDescriptionChangedEvent;
import org.openhab.core.thing.events.ChannelTriggeredEvent;
import org.openhab.core.thing.events.ThingAddedEvent;
import org.openhab.core.thing.events.ThingRemovedEvent;
import org.openhab.core.thing.events.ThingStatusInfoChangedEvent;
import org.osgi.service.component.annotations.Component;

import com.google.gson.Gson;

/**
 * The {@link RemoteopenhabTunnelEventForwarder} forwards, on an edge server, the events of this server to the
 * tunnels whose central server asked for the events.
 *
 * Only the event types processed by the binding on a central server are forwarded, whatever the central server
 * asks for.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
@Component(service = { EventSubscriber.class, RemoteopenhabTunnelEventForwarder.class })
public class RemoteopenhabTunnelEventForwarder implements EventSubscriber {

    /**
     * A tunnel receiving the forwarded events.
     */
    public interface Sink {
        /**
         * Must not block.
         *
         * @param event the event as a JSON object having the same properties as in the event stream of the REST API
         */
        void sendEvent(String event);
    }

    private static final Set<String> FORWARDED_EVENT_TYPES = Set.of(ItemStateEvent.TYPE, ItemStateChangedEvent.TYPE,
            GroupItemStateChangedEvent.TYPE, ItemAddedEvent.TYPE, ItemRemovedEvent.TYPE, ItemUpdatedEvent.TYPE,
            ThingStatusInfoChangedEvent.TYPE, ThingAddedEvent.TYPE, ThingRemovedEvent.TYPE, ChannelTriggeredEvent.TYPE,
            ChannelDescriptionChangedEvent.TYPE);

    private final Gson gson = new Gson();
    private final Set<Sink> sinks = new CopyOnWriteArraySet<>();

    public void addSink(Sink sink) {
        sinks.add(sink);
    }

    public void removeSink(Sink sink) {
        sinks.remove(sink);
    }

    @Override
    public Set<String> getSubscribedEventTypes() {
        return FORWARDED_EVENT_TYPES;
    }

    @Override
    public void receive(Event event) {
        if (sinks.isEmpty()) {
            return;
        }
        RemoteopenhabEvent dto = new RemoteopenhabEvent();
        dto.type = event.getType();
        dto.topic = event.getTopic();
        dto.payload = event.getPayload();
        String json = gson.toJson(dto);
        sinks.forEach(sink -> sink.sendEvent(json));
    }
}
