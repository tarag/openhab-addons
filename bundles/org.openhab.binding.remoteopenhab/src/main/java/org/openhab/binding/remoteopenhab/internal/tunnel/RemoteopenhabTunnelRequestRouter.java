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

import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.remoteopenhab.internal.RemoteopenhabBindingConstants;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabChannel;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabCommandDescription;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabCommandOption;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabItem;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabStateDescription;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabStateOption;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabStatusInfo;
import org.openhab.binding.remoteopenhab.internal.data.RemoteopenhabThing;
import org.openhab.core.OpenHAB;
import org.openhab.core.events.EventPublisher;
import org.openhab.core.i18n.LocaleProvider;
import org.openhab.core.i18n.TimeZoneProvider;
import org.openhab.core.io.rest.RESTConstants;
import org.openhab.core.items.GroupItem;
import org.openhab.core.items.Item;
import org.openhab.core.items.ItemRegistry;
import org.openhab.core.items.events.ItemEventFactory;
import org.openhab.core.library.items.DateTimeItem;
import org.openhab.core.library.types.DateTimeType;
import org.openhab.core.thing.Channel;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingRegistry;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.types.Command;
import org.openhab.core.types.CommandDescription;
import org.openhab.core.types.StateDescription;
import org.openhab.core.types.TypeParser;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * The {@link RemoteopenhabTunnelRequestRouter} answers, on an edge server, the requests received from a central
 * server through a tunnel.
 *
 * The requests use the vocabulary of the openHAB REST API, but they are not forwarded to the REST API of this
 * server: only the requests needed by the binding are supported and they are answered from the registries, with
 * the properties used by the binding.
 *
 * @author Gautier Taravella - Initial contribution
 */
@NonNullByDefault
@Component(service = RemoteopenhabTunnelRequestRouter.class)
public class RemoteopenhabTunnelRequestRouter {

    private static final String METHOD_GET = "GET";
    private static final String METHOD_POST = "POST";
    private static final String SEGMENT_ROOT = "rest";
    private static final String SEGMENT_ITEMS = "items";
    private static final String SEGMENT_STATE = "state";
    private static final String SEGMENT_THINGS = "things";
    private static final String SEGMENT_EVENTS = "events";
    private static final String PARAMETER_FIELDS = "fields=";
    private static final String FIELD_GROUP_TYPE = "groupType";
    private static final String FIELD_STATE = "state";
    private static final String FIELD_STATE_DESCRIPTION = "stateDescription";
    private static final String FIELD_COMMAND_DESCRIPTION = "commandDescription";

    private record Response(int status, @Nullable String body) {
        static Response status(int status) {
            return new Response(status, null);
        }

        static Response ok(@Nullable String body) {
            return new Response(HttpURLConnection.HTTP_OK, body);
        }
    }

    private final Logger logger = LoggerFactory.getLogger(RemoteopenhabTunnelRequestRouter.class);

    private final Gson gson = new Gson();
    private final ItemRegistry itemRegistry;
    private final ThingRegistry thingRegistry;
    private final EventPublisher eventPublisher;
    private final LocaleProvider localeProvider;
    private final TimeZoneProvider timeZoneProvider;
    private final RemoteopenhabTunnelEventForwarder eventForwarder;

    @Activate
    public RemoteopenhabTunnelRequestRouter(final @Reference ItemRegistry itemRegistry,
            final @Reference ThingRegistry thingRegistry, final @Reference EventPublisher eventPublisher,
            final @Reference LocaleProvider localeProvider, final @Reference TimeZoneProvider timeZoneProvider,
            final @Reference RemoteopenhabTunnelEventForwarder eventForwarder) {
        this.itemRegistry = itemRegistry;
        this.thingRegistry = thingRegistry;
        this.eventPublisher = eventPublisher;
        this.localeProvider = localeProvider;
        this.timeZoneProvider = timeZoneProvider;
        this.eventForwarder = eventForwarder;
    }

    /**
     * Answers a request of the central server.
     *
     * @param request the request
     * @param eventSink the tunnel which will receive the events of this server if the request asks for them
     * @param allowCommands false to refuse the commands to the items of this server
     * @return the response
     */
    public RemoteopenhabTunnelMessage route(RemoteopenhabTunnelMessage request,
            RemoteopenhabTunnelEventForwarder.Sink eventSink, boolean allowCommands) {
        Response response;
        try {
            response = route(request.method, request.path, request.body, eventSink, allowCommands);
        } catch (RuntimeException e) {
            // The central server must get an answer instead of waiting until its request expires
            logger.debug("Failed to answer the request {} {}", request.method, request.path, e);
            response = Response.status(HttpURLConnection.HTTP_INTERNAL_ERROR);
        }
        return RemoteopenhabTunnelMessage.response(request.id, response.status(), response.body());
    }

    /**
     * Stops sending the events of this server to a tunnel.
     */
    public void stopEvents(RemoteopenhabTunnelEventForwarder.Sink eventSink) {
        eventForwarder.removeSink(eventSink);
    }

    private Response route(@Nullable String method, @Nullable String path, @Nullable String body,
            RemoteopenhabTunnelEventForwarder.Sink eventSink, boolean allowCommands) {
        if (method == null || path == null) {
            return Response.status(HttpURLConnection.HTTP_BAD_REQUEST);
        }
        URI uri;
        try {
            uri = new URI(path);
        } catch (URISyntaxException e) {
            return Response.status(HttpURLConnection.HTTP_BAD_REQUEST);
        }
        String decodedPath = uri.getPath();
        List<String> segments = decodedPath == null ? List.of()
                : Arrays.stream(decodedPath.split("/")).filter(segment -> !segment.isEmpty()).toList();
        if (segments.isEmpty() || !SEGMENT_ROOT.equals(segments.get(0))) {
            return Response.status(HttpURLConnection.HTTP_NOT_FOUND);
        }
        String resource = segments.size() > 1 ? segments.get(1) : null;
        boolean get = METHOD_GET.equals(method);
        if (get && resource == null) {
            return Response.ok(getRoot());
        } else if (get && SEGMENT_ITEMS.equals(resource) && segments.size() == 2) {
            return Response.ok(getItems(uri.getQuery()));
        } else if (get && SEGMENT_ITEMS.equals(resource) && segments.size() == 4
                && SEGMENT_STATE.equals(segments.get(3))) {
            return getItemState(segments.get(2));
        } else if (METHOD_POST.equals(method) && SEGMENT_ITEMS.equals(resource) && segments.size() == 3) {
            return allowCommands ? sendItemCommand(segments.get(2), body)
                    : Response.status(HttpURLConnection.HTTP_FORBIDDEN);
        } else if (get && SEGMENT_THINGS.equals(resource) && segments.size() == 2) {
            return Response.ok(gson.toJson(thingRegistry.getAll().stream().map(this::mapThing).toList()));
        } else if (get && SEGMENT_THINGS.equals(resource) && segments.size() == 3) {
            return getThing(segments.get(2));
        } else if (get && SEGMENT_EVENTS.equals(resource) && segments.size() == 2) {
            eventForwarder.addSink(eventSink);
            return Response.ok(null);
        }
        return Response.status(HttpURLConnection.HTTP_NOT_FOUND);
    }

    private String getRoot() {
        JsonObject runtimeInfo = new JsonObject();
        runtimeInfo.addProperty("version", OpenHAB.getVersion());
        runtimeInfo.addProperty("buildString", OpenHAB.buildString());
        JsonObject root = new JsonObject();
        root.addProperty("version", RESTConstants.API_VERSION);
        // Without links, the central server derives the path of each resource from the root path
        root.add("links", new JsonArray());
        root.add("runtimeInfo", runtimeInfo);
        return gson.toJson(root);
    }

    private String getItems(@Nullable String query) {
        Set<String> fields = parseFields(query);
        Locale locale = localeProvider.getLocale();
        return gson.toJson(itemRegistry.getItems().stream().map(item -> mapItem(item, fields, locale)).toList());
    }

    private @Nullable Set<String> parseFields(@Nullable String query) {
        if (query != null) {
            for (String parameter : query.split("&")) {
                if (parameter.startsWith(PARAMETER_FIELDS)) {
                    return Set.of(parameter.substring(PARAMETER_FIELDS.length()).split(","));
                }
            }
        }
        return null;
    }

    private RemoteopenhabItem mapItem(Item item, @Nullable Set<String> fields, Locale locale) {
        RemoteopenhabItem dto = new RemoteopenhabItem();
        dto.name = item.getName();
        dto.type = item.getType();
        if (item instanceof GroupItem groupItem && isRequested(fields, FIELD_GROUP_TYPE)) {
            Item baseItem = groupItem.getBaseItem();
            if (baseItem != null) {
                dto.groupType = baseItem.getType();
            }
        }
        if (isRequested(fields, FIELD_STATE)) {
            dto.state = getState(item);
        }
        StateDescription stateDescription = isRequested(fields, FIELD_STATE_DESCRIPTION)
                ? item.getStateDescription(locale)
                : null;
        if (stateDescription != null) {
            RemoteopenhabStateDescription stateDescriptionDto = new RemoteopenhabStateDescription();
            String pattern = stateDescription.getPattern();
            stateDescriptionDto.pattern = pattern == null ? "" : pattern;
            stateDescriptionDto.readOnly = stateDescription.isReadOnly();
            List<RemoteopenhabStateOption> options = new ArrayList<>();
            stateDescription.getOptions().forEach(option -> {
                RemoteopenhabStateOption optionDto = new RemoteopenhabStateOption();
                optionDto.value = option.getValue();
                optionDto.label = orEmpty(option.getLabel());
                options.add(optionDto);
            });
            stateDescriptionDto.options = options;
            dto.stateDescription = stateDescriptionDto;
        }
        CommandDescription commandDescription = isRequested(fields, FIELD_COMMAND_DESCRIPTION)
                ? item.getCommandDescription(locale)
                : null;
        if (commandDescription != null) {
            RemoteopenhabCommandDescription commandDescriptionDto = new RemoteopenhabCommandDescription();
            List<RemoteopenhabCommandOption> options = new ArrayList<>();
            commandDescription.getCommandOptions().forEach(option -> {
                RemoteopenhabCommandOption optionDto = new RemoteopenhabCommandOption();
                optionDto.command = option.getCommand();
                optionDto.label = orEmpty(option.getLabel());
                options.add(optionDto);
            });
            commandDescriptionDto.commandOptions = options;
            dto.commandDescription = commandDescriptionDto;
        }
        return dto;
    }

    private boolean isRequested(@Nullable Set<String> fields, String field) {
        return fields == null || fields.contains(field);
    }

    // Same representation as the REST API, which expresses a date in the time zone of the server
    private String getState(Item item) {
        if (item instanceof DateTimeItem dateTimeItem) {
            DateTimeType dateTime = dateTimeItem.getStateAs(DateTimeType.class);
            if (dateTime != null) {
                return dateTime.toFullString(timeZoneProvider.getTimeZone());
            }
        }
        return item.getState().toFullString();
    }

    private Response getItemState(String itemName) {
        Item item = itemRegistry.get(itemName);
        return item == null ? Response.status(HttpURLConnection.HTTP_NOT_FOUND) : Response.ok(getState(item));
    }

    private Response sendItemCommand(String itemName, @Nullable String value) {
        Item item = itemRegistry.get(itemName);
        if (item == null) {
            return Response.status(HttpURLConnection.HTTP_NOT_FOUND);
        }
        Command command = value == null ? null : TypeParser.parseCommand(item.getAcceptedCommandTypes(), value);
        if (command == null) {
            return Response.status(HttpURLConnection.HTTP_BAD_REQUEST);
        }
        eventPublisher.post(ItemEventFactory.createCommandEvent(itemName, command,
                RemoteopenhabBindingConstants.TUNNEL_COMMAND_SOURCE));
        return Response.ok(null);
    }

    private Response getThing(String uid) {
        ThingUID thingUID;
        try {
            thingUID = new ThingUID(uid);
        } catch (IllegalArgumentException e) {
            return Response.status(HttpURLConnection.HTTP_NOT_FOUND);
        }
        Thing thing = thingRegistry.get(thingUID);
        return thing == null ? Response.status(HttpURLConnection.HTTP_NOT_FOUND)
                : Response.ok(gson.toJson(mapThing(thing)));
    }

    private RemoteopenhabThing mapThing(Thing thing) {
        RemoteopenhabThing dto = new RemoteopenhabThing();
        dto.uid = thing.getUID().getAsString();
        dto.label = orEmpty(thing.getLabel());
        ThingStatusInfo statusInfo = thing.getStatusInfo();
        RemoteopenhabStatusInfo statusInfoDto = new RemoteopenhabStatusInfo();
        statusInfoDto.status = statusInfo.getStatus().name();
        statusInfoDto.statusDetail = statusInfo.getStatusDetail().name();
        statusInfoDto.description = orEmpty(statusInfo.getDescription());
        dto.statusInfo = statusInfoDto;
        for (Channel channel : thing.getChannels()) {
            RemoteopenhabChannel channelDto = new RemoteopenhabChannel();
            channelDto.uid = channel.getUID().getAsString();
            channelDto.kind = channel.getKind().toString();
            channelDto.label = orEmpty(channel.getLabel());
            channelDto.description = orEmpty(channel.getDescription());
            dto.channels.add(channelDto);
        }
        return dto;
    }

    private String orEmpty(@Nullable String value) {
        return value == null ? "" : value;
    }
}
