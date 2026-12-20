package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

import java.util.Map;

public sealed interface CentralProtocolContextDto
        permits CentralProtocolContextDto.Ipfix,
        CentralProtocolContextDto.NetflowV9,
        CentralProtocolContextDto.Syslog {

    String protocol();

    record Ipfix(
            String protocol,
            String exporterIdentity,
            String exporterAddress,
            Long observationDomainId,
            Long exporterSequence,
            String interfaceMetadata,
            String samplingMetadata,
            Map<String, Object> exportMetadata)
            implements CentralProtocolContextDto {}

    record NetflowV9(
            String protocol,
            String exporterIdentity,
            String exporterAddress,
            Long sourceId,
            Long exporterSequence,
            String interfaceMetadata,
            String samplingMetadata,
            Map<String, Object> exportMetadata)
            implements CentralProtocolContextDto {}

    record Syslog(
            String protocol,
            String exporterIdentity,
            String exporterAddress,
            String originalMessage,
            String facility,
            String protocolSeverity,
            String hostname,
            String applicationName,
            String processId,
            String messageId,
            String originalTimestamp,
            Boolean timestampFallback,
            String structuredData,
            Map<String, Object> protocolMetadata)
            implements CentralProtocolContextDto {}

    static CentralProtocolContextDto from(
            JsonObject event, JsonObject context) {
        String sourceKind = event.getString("sourceKind");
        String eventType = event.getString("eventType");
        String protocol = context.getString("protocol");
        if ("NETWORK_FLOW".equals(sourceKind)
                && "IPFIX_FLOW".equals(eventType)
                && "IPFIX".equals(protocol)) {
            return new Ipfix(
                    protocol, context.getString("exporterIdentity"),
                    context.getString("exporterAddress"),
                    context.getLong("observationDomainId"),
                    context.getLong("exporterSequence"),
                    context.getString("interfaceMetadata"),
                    context.getString("samplingMetadata"),
                    map(context.get("exportMetadata")));
        }
        if ("NETWORK_FLOW".equals(sourceKind)
                && "NETFLOW_V9_FLOW".equals(eventType)
                && "NETFLOW_V9".equals(protocol)) {
            return new NetflowV9(
                    protocol, context.getString("exporterIdentity"),
                    context.getString("exporterAddress"),
                    context.getLong("sourceId"),
                    context.getLong("exporterSequence"),
                    context.getString("interfaceMetadata"),
                    context.getString("samplingMetadata"),
                    map(context.get("exportMetadata")));
        }
        if ("SYSLOG".equals(sourceKind)
                && "SYSLOG_RFC5424".equals(eventType)
                && "SYSLOG_RFC5424".equals(protocol)) {
            return new Syslog(
                    protocol, context.getString("exporterIdentity"),
                    context.getString("exporterAddress"),
                    context.getString("originalMessage"),
                    context.getString("facility"),
                    context.getString("protocolSeverity"),
                    context.getString("hostname"),
                    context.getString("applicationName"),
                    context.getString("processId"),
                    context.getString("messageId"),
                    context.getString("originalTimestamp"),
                    context.getBoolean("timestampFallback"),
                    context.getString("structuredData"),
                    map(context.get("protocolMetadata")));
        }
        return null;
    }

    private static Map<String, Object> map(Object value) {
        return value instanceof JsonObject object ? object.values() : Map.of();
    }
}
