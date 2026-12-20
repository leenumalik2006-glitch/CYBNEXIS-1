package com.cybnexis.collector.netflowv9;

import com.cybnexis.collector.ipfix.IpfixMetrics;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class NetflowV9Parser {
    private final NetflowV9TemplateCache templates;
    private final IpfixMetrics metrics;

    public NetflowV9Parser(NetflowV9TemplateCache templates, IpfixMetrics metrics) {
        this.templates = templates;
        this.metrics = metrics;
    }

    public NetflowV9Message parse(byte[] datagram, String sourceAddress) {
        if (datagram == null || datagram.length < 20) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        ByteBuffer buffer = ByteBuffer.wrap(datagram).order(ByteOrder.BIG_ENDIAN);
        int version = buffer.getShort() & 0xffff;
        int count = buffer.getShort() & 0xffff;
        if (version != 9 || count < 1) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        long uptime = Integer.toUnsignedLong(buffer.getInt());
        long unixSeconds = Integer.toUnsignedLong(buffer.getInt());
        long sequence = Integer.toUnsignedLong(buffer.getInt());
        long sourceId = Integer.toUnsignedLong(buffer.getInt());
        NetflowV9Key key = new NetflowV9Key(sourceAddress, sourceId);
        List<NormalizedNetflowV9Event> records = new ArrayList<>();
        Map<Integer, NetflowV9Template> localTemplates = new LinkedHashMap<>();
        int templateMessageCount = 0;
        int packetRecordCount = 0;
        int position = 20;
        int dataRecordCount = 0;
        while (position < datagram.length) {
            if (position + 4 > datagram.length) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            int flowsetId = u16(datagram, position);
            int length = u16(datagram, position + 2);
            if (length < 4 || length > datagram.length - position) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            int end = position + length;
            if (flowsetId == 0) {
                TemplateParse templatesResult =
                        parseTemplates(datagram, position + 4, end);
                if (!templatesResult.valid()) {
                    metrics.malformedMessages.incrementAndGet();
                    return null;
                }
                localTemplates.putAll(templatesResult.templates());
                templateMessageCount += templatesResult.templateMessageCount();
                packetRecordCount += templatesResult.templateMessageCount();
            } else if (flowsetId == 1) {
                OptionsParse optionsResult =
                        parseOptionsTemplates(datagram, position + 4, end);
                if (!optionsResult.valid()) {
                    metrics.malformedMessages.incrementAndGet();
                    return null;
                }
                packetRecordCount += optionsResult.recordCount();
            } else if (flowsetId >= 256) {
                NetflowV9Template template = localTemplates.get(flowsetId);
                if (template == null) template = templates.get(key, flowsetId);
                if (template == null) {
                    metrics.unknownTemplates.incrementAndGet();
                    metrics.malformedMessages.incrementAndGet();
                    return null;
                }
                Integer parsed = parseDataSet(
                        datagram, position + 4, end, template, key,
                        uptime, unixSeconds, sequence, records);
                if (parsed == null) return null;
                dataRecordCount += parsed;
                packetRecordCount += parsed;
            } else {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            position = end;
        }
        if (position != datagram.length) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        if (packetRecordCount != count) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        try {
            templates.applyChanges(key, localTemplates, java.util.Set.of(), false);
        } catch (IllegalStateException ex) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        metrics.templateMessages.addAndGet(templateMessageCount);
        metrics.decodedRecords.addAndGet(records.size());
        return new NetflowV9Message(
                unixSeconds, uptime, sequence, sourceId, records, dataRecordCount);
    }

    private TemplateParse parseTemplates(byte[] datagram, int start, int end) {
        int position = start;
        Map<Integer, NetflowV9Template> additions = new LinkedHashMap<>();
        int templateMessageCount = 0;
        while (position < end) {
            if (position + 4 > end) return TemplateParse.invalidParse();
            int templateId = u16(datagram, position);
            int fieldCount = u16(datagram, position + 2);
            position += 4;
            if (templateId < 256 || fieldCount < 1 || fieldCount > 100) {
                return TemplateParse.invalidParse();
            }
            List<NetflowV9Field> fields = new ArrayList<>(fieldCount);
            for (int i = 0; i < fieldCount; i++) {
                if (position + 4 > end) return TemplateParse.invalidParse();
                int type = u16(datagram, position);
                int length = u16(datagram, position + 2);
                position += 4;
                if (type < 1 || length < 1 || length > 65535) {
                    return TemplateParse.invalidParse();
                }
                fields.add(new NetflowV9Field(type, length));
            }
            additions.put(templateId, new NetflowV9Template(
                    templateId, fields, Instant.now()));
            templateMessageCount++;
        }
        return TemplateParse.validParse(
                additions, templateMessageCount);
    }

    private OptionsParse parseOptionsTemplates(byte[] datagram, int start, int end) {
        int position = start;
        int recordCount = 0;
        while (position + 6 <= end) {
            int templateId = u16(datagram, position);
            int optionScopeLength = u16(datagram, position + 2);
            int optionLength = u16(datagram, position + 4);
            position += 6;
            int total = optionScopeLength + optionLength;
            if (templateId < 256 || total <= 0
                    || total % 4 != 0
                    || position + total > end) {
                return OptionsParse.invalidParse();
            }
            position += total;
            recordCount++;
        }
        if (position != end) return OptionsParse.invalidParse();
        return OptionsParse.validParse(recordCount);
    }

    private Integer parseDataSet(byte[] datagram, int start, int end,
                                 NetflowV9Template template,
                                 NetflowV9Key key, long uptime,
                                 long unixSeconds, long sequence,
                                 List<NormalizedNetflowV9Event> records) {
        int position = start;
        int recordCount = 0;
        List<NormalizedNetflowV9Event> parsed = new ArrayList<>();
        while (position < end) {
            Map<Integer, Object> values = new LinkedHashMap<>();
            boolean valid = true;
            for (NetflowV9Field field : template.fields()) {
                int length = field.length();
                if (length == 65535) {
                    if (position >= end) {
                        valid = false;
                        break;
                    }
                    int first = datagram[position++] & 0xff;
                    if (first < 255) {
                        length = first;
                    } else {
                        if (position + 2 > end) {
                            valid = false;
                            break;
                        }
                        length = u16(datagram, position);
                        position += 2;
                    }
                }
                if (length <= 0 || position + length > end) {
                    valid = false;
                    break;
                }
                byte[] value = new byte[length];
                System.arraycopy(datagram, position, value, 0, length);
                position += length;
                values.put(field.type(), decode(field.type(), value));
            }
            if (!valid) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            NormalizedNetflowV9Event event = normalize(
                    values, key, uptime, unixSeconds, sequence + recordCount);
            if (event != null) {
                parsed.add(event);
            }
            recordCount++;
        }
        records.addAll(parsed);
        return recordCount;
    }

    private NormalizedNetflowV9Event normalize(
            Map<Integer, Object> values, NetflowV9Key key,
            long uptime, long unixSeconds, long sequence) {
        String source = ipv4(values, 8);
        String destination = ipv4(values, 12);
        if (source == null || destination == null) return null;
        Integer sourcePort = integer(values, 7);
        Integer destinationPort = integer(values, 11);
        if (sourcePort == null) sourcePort = 0;
        if (destinationPort == null) destinationPort = 0;
        Long protocolNumber = unsigned(values, 4);
        String protocol = protocolNumber == null ? "OTHER"
                : switch (protocolNumber.intValue()) {
                    case 6 -> "TCP";
                    case 17 -> "UDP";
                    case 1 -> "ICMP";
                    default -> "OTHER";
                };
        Long packets = unsigned(values, 2);
        if (packets == null) packets = unsigned(values, 1);
        Long bytes = unsigned(values, 1);
        if (bytes == null) bytes = unsigned(values, 2);
        String eventId = "netflow-v9:" + key.exporterIp() + ":" + key.sourceId()
                + ":" + unixSeconds + ":" + uptime + ":" + sequence + ":"
                + source + ":" + destination + ":" + sourcePort + ":"
                + destinationPort;
        Map<String, String> quality = new LinkedHashMap<>();
        quality.put("exportProtocol", "NETFLOW_V9");
        quality.put("sourceId", Long.toString(key.sourceId()));
        quality.put("sequenceNumber", Long.toString(sequence));
        quality.put("unixSeconds", Long.toString(unixSeconds));
        quality.put("sysUptimeMillis", Long.toString(uptime));
        Instant occurred = Instant.ofEpochSecond(unixSeconds);
        Instant received = Instant.now();
        return new NormalizedNetflowV9Event(
                sha256(eventId), key.exporterIp(), key.sourceId(), sequence,
                unixSeconds, uptime, occurred, received, source, destination,
                sourcePort, destinationPort, protocol, packets, bytes, quality);
    }

    private Object decode(int type, byte[] value) {
        if ((type == 8 || type == 12) && value.length == 4) {
            return (value[0] & 0xff) + "." + (value[1] & 0xff)
                    + "." + (value[2] & 0xff) + "." + (value[3] & 0xff);
        }
        if (value.length <= 8) {
            long result = 0;
            for (byte b : value) result = (result << 8) | (b & 0xffL);
            return result;
        }
        return new String(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private String ipv4(Map<Integer, Object> values, int type) {
        Object value = values.get(type);
        return value instanceof String text ? text : null;
    }

    private Integer integer(Map<Integer, Object> values, int type) {
        Long value = unsigned(values, type);
        return value == null ? null : value.intValue();
    }

    private Long unsigned(Map<Integer, Object> values, int type) {
        Object value = values.get(type);
        return value instanceof Long number ? number : null;
    }

    private int u16(byte[] datagram, int position) {
        return ((datagram[position] & 0xff) << 8)
                | (datagram[position + 1] & 0xff);
    }

    private String sha256(String value) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable.", ex);
        }
    }

    public record NetflowV9Message(
            long unixSeconds,
            long uptime,
            long sequence,
            long sourceId,
            List<NormalizedNetflowV9Event> records,
            int dataRecordCount) {}

    public record TemplateParse(
            boolean valid,
            Map<Integer, NetflowV9Template> templates,
            int templateMessageCount) {
        static TemplateParse invalidParse() {
            return new TemplateParse(false, Map.of(), 0);
        }
        static TemplateParse validParse(
                Map<Integer, NetflowV9Template> templates,
                int templateMessageCount) {
            return new TemplateParse(true, Map.copyOf(templates),
                    templateMessageCount);
        }
    }

    public record OptionsParse(boolean valid, int recordCount) {
        static OptionsParse invalidParse() { return new OptionsParse(false, 0); }
        static OptionsParse validParse(int recordCount) {
            return new OptionsParse(true, recordCount);
        }
    }
}
