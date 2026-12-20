package com.cybnexis.collector.ipfix;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class IpfixParser {
    private final TemplateCache templates;
    private final IpfixMetrics metrics;

    public IpfixParser(TemplateCache templates, IpfixMetrics metrics) {
        this.templates = templates;
        this.metrics = metrics;
    }

    public IpfixMessage parse(byte[] datagram, String sourceAddress) {
        if (datagram == null || datagram.length < 16) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        ByteBuffer buffer = ByteBuffer.wrap(datagram).order(ByteOrder.BIG_ENDIAN);
        int version = buffer.getShort() & 0xffff;
        int messageLength = buffer.getShort() & 0xffff;
        if (version != 10 || messageLength < 16
                || messageLength > datagram.length) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        long exportTime = Integer.toUnsignedLong(buffer.getInt());
        long sequence = Integer.toUnsignedLong(buffer.getInt());
        long observationDomain = Integer.toUnsignedLong(buffer.getInt());
        ExporterKey key = new ExporterKey(sourceAddress, observationDomain);
        List<NormalizedIpfixEvent> records = new ArrayList<>();
        int dataRecordCount = 0;
        boolean sequenceCountKnown = true;
        int position = 16;
        Map<Integer, IpfixTemplate> localTemplates = new LinkedHashMap<>();
        List<Integer> localWithdrawals = new ArrayList<>();
        while (position < messageLength) {
            if (position + 4 > messageLength) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            int setId = ((datagram[position] & 0xff) << 8)
                    | (datagram[position + 1] & 0xff);
            int setLength = ((datagram[position + 2] & 0xff) << 8)
                    | (datagram[position + 3] & 0xff);
            if (setLength < 4 || setLength > messageLength - position) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            int setEnd = position + setLength;
            if (setId == 2) {
                TemplateSetParse result = parseTemplateSet(
                        datagram, position + 4, setEnd, key, false);
                if (!result.valid()) {
                    return null;
                }
                localTemplates.putAll(result.templates());
                for (int withdrawn : result.withdrawals()) {
                    localTemplates.remove(withdrawn);
                    localWithdrawals.add(withdrawn);
                }
            } else if (setId == 3) {
                TemplateSetParse result = parseTemplateSet(
                        datagram, position + 4, setEnd, key, true);
                if (!result.valid()) {
                    return null;
                }
                localTemplates.putAll(result.templates());
                for (int withdrawn : result.withdrawals()) {
                    localTemplates.remove(withdrawn);
                    localWithdrawals.add(withdrawn);
                }
            } else if (setId >= 256) {
                IpfixTemplate template = localTemplates.get(setId);
                if (template == null) template = templates.get(key, setId);
                if (template == null) {
                    metrics.unknownTemplates.incrementAndGet();
                    metrics.malformedMessages.incrementAndGet();
                    return null;
                }
                if (template.optionsTemplate()) {
                    Integer count = countOptionsRecords(
                            datagram, position + 4, setEnd, template);
                    if (count == null) {
                        metrics.malformedMessages.incrementAndGet();
                        return null;
                    }
                    dataRecordCount += count;
                } else {
                    Integer count = parseDataSet(
                            datagram, position + 4, setEnd, template,
                            key, exportTime, sequence, dataRecordCount, records);
                    if (count == null) {
                        return null;
                    }
                    dataRecordCount += count;
                }
            } else {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            position = setEnd;
        }
        try {
            templates.putAll(key, localTemplates, localWithdrawals);
            metrics.templateMessages.addAndGet(localTemplates.size());
            metrics.decodedRecords.addAndGet(records.size());
        } catch (IllegalStateException ex) {
            metrics.malformedMessages.incrementAndGet();
            return null;
        }
        return new IpfixMessage(exportTime, sequence, observationDomain,
                records, dataRecordCount, sequenceCountKnown);
    }

    private TemplateSetParse parseTemplateSet(byte[] datagram, int start, int end,
                                               ExporterKey key, boolean options) {
        Map<Integer, IpfixTemplate> templates = new LinkedHashMap<>();
        List<Integer> withdrawals = new ArrayList<>();
        int position = start;
        while (position + 4 <= end) {
            int templateId = u16(datagram, position);
            int fieldCount = u16(datagram, position + 2);
            position += 4;
            if (templateId < 256) {
                metrics.malformedMessages.incrementAndGet();
                return TemplateSetParse.invalid();
            }
            if (fieldCount == 0) {
                withdrawals.add(templateId);
                continue;
            }
            if (fieldCount > 100) {
                metrics.malformedMessages.incrementAndGet();
                return TemplateSetParse.invalid();
            }
            int scopeCount = 0;
            if (options) {
                if (position + 2 > end) {
                    metrics.malformedMessages.incrementAndGet();
                    return TemplateSetParse.invalid();
                }
                scopeCount = u16(datagram, position);
                position += 2;
                if (scopeCount > fieldCount) {
                    metrics.malformedMessages.incrementAndGet();
                    return TemplateSetParse.invalid();
                }
            }
            List<IpfixField> fields = new ArrayList<>(fieldCount);
            for (int i = 0; i < fieldCount; i++) {
                if (position + 4 > end) {
                    metrics.malformedMessages.incrementAndGet();
                    return TemplateSetParse.invalid();
                }
                int rawElement = u16(datagram, position);
                int length = u16(datagram, position + 2);
                position += 4;
                boolean enterprise = (rawElement & 0x8000) != 0;
                int elementId = rawElement & 0x7fff;
                long enterpriseNumber = 0;
                if (enterprise) {
                    if (position + 4 > end || length < 0) {
                        metrics.malformedMessages.incrementAndGet();
                        return TemplateSetParse.invalid();
                    }
                    enterpriseNumber = u32(datagram, position);
                    position += 4;
                }
                if (length < 1 || length > 65535) {
                    metrics.malformedMessages.incrementAndGet();
                    return TemplateSetParse.invalid();
                }
                fields.add(new IpfixField(elementId, length,
                        enterprise, enterpriseNumber));
            }
            templates.put(templateId, new IpfixTemplate(
                    templateId, fields, Instant.now(), options));
        }
        if (position != end) {
            metrics.malformedMessages.incrementAndGet();
            return TemplateSetParse.invalid();
        }
        return TemplateSetParse.valid(templates, withdrawals);
    }

    private Integer parseDataSet(byte[] datagram, int start, int end,
                                 IpfixTemplate template, ExporterKey key,
                                 long exportTime, long sequence,
                                 int priorRecordCount,
                                 List<NormalizedIpfixEvent> records) {
        int position = start;
        int dataRecordCount = 0;
        List<NormalizedIpfixEvent> parsedRecords = new ArrayList<>();
        while (position < end) {
            Map<Integer, Object> values = new LinkedHashMap<>();
            boolean valid = true;
            for (IpfixField field : template.fields()) {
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
                if (length < 0 || position + length > end) {
                    valid = false;
                    break;
                }
                if (field.enterprise()) {
                    position += length;
                    continue;
                }
                byte[] value = new byte[length];
                System.arraycopy(datagram, position, value, 0, length);
                position += length;
                values.put(field.informationElementId(), decodePrimitive(
                        field.informationElementId(), value));
            }
            if (!valid) {
                metrics.malformedMessages.incrementAndGet();
                return null;
            }
            long recordSequence = (sequence + priorRecordCount + dataRecordCount)
                    & 0xffff_ffffL;
            NormalizedIpfixEvent event = normalize(values, key,
                    exportTime, recordSequence);
            if (event != null) {
                parsedRecords.add(event);
            }
            dataRecordCount++;
        }
        records.addAll(parsedRecords);
        return dataRecordCount;
    }

    private Integer countOptionsRecords(byte[] datagram, int start, int end,
                                       IpfixTemplate template) {
        int recordLength = 0;
        for (IpfixField field : template.fields()) {
            if (field.length() == 65535
                    || field.length() > Integer.MAX_VALUE - recordLength) {
                return null;
            }
            recordLength = Math.addExact(recordLength, field.length());
        }
        if (recordLength <= 0 || (end - start) % recordLength != 0) {
            return null;
        }
        return (end - start) / recordLength;
    }

    private Object decodePrimitive(int elementId, byte[] value) {
        if (elementId == 8 || elementId == 12) {
            if (value.length == 4) {
                return ipv4(value);
            }
        }
        if (elementId == 27 || elementId == 28) {
            if (value.length == 16) {
                return ipv6(value);
            }
        }
        if (value.length <= 8) {
            long unsigned = 0;
            for (byte b : value) {
                unsigned = (unsigned << 8) | (b & 0xffL);
            }
            return unsigned;
        }
        return new String(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private NormalizedIpfixEvent normalize(Map<Integer, Object> values,
                                           ExporterKey key,
                                           long exportTime,
                                           long sequence) {
        String source = firstString(values, 8, 27);
        String destination = firstString(values, 12, 28);
        if (source == null || destination == null) return null;
        Integer sourcePort = integer(values, 7);
        Integer destinationPort = integer(values, 11);
        if (sourcePort == null) sourcePort = 0;
        if (destinationPort == null) destinationPort = 0;
        Long protocolNumber = unsigned(values, 4);
        String protocol = protocolNumber == null ? "OTHER"
                : protocolName(protocolNumber.intValue());
        Long packets = unsigned(values, 2);
        if (packets == null) packets = unsigned(values, 312);
        Long bytes = unsigned(values, 1);
        if (bytes == null) bytes = unsigned(values, 314);
        Instant occurred = occurredAt(values, exportTime);
        Instant received = Instant.now();
        Map<String, String> quality = new LinkedHashMap<>();
        quality.put("ipfixExportTime", Instant.ofEpochSecond(exportTime).toString());
        quality.put("observationDomainId", Long.toString(key.observationDomainId()));
        quality.put("sequenceNumber", Long.toString(sequence));
        Long bootEpochMillis = unsigned(values, 160);
        if (bootEpochMillis != null) {
            quality.put("bootEpochMillis", Long.toString(bootEpochMillis));
        }
        String eventId = "ipfix:" + key.sourceAddress() + ":"
                + key.observationDomainId() + ":" + sequence + ":"
                + exportTime + ":"
                + (bootEpochMillis == null ? "unknown-epoch"
                        : Long.toString(bootEpochMillis)) + ":"
                + HexFormat.encode(values);
        return new NormalizedIpfixEvent(
                sha256(eventId),
                key.sourceAddress(), key.observationDomainId(), sequence, exportTime,
                bootEpochMillis,
                occurred, received, source, destination, sourcePort,
                destinationPort, protocol, packets, bytes,
                samplingMetadata(values), quality);
    }

    private Instant occurredAt(Map<Integer, Object> values, long exportTime) {
        Long milliseconds = unsigned(values, 152);
        if (milliseconds != null) return Instant.ofEpochMilli(milliseconds);
        Long seconds = unsigned(values, 150);
        if (seconds != null) return Instant.ofEpochSecond(seconds);
        return Instant.ofEpochSecond(exportTime);
    }

    private String samplingMetadata(Map<Integer, Object> values) {
        Long interval = unsigned(values, 34);
        Long algorithm = unsigned(values, 35);
        if (interval == null && algorithm == null) return null;
        return "{\"interval\":" + interval + ",\"algorithm\":" + algorithm + "}";
    }

    private String protocolName(int protocol) {
        return switch (protocol) {
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 1 -> "ICMP";
            default -> "OTHER";
        };
    }

    private String firstString(Map<Integer, Object> values, int... ids) {
        for (int id : ids) {
            Object value = values.get(id);
            if (value instanceof String text && !text.isBlank()) return text;
        }
        return null;
    }

    private Integer integer(Map<Integer, Object> values, int id) {
        Long value = unsigned(values, id);
        return value == null ? null : value.intValue();
    }

    private Long unsigned(Map<Integer, Object> values, int id) {
        Object value = values.get(id);
        return value instanceof Long number ? number : null;
    }

    private String ipv4(byte[] value) {
        return (value[0] & 0xff) + "." + (value[1] & 0xff)
                + "." + (value[2] & 0xff) + "." + (value[3] & 0xff);
    }

    private String ipv6(byte[] value) {
        try {
            return InetAddress.getByAddress(value).getHostAddress();
        } catch (Exception ex) {
            return null;
        }
    }

    private int u16(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
    }

    private long u32(byte[] bytes, int offset) {
        return ((long) (bytes[offset] & 0xff) << 24)
                | ((long) (bytes[offset + 1] & 0xff) << 16)
                | ((long) (bytes[offset + 2] & 0xff) << 8)
                | (bytes[offset + 3] & 0xff);
    }

    private String sha256(String value) {
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            return java.util.HexFormat.of().formatHex(
                    digest.digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable.", ex);
        }
    }

    public record IpfixMessage(long exportTime, long sequenceNumber,
                               long observationDomainId,
                               List<NormalizedIpfixEvent> records,
                               int dataRecordCount,
                               boolean sequenceCountKnown) {}

    private record TemplateSetParse(
            boolean valid,
            Map<Integer, IpfixTemplate> templates,
            List<Integer> withdrawals) {
        private static TemplateSetParse invalid() {
            return new TemplateSetParse(false, Map.of(), List.of());
        }
        private static TemplateSetParse valid(
                Map<Integer, IpfixTemplate> templates,
                List<Integer> withdrawals) {
            return new TemplateSetParse(true, templates, List.copyOf(withdrawals));
        }
    }

    private static final class HexFormat {
        static String encode(Map<Integer, Object> values) {
            StringBuilder result = new StringBuilder();
            values.forEach((key, value) -> result.append(key).append('=')
                    .append(value).append('|'));
            return result.toString();
        }
    }
}
