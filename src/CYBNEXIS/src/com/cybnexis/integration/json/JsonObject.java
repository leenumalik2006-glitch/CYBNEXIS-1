package com.cybnexis.integration.json;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.ArrayList;

public final class JsonObject {

    private final Map<String, Object> values;

    JsonObject(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    public Object get(String name) {
        return values.get(name);
    }

    public String getString(String name) {
        Object value = values.get(name);
        return value instanceof String text ? text : null;
    }

    public Long getLong(String name) {
        Object value = values.get(name);
        if (value instanceof Number number) return number.longValue();
        if (value instanceof String text) {
            try {
                return Long.parseLong(text);
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    public Integer getInteger(String name) {
        Object value = values.get(name);
        if (value instanceof Number number) return number.intValue();
        if (value instanceof String text) {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    public Boolean getBoolean(String name) {
        Object value = values.get(name);
        return value instanceof Boolean bool ? bool : null;
    }

    public List<Object> getList(String name) {
        Object value = values.get(name);
        if (!(value instanceof List<?> list)) return null;
        List<Object> copy = new ArrayList<>();
        copy.addAll(list);
        return Collections.unmodifiableList(copy);
    }

    public Map<String, Object> values() {
        return values;
    }
}
