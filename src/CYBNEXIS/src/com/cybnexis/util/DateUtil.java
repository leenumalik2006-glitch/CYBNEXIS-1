package com.cybnexis.util;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class DateUtil {
    public static final DateTimeFormatter DISPLAY  = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    public static final DateTimeFormatter SHORT    = DateTimeFormatter.ofPattern("MM-dd HH:mm");
    public static final DateTimeFormatter DATE_ONLY= DateTimeFormatter.ofPattern("yyyy-MM-dd");

    private DateUtil() {}

    public static String format(LocalDateTime dt) {
        return dt == null ? "-" : dt.format(DISPLAY);
    }

    public static String formatShort(LocalDateTime dt) {
        return dt == null ? "-" : dt.format(SHORT);
    }

    public static Timestamp toTimestamp(LocalDateTime dt) {
        return dt == null ? null : Timestamp.valueOf(dt);
    }

    public static LocalDateTime fromTimestamp(Timestamp ts) {
        return ts == null ? null : ts.toLocalDateTime();
    }
}
