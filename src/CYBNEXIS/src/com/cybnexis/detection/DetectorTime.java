package com.cybnexis.detection;

import com.cybnexis.model.NetworkEvent;

import java.time.ZoneId;
import java.util.Objects;

final class DetectorTime {

    private DetectorTime() {}

    static long epochMillis(NetworkEvent event) {
        Objects.requireNonNull(event, "event");
        if (event.getTimestamp() == null) return System.currentTimeMillis();
        return event.getTimestamp().atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
    }
}
