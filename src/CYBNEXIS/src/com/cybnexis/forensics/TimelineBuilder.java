package com.cybnexis.forensics;

import com.cybnexis.dsa.CyberStack;
import com.cybnexis.dsa.MergeSort;
import com.cybnexis.model.Evidence;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.util.DateUtil;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Builds a chronological investigation timeline from evidence and events.
 * Uses MergeSort (stable) to order by timestamp.
 * Uses CyberStack to record investigation steps (push/pop for history).
 */
public class TimelineBuilder {

    public static class TimelineEntry {
        public final String        timestamp;
        public final String        type;       // "EVIDENCE" | "EVENT" | "STEP"
        public final String        summary;
        public final LocalDateTime rawTime;

        public TimelineEntry(LocalDateTime time, String type, String summary) {
            this.rawTime   = time;
            this.timestamp = DateUtil.format(time);
            this.type      = type;
            this.summary   = summary;
        }
    }

    // Investigation step history (push = add step, pop = undo last)
    private final CyberStack<String> stepHistory = new CyberStack<>();

    public void pushStep(String stepDescription) {
        if (stepDescription == null || stepDescription.isBlank()) {
            throw new IllegalArgumentException("Investigation step is required.");
        }
        String step = stepDescription.trim();
        if (step.length() > 2000) {
            throw new IllegalArgumentException("Investigation step must be at most 2000 characters.");
        }
        stepHistory.push(step);
    }

    public String undoLastStep() {
        return stepHistory.isEmpty() ? null : stepHistory.pop();
    }

    public List<String> getAllSteps() {
        List<String> steps = new ArrayList<>();
        for (String s : stepHistory) steps.add(s);
        return steps;
    }

    /**
     * Build a sorted timeline from evidence and network events.
     * Uses custom MergeSort ordered by timestamp.
     */
    public List<TimelineEntry> build(List<Evidence> evidenceList, List<NetworkEvent> events) {
        List<TimelineEntry> entries = new ArrayList<>();
        if (evidenceList == null) evidenceList = List.of();
        if (events == null) events = List.of();

        for (Evidence ev : evidenceList) {
            entries.add(new TimelineEntry(ev.getCollectedAt(), "EVIDENCE",
                    "Evidence collected: " + ev.getTitle()));
        }

        for (NetworkEvent ne : events) {
            entries.add(new TimelineEntry(ne.getTimestamp(), "EVENT",
                    "[" + ne.getEventType() + "] " + ne.getSourceIp() + " → " + ne.getDestIp()
                    + ":" + ne.getDestPort()));
        }

        // Investigation steps from history stack
        int stepNum = 1;
        for (String step : stepHistory) {
            entries.add(new TimelineEntry(LocalDateTime.now(), "STEP",
                    "Step " + stepNum++ + ": " + step));
        }

        // Sort by timestamp using custom MergeSort
        MergeSort.sort(entries, (a, b) -> {
            if (a.rawTime == null) return b.rawTime == null ? 0 : -1;
            if (b.rawTime == null) return  1;
            return a.rawTime.compareTo(b.rawTime);
        });

        return entries;
    }
}
