package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Custom generic Merge Sort — stable O(n log n).
 * Used for: sorting threat records by score, timeline events by timestamp,
 *           report rows, historical analytics.
 */
public class MergeSort {

    private MergeSort() {} // utility class

    /**
     * Sort a List in-place using merge sort.
     * @param list       list to sort (modified in-place)
     * @param comparator defines ordering
     */
    public static <T> void sort(List<T> list, Comparator<T> comparator) {
        if (list == null || list.size() <= 1) return;
        List<T> aux = new ArrayList<>(list);
        mergeSort(list, aux, 0, list.size() - 1, comparator);
    }

    // ── Recursive merge sort ──────────────────────────────────
    private static <T> void mergeSort(List<T> list, List<T> aux,
                                       int lo, int hi, Comparator<T> cmp) {
        if (lo >= hi) return;
        int mid = lo + (hi - lo) / 2;
        mergeSort(list, aux, lo,      mid, cmp);
        mergeSort(list, aux, mid + 1, hi,  cmp);
        merge(list, aux, lo, mid, hi, cmp);
    }

    private static <T> void merge(List<T> list, List<T> aux,
                                   int lo, int mid, int hi,
                                   Comparator<T> cmp) {
        // Copy to auxiliary
        for (int k = lo; k <= hi; k++) aux.set(k, list.get(k));

        int i = lo, j = mid + 1;
        for (int k = lo; k <= hi; k++) {
            if      (i > mid)                           list.set(k, aux.get(j++));
            else if (j > hi)                            list.set(k, aux.get(i++));
            else if (cmp.compare(aux.get(j), aux.get(i)) < 0) list.set(k, aux.get(j++));
            else                                        list.set(k, aux.get(i++));
        }
    }

    /**
     * Return a new sorted List without modifying the original.
     */
    public static <T> List<T> sorted(List<T> list, Comparator<T> comparator) {
        List<T> copy = new ArrayList<>(list);
        sort(copy, comparator);
        return copy;
    }
}
