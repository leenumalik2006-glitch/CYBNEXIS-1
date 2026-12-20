package com.cybnexis.dsa;
import java.util.List;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * Custom generic Max-Heap backed by an ArrayList.
 * Used for: serving the highest-severity Alert first,
 *           ranking ThreatRecords by score.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 *
 * @param <T> element type
 */
public class CyberMaxHeap<T> {

    private final ArrayList<T> heap = new ArrayList<>();
    private final Comparator<T> comparator;

    /**
     * @param comparator returns positive if a > b (a has higher priority)
     */
    public CyberMaxHeap(Comparator<T> comparator) {
        this.comparator = Objects.requireNonNull(comparator, "comparator");
    }

    // ── Insert ───────────────────────────────────────────────
    /** Add element and restore heap property — O(log n) */
    public void insert(T item) {
        Objects.requireNonNull(item, "item");
        heap.add(item);
        siftUp(heap.size() - 1);
    }

    // ── Extract ──────────────────────────────────────────────
    /** Remove and return the maximum element — O(log n) */
    public T extractMax() {
        if (heap.isEmpty()) throw new NoSuchElementException("Heap is empty");
        T max = heap.get(0);
        int last = heap.size() - 1;
        heap.set(0, heap.get(last));
        heap.remove(last);
        if (!heap.isEmpty()) siftDown(0);
        return max;
    }

    /** Remove every matching item and restore heap order — O(n). */
    public int removeIf(Predicate<? super T> predicate) {
        Objects.requireNonNull(predicate, "predicate");
        int originalSize = heap.size();
        heap.removeIf(predicate);
        for (int i = heap.size() / 2 - 1; i >= 0; i--) siftDown(i);
        return originalSize - heap.size();
    }

    /** Return maximum without removing — O(1) */
    public T peekMax() {
        if (heap.isEmpty()) throw new NoSuchElementException("Heap is empty");
        return heap.get(0);
    }

    // ── Sift helpers ─────────────────────────────────────────
    private void siftUp(int i) {
        while (i > 0) {
            int parent = (i - 1) / 2;
            if (comparator.compare(heap.get(i), heap.get(parent)) > 0) {
                swap(i, parent);
                i = parent;
            } else break;
        }
    }

    private void siftDown(int i) {
        int n = heap.size();
        while (true) {
            int left  = 2 * i + 1;
            int right = 2 * i + 2;
            int largest = i;

            if (left  < n && comparator.compare(heap.get(left),  heap.get(largest)) > 0) largest = left;
            if (right < n && comparator.compare(heap.get(right), heap.get(largest)) > 0) largest = right;

            if (largest != i) { swap(i, largest); i = largest; }
            else break;
        }
    }

    private void swap(int a, int b) {
        T tmp = heap.get(a);
        heap.set(a, heap.get(b));
        heap.set(b, tmp);
    }

    // ── Utility ──────────────────────────────────────────────
    public boolean isEmpty()  { return heap.isEmpty(); }
    public int size()         { return heap.size(); }
    public void clear()       { heap.clear(); }

    /** Snapshot list (not heap-ordered) for display */
    public ArrayList<T> toList() { return new ArrayList<>(heap); }

    @Override
    public String toString() { return "MaxHeap" + heap.toString(); }
}
