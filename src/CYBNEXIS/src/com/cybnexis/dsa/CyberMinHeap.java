package com.cybnexis.dsa;
import java.util.List;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * Custom generic Min-Heap backed by an ArrayList.
 * Used for: surfacing the oldest unacknowledged Alert (min by timestamp).
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 *
 * @param <T> element type
 */
public class CyberMinHeap<T> {

    private final ArrayList<T> heap = new ArrayList<>();
    private final Comparator<T> comparator;

    /**
     * @param comparator returns negative if a < b (a has lower value / higher priority in min-heap)
     */
    public CyberMinHeap(Comparator<T> comparator) {
        this.comparator = Objects.requireNonNull(comparator, "comparator");
    }

    /** Add element — O(log n) */
    public void insert(T item) {
        Objects.requireNonNull(item, "item");
        heap.add(item);
        siftUp(heap.size() - 1);
    }

    /** Remove and return minimum element — O(log n) */
    public T extractMin() {
        if (heap.isEmpty()) throw new NoSuchElementException("Heap is empty");
        T min = heap.get(0);
        int last = heap.size() - 1;
        heap.set(0, heap.get(last));
        heap.remove(last);
        if (!heap.isEmpty()) siftDown(0);
        return min;
    }

    /** Remove every matching item and restore heap order — O(n). */
    public int removeIf(Predicate<? super T> predicate) {
        Objects.requireNonNull(predicate, "predicate");
        int originalSize = heap.size();
        heap.removeIf(predicate);
        for (int i = heap.size() / 2 - 1; i >= 0; i--) siftDown(i);
        return originalSize - heap.size();
    }

    /** Return minimum without removing — O(1) */
    public T peekMin() {
        if (heap.isEmpty()) throw new NoSuchElementException("Heap is empty");
        return heap.get(0);
    }

    private void siftUp(int i) {
        while (i > 0) {
            int parent = (i - 1) / 2;
            if (comparator.compare(heap.get(i), heap.get(parent)) < 0) {
                swap(i, parent);
                i = parent;
            } else break;
        }
    }

    private void siftDown(int i) {
        int n = heap.size();
        while (true) {
            int left    = 2 * i + 1;
            int right   = 2 * i + 2;
            int smallest = i;

            if (left  < n && comparator.compare(heap.get(left),  heap.get(smallest)) < 0) smallest = left;
            if (right < n && comparator.compare(heap.get(right), heap.get(smallest)) < 0) smallest = right;

            if (smallest != i) { swap(i, smallest); i = smallest; }
            else break;
        }
    }

    private void swap(int a, int b) {
        T tmp = heap.get(a);
        heap.set(a, heap.get(b));
        heap.set(b, tmp);
    }

    public boolean isEmpty()  { return heap.isEmpty(); }
    public int size()         { return heap.size(); }
    public void clear()       { heap.clear(); }
    public ArrayList<T> toList() { return new ArrayList<>(heap); }
}
