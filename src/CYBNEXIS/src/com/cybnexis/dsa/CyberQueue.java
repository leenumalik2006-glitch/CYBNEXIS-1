package com.cybnexis.dsa;
import java.util.List;

import java.util.Iterator;
import java.util.NoSuchElementException;

/**
 * Custom generic FIFO Queue backed by the custom linked list.
 * Used for: incoming NetworkEvent buffer, BFS traversal frontier.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 */
public class CyberQueue<T> implements Iterable<T> {

    private final CyberLinkedList<T> list = new CyberLinkedList<>();

    /** Add element to back of queue — O(1) */
    public void enqueue(T item) {
        list.addLast(item);
    }

    /** Remove and return front element — O(1) */
    public T dequeue() {
        if (list.isEmpty()) throw new NoSuchElementException("Queue is empty");
        return list.removeFirst();
    }

    /** Return front element without removing — O(1) */
    public T peek() {
        if (list.isEmpty()) throw new NoSuchElementException("Queue is empty");
        return list.getFirst();
    }

    public boolean isEmpty() { return list.isEmpty(); }
    public int size()        { return list.size(); }
    public void clear()      { list.clear(); }

    @Override
    public Iterator<T> iterator() { return list.iterator(); }

    @Override
    public String toString() { return "Queue" + list.toString(); }
}
