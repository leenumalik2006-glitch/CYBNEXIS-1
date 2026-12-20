package com.cybnexis.dsa;
import java.util.List;

import java.util.Iterator;
import java.util.NoSuchElementException;

/**
 * Custom generic LIFO Stack backed by the custom linked list.
 * Used for: blocklist undo history, DFS traversal, investigation step history,
 *           attack timeline reconstruction.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 */
public class CyberStack<T> implements Iterable<T> {

    private final CyberLinkedList<T> list = new CyberLinkedList<>();

    /** Push item onto the top of the stack — O(1) */
    public void push(T item) {
        list.addFirst(item);
    }

    /** Remove and return top item — O(1) */
    public T pop() {
        if (list.isEmpty()) throw new NoSuchElementException("Stack is empty");
        return list.removeFirst();
    }

    /** Return top item without removing — O(1) */
    public T peek() {
        if (list.isEmpty()) throw new NoSuchElementException("Stack is empty");
        return list.getFirst();
    }

    public boolean isEmpty() { return list.isEmpty(); }
    public int size()        { return list.size(); }
    public void clear()      { list.clear(); }

    @Override
    public Iterator<T> iterator() { return list.iterator(); }

    @Override
    public String toString() { return "Stack(top→)" + list.toString(); }
}
