package com.cybnexis.dsa;
import java.util.List;

import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.Objects;

/**
 * Custom generic doubly-linked list.
 * Used for per-IP event history (SuspiciousIPDetector), alert lists, evidence registers.
 * No java.util.LinkedList used internally.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 */
public class CyberLinkedList<T> implements Iterable<T> {

    // ── Node ─────────────────────────────────────────────────
    private static class Node<T> {
        T data;
        Node<T> prev;
        Node<T> next;

        Node(T data) {
            this.data = data;
        }
    }

    private Node<T> head;
    private Node<T> tail;
    private int size;
    private int modCount;

    // ── Add ───────────────────────────────────────────────────
    /** Append to tail — O(1) */
    public void addLast(T data) {
        Node<T> node = new Node<>(data);
        if (tail == null) {
            head = tail = node;
        } else {
            node.prev = tail;
            tail.next = node;
            tail = node;
        }
        size++;
        modCount++;
    }

    /** Prepend to head — O(1) */
    public void addFirst(T data) {
        Node<T> node = new Node<>(data);
        if (head == null) {
            head = tail = node;
        } else {
            node.next = head;
            head.prev = node;
            head = node;
        }
        size++;
        modCount++;
    }

    // ── Remove ───────────────────────────────────────────────
    /** Remove and return head — O(1) */
    public T removeFirst() {
        if (head == null) throw new NoSuchElementException("List is empty");
        T data = head.data;
        head = head.next;
        if (head != null) head.prev = null;
        else              tail = null;
        size--;
        modCount++;
        return data;
    }

    /** Remove and return tail — O(1) */
    public T removeLast() {
        if (tail == null) throw new NoSuchElementException("List is empty");
        T data = tail.data;
        tail = tail.prev;
        if (tail != null) tail.next = null;
        else              head = null;
        size--;
        modCount++;
        return data;
    }

    /** Remove first occurrence equal to target — O(n) */
    public boolean remove(T target) {
        Node<T> cur = head;
        while (cur != null) {
            if (Objects.equals(cur.data, target)) {
                unlink(cur);
                return true;
            }
            cur = cur.next;
        }
        return false;
    }

    private void unlink(Node<T> node) {
        if (node.prev != null) node.prev.next = node.next;
        else                   head = node.next;
        if (node.next != null) node.next.prev = node.prev;
        else                   tail = node.prev;
        size--;
        modCount++;
    }

    // ── Access ───────────────────────────────────────────────
    public T getFirst() {
        if (head == null) throw new NoSuchElementException("List is empty");
        return head.data;
    }

    public T getLast() {
        if (tail == null) throw new NoSuchElementException("List is empty");
        return tail.data;
    }

    public T get(int index) {
        checkIndex(index);
        Node<T> cur = head;
        for (int i = 0; i < index; i++) cur = cur.next;
        return cur.data;
    }

    public boolean contains(T target) {
        for (T item : this) if (Objects.equals(item, target)) return true;
        return false;
    }

    public int size()    { return size; }
    public boolean isEmpty() { return size == 0; }

    public void clear() {
        if (size == 0) return;
        head = tail = null;
        size = 0;
        modCount++;
    }

    private void checkIndex(int i) {
        if (i < 0 || i >= size)
            throw new IndexOutOfBoundsException("Index " + i + " out of range [0," + size + ")");
    }

    // ── Iterator ─────────────────────────────────────────────
    @Override
    public Iterator<T> iterator() {
        return new Iterator<T>() {
            Node<T> cur = head;
            private final int expectedModCount = modCount;
            private void checkForComodification() {
                if (expectedModCount != modCount) throw new java.util.ConcurrentModificationException();
            }
            @Override public boolean hasNext() {
                checkForComodification();
                return cur != null;
            }
            @Override public T next() {
                checkForComodification();
                if (cur == null) throw new NoSuchElementException();
                T data = cur.data; cur = cur.next; return data;
            }
        };
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("[");
        Node<T> cur = head;
        while (cur != null) {
            sb.append(cur.data);
            if (cur.next != null) sb.append(", ");
            cur = cur.next;
        }
        return sb.append("]").toString();
    }
}
