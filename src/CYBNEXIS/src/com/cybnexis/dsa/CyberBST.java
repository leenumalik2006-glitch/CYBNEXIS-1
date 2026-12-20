package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Custom generic Binary Search Tree.
 * Used for: keeping ThreatRecords ordered by risk score for range queries and sorted listing.
 * In-order traversal gives ascending score order.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 *
 * @param <T> element type (must be comparable via supplied Comparator)
 */
public class CyberBST<T> {

    private static class Node<T> {
        T data;
        Node<T> left, right;
        Node(T data) { this.data = data; }
    }

    private Node<T> root;
    private int size;
    private final Comparator<T> comparator;

    public CyberBST(Comparator<T> comparator) {
        this.comparator = Objects.requireNonNull(comparator, "comparator");
    }

    // ── Insert — O(h) ────────────────────────────────────────
    public void insert(T item) {
        if (root == null) {
            root = new Node<>(item);
            size++;
            return;
        }
        Node<T> current = root;
        while (true) {
            int cmp = comparator.compare(item, current.data);
            if (cmp < 0) {
                if (current.left == null) {
                    current.left = new Node<>(item);
                    break;
                }
                current = current.left;
            } else {
                if (current.right == null) {
                    current.right = new Node<>(item);
                    break;
                }
                current = current.right;
            }
        }
        size++;
    }

    // ── Search — O(h) ────────────────────────────────────────
    public boolean contains(T item) {
        return searchRec(root, item) != null;
    }

    public T find(T item) {
        Node<T> n = searchRec(root, item);
        return (n == null) ? null : n.data;
    }

    private Node<T> searchRec(Node<T> node, T item) {
        Node<T> current = node;
        while (current != null) {
            int cmp = comparator.compare(item, current.data);
            if (cmp < 0) current = current.left;
            else if (cmp > 0) current = current.right;
            else return current;
        }
        return null;
    }

    // ── Range query — O(h + k) ───────────────────────────────
    /** Return all items where low <= item <= high per comparator */
    public List<T> rangeQuery(T low, T high) {
        List<T> result = new ArrayList<>();
        if (comparator.compare(low, high) > 0) {
            throw new IllegalArgumentException("low must not compare greater than high");
        }
        if (root == null) return result;
        CyberStack<Node<T>> pending = new CyberStack<>();
        pending.push(root);
        while (!pending.isEmpty()) {
            Node<T> node = pending.pop();
            int cmpLow = comparator.compare(node.data, low);
            int cmpHigh = comparator.compare(node.data, high);
            if (cmpLow > 0 && node.left != null) pending.push(node.left);
            if (cmpLow >= 0 && cmpHigh <= 0) result.add(node.data);
            // Equal values are inserted to the right, so include that branch
            // when the current value equals the inclusive upper bound.
            if (cmpHigh <= 0 && node.right != null) pending.push(node.right);
        }
        return result;
    }

    // ── In-order traversal — O(n) ────────────────────────────
    public List<T> inOrder() {
        List<T> result = new ArrayList<>();
        CyberStack<Node<T>> pending = new CyberStack<>();
        Node<T> current = root;
        while (current != null || !pending.isEmpty()) {
            while (current != null) {
                pending.push(current);
                current = current.left;
            }
            current = pending.pop();
            result.add(current.data);
            current = current.right;
        }
        return result;
    }

    // ── Min / Max — O(h) ─────────────────────────────────────
    public T min() {
        if (root == null) return null;
        Node<T> cur = root;
        while (cur.left != null) cur = cur.left;
        return cur.data;
    }

    public T max() {
        if (root == null) return null;
        Node<T> cur = root;
        while (cur.right != null) cur = cur.right;
        return cur.data;
    }

    public int size()      { return size; }
    public boolean isEmpty(){ return root == null; }
    public void clear()    { root = null; size = 0; }
}
