package com.cybnexis.collector.ipfix;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

final class SpoolDirectoryLock {
    private static final Duration WAIT = Duration.ofSeconds(30);
    private static final long MIN_RETRY_MILLIS = 10;
    private static final long MAX_RETRY_MILLIS = 50;
    private static final ConcurrentMap<Path, ReentrantLock> JVM_LOCKS =
            new ConcurrentHashMap<>();

    private SpoolDirectoryLock() {}

    static <T> T withLock(Path directory, String lockName, Operation<T> operation)
            throws Exception {
        Path canonicalDirectory = directory.toRealPath();
        Path lockPath = canonicalDirectory.resolve(lockName);
        long deadline = System.nanoTime() + WAIT.toNanos();
        ReentrantLock jvmLock = JVM_LOCKS.computeIfAbsent(
                lockPath, ignored -> new ReentrantLock(true));
        boolean acquired;
        try {
            acquired = jvmLock.tryLock(
                    Math.max(0, deadline - System.nanoTime()),
                    TimeUnit.NANOSECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new LockUnavailableException(lockPath, ex);
        }
        if (!acquired) {
            throw new LockUnavailableException(lockPath,
                    new IOException("Timed out waiting for the in-process spool lock."));
        }

        try {
            try (FileChannel channel = FileChannel.open(lockPath,
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                FileLock fileLock = acquireFileLock(channel, lockPath, deadline);
                try (fileLock) {
                    return operation.run();
                }
            }
        } finally {
            jvmLock.unlock();
        }
    }

    private static FileLock acquireFileLock(
            FileChannel channel, Path lockPath, long deadline) throws IOException {
        while (true) {
            try {
                FileLock lock = channel.tryLock();
                if (lock != null) return lock;
            } catch (OverlappingFileLockException ignored) {
                // Another channel in this JVM holds the OS lock; keep the wait bounded.
            } catch (UnsupportedOperationException ex) {
                throw new LockUnavailableException(lockPath, ex);
            }
            if (System.nanoTime() >= deadline) {
                throw new LockUnavailableException(lockPath,
                        new IOException("Timed out waiting for the operating-system file lock."));
            }
            try {
                long retryMillis = ThreadLocalRandom.current().nextLong(
                        MIN_RETRY_MILLIS, MAX_RETRY_MILLIS + 1);
                TimeUnit.MILLISECONDS.sleep(retryMillis);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new LockUnavailableException(lockPath, ex);
            }
        }
    }

    @FunctionalInterface
    interface Operation<T> {
        T run() throws Exception;
    }

    static final class LockUnavailableException extends IOException {
        LockUnavailableException(Path lockPath, Throwable cause) {
            super("Could not acquire spool coordination lock: " + lockPath, cause);
        }
    }
}
