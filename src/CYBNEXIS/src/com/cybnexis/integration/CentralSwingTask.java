package com.cybnexis.integration;

import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

public final class CentralSwingTask {

    private CentralSwingTask() {}

    public static <T> void execute(Callable<T> work,
                                   Consumer<T> success,
                                   Consumer<Throwable> failure) {
        if (work == null) throw new IllegalArgumentException("Background work is required.");
        SwingWorker<T, Void> worker = new SwingWorker<>() {
            @Override
            protected T doInBackground() throws Exception {
                return work.call();
            }

            @Override
            protected void done() {
                try {
                    T result = get();
                    if (success != null) {
                        success.accept(result);
                    }
                } catch (Throwable ex) {
                    Throwable cause = ex;
                    while (cause instanceof java.util.concurrent.ExecutionException
                            && cause.getCause() != null) {
                        cause = cause.getCause();
                    }
                    if (failure != null) {
                        failure.accept(cause);
                    }
                }
            }
        };
        worker.execute();
    }
}
