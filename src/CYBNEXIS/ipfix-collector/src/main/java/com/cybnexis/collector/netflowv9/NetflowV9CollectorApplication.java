package com.cybnexis.collector.netflowv9;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

public final class NetflowV9CollectorApplication {
    private static final System.Logger LOGGER =
            System.getLogger(NetflowV9CollectorApplication.class.getName());

    public static void main(String[] args) throws Exception {
        NetflowV9Config config = NetflowV9Config.fromEnvironment();
        if (!config.enabled()) {
            System.out.println("NetFlow v9 collector disabled by configuration.");
            return;
        }
        try (NetflowV9UdpListener listener = new NetflowV9UdpListener(config)) {
            listener.start();
            Runtime.getRuntime().addShutdownHook(new Thread(listener::close,
                    "cybnexis-netflow-v9-shutdown"));
            Thread consoleStop = new Thread(() -> awaitConsoleStop(listener),
                    "cybnexis-netflow-v9-console-stop");
            consoleStop.setDaemon(true);
            consoleStop.start();
            while (listener.isRunning()) Thread.sleep(1000);
        }
    }

    private static void awaitConsoleStop(NetflowV9UdpListener listener) {
        try (BufferedReader input =
                     new BufferedReader(new InputStreamReader(System.in))) {
            String command;
            while (listener.isRunning() && (command = input.readLine()) != null) {
                if ("stop".equalsIgnoreCase(command.trim())) {
                    listener.close();
                    return;
                }
            }
        } catch (IOException ex) {
            LOGGER.log(System.Logger.Level.WARNING,
                    "NetFlow v9 console shutdown input failed ({0}).",
                    ex.getClass().getSimpleName());
        }
    }
}
