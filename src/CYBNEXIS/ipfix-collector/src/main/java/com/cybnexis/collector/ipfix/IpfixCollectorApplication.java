package com.cybnexis.collector.ipfix;

public final class IpfixCollectorApplication {
    public static void main(String[] args) throws Exception {
        IpfixCollectorConfig config = IpfixCollectorConfig.fromEnvironment();
        if (!config.enabled()) {
            System.out.println("IPFIX collector disabled by configuration.");
            return;
        }
        try (IpfixUdpListener listener = new IpfixUdpListener(config)) {
            listener.start();
            Runtime.getRuntime().addShutdownHook(new Thread(listener::close,
                    "cybnexis-ipfix-shutdown"));
            while (listener.isRunning()) {
                Thread.sleep(1000);
            }
        }
    }
}
