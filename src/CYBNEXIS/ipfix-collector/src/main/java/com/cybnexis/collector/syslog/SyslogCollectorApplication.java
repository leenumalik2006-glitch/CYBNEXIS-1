package com.cybnexis.collector.syslog;

public final class SyslogCollectorApplication {
    public static void main(String[] args) throws Exception {
        SyslogConfig config = SyslogConfig.fromEnvironment();
        if (!config.enabled()) {
            System.out.println("Syslog collector disabled by configuration.");
            return;
        }
        try (SyslogUdpListener listener = new SyslogUdpListener(config)) {
            listener.start();
            Runtime.getRuntime().addShutdownHook(new Thread(listener::close,
                    "cybnexis-syslog-shutdown"));
            while (listener.isRunning()) Thread.sleep(1000);
        }
    }
}
