package com.cybnexis.service.event;

public sealed interface ProtocolEventContext
        permits IpfixEventContext, NetflowV9EventContext, SyslogEventContext {
    String protocol();
}
