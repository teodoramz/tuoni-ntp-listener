package com.ntpc2.plugin;

import com.ntpc2.plugin.listener.NtpListener;
import com.ntpc2.plugin.util.JacksonJsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import com.shelldot.tuoni.plugin.sdk.listener.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.List;

public class NtpListenerPlugin implements ListenerPlugin {

    private static final Logger log = LoggerFactory.getLogger(NtpListenerPlugin.class);
    private static final ObjectMapper mapper = new ObjectMapper();
    private ListenerPluginContext pluginContext;

    private static final String CONFIG_SCHEMA = """
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "NTP Listener",
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "title": "Primary Callback Host"
                    },
                    "hosts": {
                        "type": "array",
                        "title": "Callback Hosts (failover)",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 8
                    },
                    "port": {
                        "type": "integer",
                        "title": "Port",
                        "minimum": 1,
                        "maximum": 65535
                    },
                    "sleep": {
                        "type": "integer",
                        "title": "Sleep (seconds)",
                        "minimum": 1
                    },
                    "sleepRandom": {
                        "type": "integer",
                        "title": "Sleep Jitter (seconds)",
                        "minimum": 0
                    },
                    "extensionRatio": {
                        "type": "integer",
                        "title": "Extension Ratio (%)",
                        "minimum": 0,
                        "maximum": 100
                    },
                    "mode": {
                        "type": "string",
                        "title": "Profile Mode",
                        "enum": ["default", "stealth", "fast", "paranoid"]
                    }
                },
                "required": []
            }
            """;

    @Override
    public void init(ListenerPluginContext pluginContext) throws InitializationException {
        this.pluginContext = pluginContext;
        log.info("NTP Listener Plugin initialized");
    }

    @Override
    public ConfigurationSchema getConfigurationSchema() {
        return () -> CONFIG_SCHEMA;
    }

    @Override
    public List<NamedConfiguration> getExampleConfigurations() {
        try {
            String c2 = detectC2Address();

            ObjectNode def = mapper.createObjectNode();
            def.put("host", c2);
            def.put("port", 123);

            ObjectNode stealth = mapper.createObjectNode();
            stealth.put("host", c2);
            stealth.put("port", 123);
            stealth.put("mode", "stealth");

            ObjectNode fast = mapper.createObjectNode();
            fast.put("host", c2);
            fast.put("port", 123);
            fast.put("mode", "fast");

            ObjectNode paranoid = mapper.createObjectNode();
            paranoid.put("host", c2);
            paranoid.put("port", 123);
            paranoid.put("mode", "paranoid");

            ObjectNode failover = mapper.createObjectNode();
            failover.putArray("hosts").add(c2).add("10.0.0.1").add("10.0.0.2");
            failover.put("port", 123);

            return List.of(
                new NamedConfiguration("default", new JacksonJsonConfiguration(def)),
                new NamedConfiguration("stealth", new JacksonJsonConfiguration(stealth)),
                new NamedConfiguration("fast", new JacksonJsonConfiguration(fast)),
                new NamedConfiguration("paranoid", new JacksonJsonConfiguration(paranoid)),
                new NamedConfiguration("failover", new JacksonJsonConfiguration(failover))
            );
        } catch (Exception e) {
            log.error("Failed to generate example configurations", e);
            return List.of();
        }
    }

    private String detectC2Address() {
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (ni.isLoopback() || !ni.isUp()) continue;
                for (InetAddress addr : Collections.list(ni.getInetAddresses())) {
                    if (addr.isLoopbackAddress() || addr instanceof java.net.Inet6Address) continue;
                    return addr.getHostAddress();
                }
            }
        } catch (Exception e) {
            log.warn("Could not detect C2 address", e);
        }
        return "127.0.0.1";
    }

    @Override
    public Listener create(long listenerId, Configuration config, ListenerContext context)
            throws InitializationException, ValidationException {
        log.info("Creating NTP listener with ID: {}", listenerId);
        return new NtpListener(listenerId, config, context, pluginContext);
    }
}
