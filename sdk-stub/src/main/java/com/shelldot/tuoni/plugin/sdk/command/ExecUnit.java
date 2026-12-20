package com.shelldot.tuoni.plugin.sdk.command;

import com.shelldot.tuoni.plugin.sdk.common.PluginIpcType;
import java.nio.ByteBuffer;

public class ExecUnit {
    private final ByteBuffer code;
    private final ExecUnitType type;
    private final PluginIpcType ipcType;
    private final ByteBuffer configuration;
    private final String entrypoint;

    private ExecUnit(Builder b) {
        this.code = b.code;
        this.type = b.type;
        this.ipcType = b.ipcType;
        this.configuration = b.configuration;
        this.entrypoint = b.entrypoint;
    }

    public static Builder builder() { return new Builder(); }

    public ByteBuffer code() { return code; }
    public ExecUnitType type() { return type; }
    public PluginIpcType ipcType() { return ipcType; }
    public ByteBuffer configuration() { return configuration; }
    public String entrypoint() { return entrypoint; }

    public static class Builder {
        private ByteBuffer code;
        private ExecUnitType type;
        private PluginIpcType ipcType;
        private ByteBuffer configuration;
        private String entrypoint;

        public Builder code(ByteBuffer code) { this.code = code; return this; }
        public Builder type(ExecUnitType type) { this.type = type; return this; }
        public Builder ipcType(PluginIpcType ipcType) { this.ipcType = ipcType; return this; }
        public Builder configuration(ByteBuffer configuration) { this.configuration = configuration; return this; }
        public Builder entrypoint(String entrypoint) { this.entrypoint = entrypoint; return this; }
        public ExecUnit build() { return new ExecUnit(this); }
    }
}
