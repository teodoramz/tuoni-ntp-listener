package com.shelldot.tuoni.plugin.sdk.listener;

import com.shelldot.tuoni.plugin.sdk.command.ExecUnit;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;
import com.shelldot.tuoni.plugin.sdk.payload.PayloadType;
import java.nio.ByteBuffer;
import java.util.Set;

public interface ExecUnitListener extends Listener {
    Set<PayloadType> getSupportedPayloadTypes();
    Set<ExecUnitType> getSupportedExecUnitTypes(PayloadType payloadType);
    ExecUnit generateExecUnit(ExecUnitType type, String pipeName, PayloadType payloadType)
        throws SerializationException;
    ByteBuffer serializeUpdatedConfiguration(Configuration config) throws SerializationException;
}
