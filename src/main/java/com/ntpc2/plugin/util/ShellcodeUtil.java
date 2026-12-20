package com.ntpc2.plugin.util;

import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class ShellcodeUtil {

    private ShellcodeUtil() {}

    public static ByteBuffer readClasspathResourceToBuffer(Class<?> clazz, String path)
            throws SerializationException {
        try (InputStream is = clazz.getResourceAsStream(path)) {
            if (is != null) {
                byte[] data = is.readAllBytes();
                if (data.length == 0)
                    throw new SerializationException("Empty resource: " + path);
                return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            }
        } catch (IOException e) {
            throw new SerializationException("Failed to read resource: " + path, e);
        }

        ClassLoader cl = clazz.getClassLoader();
        if (cl == null)
            throw new SerializationException("Resource not found: " + path);
        try (InputStream is2 = cl.getResourceAsStream(
                path.startsWith("/") ? path.substring(1) : path)) {
            if (is2 == null)
                throw new SerializationException("Resource not found: " + path);
            byte[] data = is2.readAllBytes();
            if (data.length == 0)
                throw new SerializationException("Empty resource: " + path);
            return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        } catch (IOException e) {
            throw new SerializationException("Failed to read resource: " + path, e);
        }
    }
}
