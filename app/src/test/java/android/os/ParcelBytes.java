/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Test-only: marshall and unmarshall of the {@link Parcel} stand-in, which persisted key metadata goes through. The
 * bytes are this stand-in's own format (width, type, value of each slot); a binder cannot be marshalled, as on Android.
 */
abstract class ParcelBytes {
    /** Each value written so far (null for a null string, array or binder) with its width. */
    abstract Object[][] values();

    abstract void addValue(Object value, int width);

    public byte[] marshall() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            for (Object[] slot : values()) {
                Object value = slot[0];
                out.writeInt((Integer) slot[1]);
                if (value == null) {
                    out.writeByte(0);
                } else if (value instanceof Integer) {
                    out.writeByte(1);
                    out.writeInt((Integer) value);
                } else if (value instanceof Long) {
                    out.writeByte(2);
                    out.writeLong((Long) value);
                } else if (value instanceof String || value instanceof byte[]) {
                    boolean text = value instanceof String;
                    byte[] b = text ? ((String) value).getBytes(StandardCharsets.UTF_8) : (byte[]) value;
                    out.writeByte(text ? 3 : 4);
                    out.writeInt(b.length);
                    out.write(b);
                } else {
                    throw new IllegalStateException("marshall of " + value.getClass().getName());
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return bytes.toByteArray();
    }

    public void unmarshall(byte[] data, int offset, int length) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data, offset, length))) {
            while (in.available() > 0) {
                int width = in.readInt();
                int type = in.readByte();
                if (type == 0) {
                    addValue(null, width);
                } else if (type == 1) {
                    addValue(in.readInt(), width);
                } else if (type == 2) {
                    addValue(in.readLong(), width);
                } else {
                    byte[] b = new byte[in.readInt()];
                    in.readFully(b);
                    addValue(type == 3 ? new String(b, StandardCharsets.UTF_8) : b, width);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
