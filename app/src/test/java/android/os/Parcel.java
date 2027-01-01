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
import java.util.ArrayList;
import java.util.List;

/**
 * Test-only stand-in for android.jar's Parcel, whose methods throw in unit tests. Values are kept as typed
 * slots with the byte widths of the platform encoding (int 4, long 8, string and byte array a length word
 * plus padded data), so dataPosition and dataAvail measure what a hook reads. Exceptions use the
 * platform's codes for the cases the app writes (none and service-specific). Only the members the app's
 * hooks and its tests use. marshall and unmarshall use an encoding of this stand-in's own, for what the app
 * stores and reads back itself; a parcel with a binder is not marshalled, as on the platform.
 */
public final class Parcel {
    private static final int EX_SERVICE_SPECIFIC = -8;
    private static final int EX_ILLEGAL_STATE = -5;

    private static final class Slot {
        final Object value;
        final int width;

        Slot(Object value, int width) {
            this.value = value;
            this.width = width;
        }
    }

    private final List<Slot> slots = new ArrayList<>();
    private int index = 0;

    public static Parcel obtain() {
        return new Parcel();
    }

    public void recycle() {}

    private static int pad4(int n) {
        return (n + 3) & ~3;
    }

    private void put(Object value, int width) {
        while (slots.size() > index) slots.remove(slots.size() - 1);
        slots.add(new Slot(value, width));
        index = slots.size();
    }

    private Object take() {
        if (index >= slots.size()) throw new IllegalStateException("read past the end of the parcel");
        return slots.get(index++).value;
    }

    public int dataSize() {
        int size = 0;
        for (Slot s : slots) size += s.width;
        return size;
    }

    public int dataPosition() {
        int position = 0;
        for (int i = 0; i < index; i++) position += slots.get(i).width;
        return position;
    }

    public int dataAvail() {
        return dataSize() - dataPosition();
    }

    public void setDataPosition(int position) {
        int at = 0;
        for (int i = 0; i <= slots.size(); i++) {
            if (at == position) {
                index = i;
                return;
            }
            if (i < slots.size()) at += slots.get(i).width;
        }
        throw new IllegalArgumentException("position " + position + " is not a value boundary");
    }

    public void setDataSize(int size) {
        if (size != 0) throw new UnsupportedOperationException("setDataSize(" + size + ")");
        slots.clear();
        index = 0;
    }

    public void writeInt(int value) {
        put(value, 4);
    }

    public int readInt() {
        return (Integer) take();
    }

    public void writeLong(long value) {
        put(value, 8);
    }

    public long readLong() {
        return (Long) take();
    }

    public void writeBoolean(boolean value) {
        put(value ? 1 : 0, 4);
    }

    public boolean readBoolean() {
        return readInt() != 0;
    }

    public void writeString(String value) {
        put(value == null ? new NullValue() : value, value == null ? 4 : 4 + pad4((value.length() + 1) * 2));
    }

    public String readString() {
        Object value = take();
        return value instanceof NullValue ? null : (String) value;
    }

    public void writeByteArray(byte[] value) {
        put(value == null ? new NullValue() : value.clone(), value == null ? 4 : 4 + pad4(value.length));
    }

    public byte[] createByteArray() {
        Object value = take();
        return value instanceof NullValue ? null : ((byte[]) value).clone();
    }

    // a local binder is one flat_binder_object (24 bytes on 64-bit) in the platform encoding
    public void writeStrongBinder(IBinder value) {
        put(value == null ? new NullValue() : value, 24);
    }

    public IBinder readStrongBinder() {
        Object value = take();
        return value instanceof NullValue ? null : (IBinder) value;
    }

    public void writeInterfaceToken(String descriptor) {
        writeString(descriptor);
    }

    public void enforceInterface(String descriptor) {
        String token = readString();
        if (!descriptor.equals(token)) throw new SecurityException("Binder invocation to an incorrect interface");
    }

    public <T extends Parcelable> void writeTypedObject(T value, int flags) {
        if (value == null) {
            writeInt(0);
        } else {
            writeInt(1);
            value.writeToParcel(this, flags);
        }
    }

    public <T> T readTypedObject(Parcelable.Creator<T> creator) {
        return readInt() != 0 ? creator.createFromParcel(this) : null;
    }

    public <T extends Parcelable> void writeTypedArray(T[] values, int flags) {
        if (values == null) {
            writeInt(-1);
            return;
        }
        writeInt(values.length);
        for (T value : values) writeTypedObject(value, flags);
    }

    public <T> T[] createTypedArray(Parcelable.Creator<T> creator) {
        int n = readInt();
        if (n < 0) return null;
        T[] values = creator.newArray(n);
        for (int i = 0; i < n; i++) values[i] = readTypedObject(creator);
        return values;
    }

    public void writeNoException() {
        writeInt(0);
    }

    public void writeException(Exception e) {
        if (e instanceof ServiceSpecificException) {
            writeInt(EX_SERVICE_SPECIFIC);
            writeString(e.getMessage());
            writeInt(0); // no remote stack trace
            writeInt(((ServiceSpecificException) e).errorCode);
        } else if (e instanceof IllegalStateException) {
            writeInt(EX_ILLEGAL_STATE);
            writeString(e.getMessage());
            writeInt(0);
        } else {
            throw new UnsupportedOperationException("writeException(" + e.getClass().getName() + ")");
        }
    }

    public void readException() {
        int code = readInt();
        if (code == 0) return;
        String message = readString();
        readInt();
        if (code == EX_SERVICE_SPECIFIC) throw new ServiceSpecificException(readInt(), message);
        if (code == EX_ILLEGAL_STATE) throw new IllegalStateException(message);
        throw new IllegalStateException("unknown exception code " + code);
    }

    public void appendFrom(Parcel parcel, int offset, int length) {
        int at = 0;
        for (Slot s : parcel.slots) {
            if (at >= offset && at + s.width <= offset + length) put(s.value, s.width);
            at += s.width;
        }
    }

    private static final class NullValue {}

    public byte[] marshall() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            for (Slot s : slots) {
                out.writeInt(s.width);
                if (s.value instanceof Integer) {
                    out.writeByte('i');
                    out.writeInt((Integer) s.value);
                } else if (s.value instanceof Long) {
                    out.writeByte('l');
                    out.writeLong((Long) s.value);
                } else if (s.value instanceof String || s.value instanceof byte[]) {
                    boolean text = s.value instanceof String;
                    byte[] b = text ? ((String) s.value).getBytes(StandardCharsets.UTF_8) : (byte[]) s.value;
                    out.writeByte(text ? 's' : 'b');
                    out.writeInt(b.length);
                    out.write(b);
                } else if (s.value instanceof NullValue) {
                    out.writeByte('n');
                } else {
                    throw new IllegalStateException("marshall of a parcel with a binder");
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
                if (type == 'i') {
                    put(in.readInt(), width);
                } else if (type == 'l') {
                    put(in.readLong(), width);
                } else if (type == 's' || type == 'b') {
                    int size = in.readInt();
                    if (size < 0 || size > in.available()) throw new IllegalArgumentException("not a marshalled parcel");
                    byte[] b = new byte[size];
                    in.readFully(b);
                    put(type == 's' ? new String(b, StandardCharsets.UTF_8) : b, width);
                } else if (type == 'n') {
                    put(new NullValue(), width);
                } else {
                    throw new IllegalArgumentException("not a marshalled parcel");
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("not a marshalled parcel", e);
        }
    }
}
