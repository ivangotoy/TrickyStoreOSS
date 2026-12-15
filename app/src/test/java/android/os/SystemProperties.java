/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Test-only stand-in for the hidden framework class (the :stub project is compileOnly, so it is
 * absent from unit tests). Properties come from {@link #values} (tests that fill it clear it), else
 * unset; init.svc.logd defaults to running so Logger output reaches the android.util.Log stand-in.
 * set() changes nothing, as for an ro. property that is already set.
 */
public class SystemProperties {
    public static final Map<String, String> values = new ConcurrentHashMap<>();

    public static String get(String key, String def) {
        String value = values.get(key);
        if (value == null && "init.svc.logd".equals(key)) return "running";
        return value != null ? value : def;
    }

    public static String get(String key) {
        return get(key, "");
    }

    public static void set(String key, String value) {}
}
