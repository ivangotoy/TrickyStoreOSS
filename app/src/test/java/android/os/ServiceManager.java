/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

import java.util.Map;

/**
 * Test-only stand-in for the hidden class (the :stub project is compileOnly, absent from unit tests). A test
 * that sets {@link #services} gets lookups from it; otherwise every call throws an Error, as the missing class
 * did, so a probe that reaches it ends in the caller's Throwable path.
 */
public class ServiceManager {
    public static volatile Map<String, IBinder> services = null;

    private static IBinder lookup(String name) {
        Map<String, IBinder> current = services;
        if (current == null) throw new AssertionError("ServiceManager stand-in has no services");
        return current.get(name);
    }

    public static IBinder getService(String name) {
        return lookup(name);
    }

    public static IBinder checkService(String name) {
        return lookup(name);
    }

    public static IBinder waitForService(String name) {
        return lookup(name);
    }
}
