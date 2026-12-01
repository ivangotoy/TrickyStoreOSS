/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

/**
 * Test-only stand-in for android.jar's SystemClock (native, not implemented in unit tests):
 * elapsedRealtime() answers the settable {@link #now}; tests that change it restore 0.
 */
public final class SystemClock {
    public static volatile long now = 0;

    public static long elapsedRealtime() {
        return now;
    }
}
