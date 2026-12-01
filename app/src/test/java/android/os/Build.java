/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

/**
 * Test-only stand-in for android.jar's Build, whose VERSION.SDK_INT is a final 0 in unit tests.
 * Here SDK_INT is settable (default 0, as in android.jar) so a test can run code past an SDK
 * gate; tests that change it restore 0. Only the members the app and its tests use.
 */
public class Build {
    public static class VERSION {
        public static int SDK_INT = 0;
        public static String SECURITY_PATCH = null;
    }

    public static class VERSION_CODES {
        public static final int S = 31;
    }
}
