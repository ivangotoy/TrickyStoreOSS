/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package org.xmlpull.v1

import io.github.beakthoven.TrickyStoreOSS.testxml.StaxPullParser

/**
 * Test-only stand-in: android.jar's XmlPullParserFactory is not implemented in unit tests ("not mocked").
 * Test classes come first on the unit-test classpath, so KeyBoxUtils' XmlPullParserFactory.newInstance()
 * reaches this class and gets a pull parser over the JDK's StAX reader (see StaxPullParser).
 */
open class XmlPullParserFactory protected constructor() {
    open fun newPullParser(): XmlPullParser = StaxPullParser.create()

    companion object {
        @JvmStatic fun newInstance(): XmlPullParserFactory = XmlPullParserFactory()
    }
}
