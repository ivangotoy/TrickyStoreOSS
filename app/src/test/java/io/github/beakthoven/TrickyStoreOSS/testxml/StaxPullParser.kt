/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.testxml

import java.io.Reader
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import org.xmlpull.v1.XmlPullParser

/**
 * Test-only XmlPullParser over the JDK's StAX reader. javax.xml.stream is not on the unit-test compile
 * classpath (android.jar is), so StAX is reached by reflection through its public interfaces. Implements the
 * members KeyBoxUtils.readFromXml uses: setFeature, setInput, getEventType, next, getName, getDepth, getText,
 * getAttributeValue. next() reports START_TAG, END_TAG, TEXT (coalesced, CDATA included) and END_DOCUMENT,
 * skips comments and processing instructions, and counts depth as XmlPullParser does (an END_TAG reports the
 * depth of its element, the next event one less). No DTD support.
 */
object StaxPullParser {
    // javax.xml.stream.XMLStreamConstants
    private const val START_ELEMENT = 1
    private const val END_ELEMENT = 2
    private const val CHARACTERS = 4
    private const val SPACE = 6
    private const val END_DOCUMENT = 8
    private const val CDATA = 12

    fun create(): XmlPullParser {
        val state = State()
        return Proxy.newProxyInstance(XmlPullParser::class.java.classLoader, arrayOf(XmlPullParser::class.java)) { _, method, args ->
            try {
                state.call(method.name, args)
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        } as XmlPullParser
    }

    private class State {
        private val readerType = Class.forName("javax.xml.stream.XMLStreamReader")
        private var reader: Any? = null
        private var event = XmlPullParser.START_DOCUMENT
        private var depth = 0
        private var text: String? = null
        private var pendingPop = false

        private fun reader(name: String, vararg types: Class<*>) = readerType.getMethod(name, *types)

        fun call(name: String, args: Array<Any?>?): Any? =
            when (name) {
                "setFeature" -> null
                "setInput" -> {
                    open(args!![0] as Reader)
                    null
                }
                "getEventType" -> event
                "next" -> next()
                "getName" ->
                    if (event == XmlPullParser.START_TAG || event == XmlPullParser.END_TAG) reader("getLocalName").invoke(reader) else null
                "getDepth" -> depth
                "getText" -> if (event == XmlPullParser.TEXT) text else null
                "getAttributeValue" ->
                    if (event == XmlPullParser.START_TAG)
                        reader("getAttributeValue", String::class.java, String::class.java).invoke(reader, null, args!![1])
                    else null
                else -> throw UnsupportedOperationException("XmlPullParser.$name in the test parser")
            }

        private fun open(input: Reader) {
            val factoryType = Class.forName("javax.xml.stream.XMLInputFactory")
            val factory = factoryType.getMethod("newInstance").invoke(null)
            val setProperty = factoryType.getMethod("setProperty", String::class.java, Any::class.java)
            setProperty.invoke(factory, "javax.xml.stream.supportDTD", false)
            setProperty.invoke(factory, "javax.xml.stream.isCoalescing", true)
            reader = factoryType.getMethod("createXMLStreamReader", Reader::class.java).invoke(factory, input)
            event = XmlPullParser.START_DOCUMENT
            depth = 0
        }

        private fun next(): Int {
            if (pendingPop) {
                depth--
                pendingPop = false
            }
            text = null
            while (true) {
                if (!(reader("hasNext").invoke(reader) as Boolean)) {
                    event = XmlPullParser.END_DOCUMENT
                    return event
                }
                when (reader("next").invoke(reader) as Int) {
                    START_ELEMENT -> {
                        depth++
                        event = XmlPullParser.START_TAG
                        return event
                    }
                    END_ELEMENT -> {
                        pendingPop = true
                        event = XmlPullParser.END_TAG
                        return event
                    }
                    CHARACTERS, CDATA, SPACE -> {
                        text = reader("getText").invoke(reader) as String
                        event = XmlPullParser.TEXT
                        return event
                    }
                    END_DOCUMENT -> {
                        event = XmlPullParser.END_DOCUMENT
                        return event
                    }
                }
            }
        }
    }
}
