/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.lang.reflect.Proxy

/** An interface instance for hooks that only compare it or pass it on: identity equality, every other call null. */
internal inline fun <reified T> identityProxy(label: String): T =
    Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { proxy, method, args ->
        when (method.name) {
            "equals" -> proxy === args?.get(0)
            "hashCode" -> System.identityHashCode(proxy)
            "toString" -> label
            else -> null
        }
    } as T
