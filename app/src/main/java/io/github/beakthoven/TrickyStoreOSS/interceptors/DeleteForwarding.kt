/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

/**
 * deleteKey of a software key: after the software store drops it, an alias-addressed delete also goes to
 * keystore2 so a real key kept under the same alias is deleted too. keystore2's KEY_NOT_FOUND for such a
 * delete means only the software key existed, which is a successful delete.
 */
object DeleteForwarding {
    enum class PreDecision { FORWARD, SHORT_CIRCUIT, ERROR }

    /**
     * [aliasAddressed]: the descriptor names the key by alias (Domain APP / SELINUX). KEY_ID and GRANT
     * numbers of a software key are module-made, keystore2 would look them up in its own database.
     * [mark] records the pending delete for the post-hook; when it cannot, the delete is answered here.
     */
    fun preDecision(cleanupOk: Boolean, aliasAddressed: Boolean, mark: () -> Boolean): PreDecision = when {
        !cleanupOk -> PreDecision.ERROR
        aliasAddressed && mark() -> PreDecision.FORWARD
        else -> PreDecision.SHORT_CIRCUIT
    }

    /**
     * Post-hook of every deleteKey: [consume] drops this delete's marker whatever keystore2 answered; the
     * reply is replaced by success (true) only for keystore2's KEY_NOT_FOUND to a forwarded delete.
     */
    fun replyAsSuccess(consume: () -> Boolean, serviceSpecificError: Int?, keyNotFound: Int): Boolean {
        val forwarded = consume()
        return forwarded && serviceSpecificError == keyNotFound
    }

    /**
     * Counted pre-to-post markers. Pre and post-hooks of one transaction arrive as separate binder calls,
     * so they are matched by key, not by thread. Entries older than [ttlNanos] are dropped and at most
     * [capacity] are held, so a post-hook that never arrives cannot grow the map.
     */
    class PendingDeletes<K : Any>(
        private val capacity: Int,
        private val ttlNanos: Long,
        private val clock: () -> Long = System::nanoTime,
    ) {
        private val pending = HashMap<K, ArrayDeque<Long>>()
        private var size = 0

        @Synchronized
        fun mark(key: K): Boolean {
            val now = clock()
            expire(now)
            if (size >= capacity) return false
            pending.getOrPut(key) { ArrayDeque() }.addLast(now)
            size++
            return true
        }

        @Synchronized
        fun consume(key: K): Boolean {
            expire(clock())
            val queue = pending[key] ?: return false
            queue.removeFirst()
            size--
            if (queue.isEmpty()) pending.remove(key)
            return true
        }

        @Synchronized
        fun count(): Int = size

        private fun expire(now: Long) {
            val it = pending.values.iterator()
            while (it.hasNext()) {
                val queue = it.next()
                while (queue.isNotEmpty() && now - queue.first() > ttlNanos) {
                    queue.removeFirst()
                    size--
                }
                if (queue.isEmpty()) it.remove()
            }
        }
    }
}
