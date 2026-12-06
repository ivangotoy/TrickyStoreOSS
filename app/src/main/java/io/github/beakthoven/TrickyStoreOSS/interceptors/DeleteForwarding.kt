/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

/**
 * deleteKey of a software key: after the software store drops it, an alias-addressed delete also goes to
 * keystore2 so a real key kept under the same alias is deleted too. keystore2's KEY_NOT_FOUND for such a
 * delete means only the software key existed, which is a successful delete.
 * ungrant of a software key works the same way: the module's grant is dropped, and an alias-addressed ungrant also
 * goes to keystore2 so a grant of a real key under the same alias is removed too; keystore2 answers KEY_NOT_FOUND
 * when it holds no key under the alias (database.rs ungrant -> load_access_tuple), which is a successful ungrant.
 */
object DeleteForwarding {
    /** FORWARD_UNMARKED: forwarded without a marker (map full); keystore2's reply then passes through as it is. */
    enum class PreDecision { FORWARD, FORWARD_UNMARKED, SHORT_CIRCUIT, ERROR }

    enum class Operation { DELETE, UNGRANT }

    /** A forwarded call's marker: matched only by a post-hook of the same operation, key and grantee. */
    data class Marker<K : Any>(val operation: Operation, val key: K, val granteeUid: Int?)

    fun <K : Any> deleteMarker(key: K): Marker<K> = Marker(Operation.DELETE, key, null)

    fun <K : Any> ungrantMarker(key: K, granteeUid: Int): Marker<K> = Marker(Operation.UNGRANT, key, granteeUid)

    /**
     * ungrant of a software key: [removeLocal] drops the module's grant whatever happens next; an alias-addressed
     * ungrant is then forwarded, marked when [mark] records it.
     */
    fun ungrantDecision(aliasAddressed: Boolean, removeLocal: () -> Unit, mark: () -> Boolean): PreDecision {
        removeLocal()
        return preDecision(true, aliasAddressed, mark)
    }

    /**
     * [aliasAddressed]: the descriptor names the key by alias (Domain APP / SELINUX). KEY_ID and GRANT
     * numbers of a software key are module-made, keystore2 would look them up in its own database.
     * [mark] records the pending delete for the post-hook; when it cannot (map full), the call is still forwarded,
     * unmarked: a real key or grant under the alias is then removed and keystore2's own reply is passed through,
     * instead of a success answered here that would leave it in place.
     */
    fun preDecision(cleanupOk: Boolean, aliasAddressed: Boolean, mark: () -> Boolean): PreDecision = when {
        !cleanupOk -> PreDecision.ERROR
        !aliasAddressed -> PreDecision.SHORT_CIRCUIT
        mark() -> PreDecision.FORWARD
        else -> PreDecision.FORWARD_UNMARKED
    }

    /**
     * Post-hook of every forwarded deleteKey / ungrant: [consume] drops this call's marker whatever keystore2
     * answered; the reply is replaced by success (true) only for keystore2's KEY_NOT_FOUND to a forwarded call.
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
