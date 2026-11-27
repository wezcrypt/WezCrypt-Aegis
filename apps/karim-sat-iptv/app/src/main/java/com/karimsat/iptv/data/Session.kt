package com.karimsat.iptv.data

import org.json.JSONObject

/** In-memory state of the logged in playlist. */
object Session {
    var profile: Profile? = null
        private set
    var api: XtreamApi? = null
        private set
    var account: JSONObject? = null
    private val cache = HashMap<Kind, Pair<List<Category>, List<Item>>>()
    private var m3uItems: List<Item>? = null

    /** Queue used by the player. */
    var queue: List<PlayItem> = emptyList()

    fun start(p: Profile) {
        profile = p
        api = if (p.type == "xtream") XtreamApi(p.server, p.username, p.password) else null
        cache.clear(); m3uItems = null; account = null
    }

    fun clearCache() { cache.clear(); m3uItems = null }

    /** Verifies the playlist works. */
    suspend fun login() {
        val p = profile ?: error("No playlist")
        if (api != null) account = api!!.login()
        else {
            val items = M3u.parse(Net.get(p.m3uUrl))
            if (items.isEmpty()) throw java.io.IOException("Playlist is empty or invalid")
            m3uItems = items
        }
    }

    suspend fun load(kind: Kind): Pair<List<Category>, List<Item>> {
        cache[kind]?.let { return it }
        val a = api
        val result = if (a != null) {
            Pair(a.categories(kind), a.items(kind))
        } else {
            val all = m3uItems ?: M3u.parse(Net.get(profile!!.m3uUrl)).also { m3uItems = it }
            val items = if (kind == Kind.SERIES) emptyList() else all.filter { it.kind == kind }
            Pair(items.map { it.categoryId }.distinct().map { Category(it, it) }, items)
        }
        cache[kind] = result
        return result
    }

    fun urlFor(item: Item): String {
        item.directUrl?.let { return it }
        val a = api!!
        return when (item.kind) {
            Kind.LIVE -> a.liveUrl(item.id)
            Kind.MOVIE -> a.movieUrl(item.id, item.ext)
            Kind.SERIES -> ""
        }
    }

    fun playItem(item: Item) = PlayItem(item.name, urlFor(item), item.kind, item.id.takeIf { api != null }, item.icon)
}
