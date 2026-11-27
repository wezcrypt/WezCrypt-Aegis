package com.karimsat.iptv.data

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.URLEncoder

class XtreamApi(val server: String, val user: String, val pass: String) {

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    private fun api(action: String? = null, extra: String = ""): String {
        val b = StringBuilder("$server/player_api.php?username=${enc(user)}&password=${enc(pass)}")
        if (action != null) b.append("&action=").append(action)
        b.append(extra)
        return b.toString()
    }

    /** Returns the login response (user_info + server_info). Throws if credentials are rejected. */
    suspend fun login(): JSONObject {
        val text = Net.get(api())
        val o = try { JSONObject(text.trim()) } catch (e: Exception) {
            throw IOException("Server did not return a valid Xtream response")
        }
        val ui = o.optJSONObject("user_info") ?: throw IOException("Invalid username or password")
        if (ui.optString("auth") != "1" && ui.optInt("auth", 0) != 1) throw IOException("Invalid username or password")
        return o
    }

    suspend fun categories(kind: Kind): List<Category> {
        val action = when (kind) {
            Kind.LIVE -> "get_live_categories"
            Kind.MOVIE -> "get_vod_categories"
            Kind.SERIES -> "get_series_categories"
        }
        val arr = toArray(Net.get(api(action)))
        return (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            Category(o.optString("category_id"), o.optString("category_name"))
        }
    }

    suspend fun items(kind: Kind): List<Item> {
        val action = when (kind) {
            Kind.LIVE -> "get_live_streams"
            Kind.MOVIE -> "get_vod_streams"
            Kind.SERIES -> "get_series"
        }
        val arr = toArray(Net.get(api(action)))
        val out = ArrayList<Item>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out += when (kind) {
                Kind.LIVE -> Item(
                    id = o.optString("stream_id"), name = o.optString("name"),
                    icon = o.str("stream_icon"), categoryId = o.optString("category_id"),
                    kind = kind, epgId = o.str("epg_channel_id"),
                )
                Kind.MOVIE -> Item(
                    id = o.optString("stream_id"), name = o.optString("name"),
                    icon = o.str("stream_icon"), categoryId = o.optString("category_id"),
                    kind = kind, ext = o.str("container_extension") ?: "mp4",
                    rating = o.str("rating"),
                )
                Kind.SERIES -> Item(
                    id = o.optString("series_id"), name = o.optString("name"),
                    icon = o.str("cover"), categoryId = o.optString("category_id"),
                    kind = kind, rating = o.str("rating"), plot = o.str("plot"),
                )
            }
        }
        return out
    }

    suspend fun seriesInfo(seriesId: String): SeriesInfo {
        val o = JSONObject(Net.get(api("get_series_info", "&series_id=${enc(seriesId)}")).trim())
        val info = o.optJSONObject("info") ?: JSONObject()
        val seasons = sortedMapOf<Int, MutableList<Episode>>()
        fun addEp(e: JSONObject, seasonHint: Int) {
            val season = e.optString("season").toIntOrNull() ?: seasonHint
            val ei = e.optJSONObject("info")
            val ep = Episode(
                id = e.optString("id"),
                title = e.optString("title"),
                season = season,
                num = e.optString("episode_num").toIntOrNull() ?: 0,
                ext = e.str("container_extension") ?: "mp4",
                image = ei?.str("movie_image"),
                plot = ei?.str("plot"),
            )
            seasons.getOrPut(season) { mutableListOf() }.add(ep)
        }
        when (val eps = o.opt("episodes")) {
            is JSONObject -> eps.keys().forEach { k ->
                val a = eps.optJSONArray(k) ?: return@forEach
                for (i in 0 until a.length()) a.optJSONObject(i)?.let { addEp(it, k.toIntOrNull() ?: 1) }
            }
            is JSONArray -> for (i in 0 until eps.length()) {
                val a = eps.optJSONArray(i) ?: continue
                for (j in 0 until a.length()) a.optJSONObject(j)?.let { addEp(it, i + 1) }
            }
        }
        seasons.values.forEach { l -> l.sortBy { it.num } }
        return SeriesInfo(info.optString("name"), info.str("cover"), info.str("plot"), seasons)
    }

    suspend fun shortEpg(streamId: String): List<EpgEntry> {
        val o = JSONObject(Net.get(api("get_short_epg", "&stream_id=${enc(streamId)}&limit=3")).trim())
        val a = o.optJSONArray("epg_listings") ?: return emptyList()
        return (0 until a.length()).mapNotNull { i ->
            val e = a.optJSONObject(i) ?: return@mapNotNull null
            EpgEntry(
                b64(e.optString("title")),
                e.optString("start_timestamp").toLongOrNull() ?: 0L,
                e.optString("stop_timestamp").toLongOrNull() ?: 0L,
            )
        }
    }

    fun liveUrl(id: String) = "$server/live/$user/$pass/$id.${Prefs.liveFormat}"
    fun movieUrl(id: String, ext: String) = "$server/movie/$user/$pass/$id.$ext"
    fun episodeUrl(id: String, ext: String) = "$server/series/$user/$pass/$id.$ext"

    companion object {
        fun toArray(text: String): JSONArray {
            val t = text.trim()
            return when {
                t.startsWith("[") -> JSONArray(t)
                t.startsWith("{") -> {
                    val o = JSONObject(t); val a = JSONArray()
                    o.keys().forEach { k -> o.optJSONObject(k)?.let { a.put(it) } }
                    a
                }
                else -> JSONArray()
            }
        }

        private fun b64(s: String): String = try {
            String(Base64.decode(s, Base64.DEFAULT), Charsets.UTF_8)
        } catch (e: Exception) { s }
    }
}

internal fun JSONObject.str(key: String): String? {
    if (isNull(key)) return null
    val v = optString(key, "").trim()
    return v.ifEmpty { null }
}
