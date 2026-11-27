package com.karimsat.iptv.data

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val type: String, // "xtream" or "m3u"
    val server: String = "",
    val username: String = "",
    val password: String = "",
    val m3uUrl: String = "",
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("type", type)
        .put("server", server).put("username", username)
        .put("password", password).put("m3uUrl", m3uUrl)

    companion object {
        fun fromJson(o: JSONObject) = Profile(
            id = o.optString("id"),
            name = o.optString("name"),
            type = o.optString("type", "xtream"),
            server = o.optString("server"),
            username = o.optString("username"),
            password = o.optString("password"),
            m3uUrl = o.optString("m3uUrl"),
        )

        /** Normalises "host:port", "http://host:port/", ".../player_api.php" etc. to "scheme://host[:port]". */
        fun normalizeServer(input: String): String? {
            var s = input.trim()
            if (s.isEmpty()) return null
            if (!s.startsWith("http://", true) && !s.startsWith("https://", true)) s = "http://$s"
            val url = s.toHttpUrlOrNull() ?: return null
            return base(url)
        }

        private fun base(url: HttpUrl): String {
            val port = if (url.port == HttpUrl.defaultPort(url.scheme)) "" else ":${url.port}"
            return "${url.scheme}://${url.host}$port"
        }

        /** Extracts server/user/pass from a get.php / player_api.php / any link that carries username & password. */
        fun parseXtreamLink(input: String): Triple<String, String, String>? {
            var s = input.trim()
            if (!s.startsWith("http://", true) && !s.startsWith("https://", true)) s = "http://$s"
            val url = s.toHttpUrlOrNull() ?: return null
            val u = url.queryParameter("username") ?: return null
            val p = url.queryParameter("password") ?: return null
            if (u.isBlank() || p.isBlank()) return null
            return Triple(base(url), u, p)
        }
    }
}

object ProfileStore {
    private const val KEY = "profiles"

    fun all(): List<Profile> {
        val raw = Prefs.sp.getString(KEY, "[]") ?: "[]"
        val arr = try { JSONArray(raw) } catch (e: Exception) { JSONArray() }
        return (0 until arr.length()).map { Profile.fromJson(arr.getJSONObject(it)) }
    }

    fun save(p: Profile) {
        val list = all().filter { it.id != p.id }.toMutableList()
        list.add(0, p)
        write(list)
    }

    fun delete(id: String) {
        write(all().filter { it.id != id })
        if (Prefs.lastProfileId == id) Prefs.lastProfileId = null
    }

    fun get(id: String?): Profile? = all().firstOrNull { it.id == id }

    private fun write(list: List<Profile>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        Prefs.sp.edit().putString(KEY, arr.toString()).apply()
    }
}
