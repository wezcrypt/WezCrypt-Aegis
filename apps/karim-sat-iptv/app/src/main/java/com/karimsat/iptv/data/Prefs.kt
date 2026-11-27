package com.karimsat.iptv.data

import android.content.Context
import android.content.SharedPreferences

object Prefs {
    lateinit var sp: SharedPreferences
        private set

    fun init(ctx: Context) {
        sp = ctx.getSharedPreferences("karimsat", Context.MODE_PRIVATE)
    }

    var lastProfileId: String?
        get() = sp.getString("last_profile", null)
        set(v) { sp.edit().putString("last_profile", v).apply() }

    var userAgent: String
        get() = sp.getString("ua", DEFAULT_UA) ?: DEFAULT_UA
        set(v) { sp.edit().putString("ua", v.ifBlank { DEFAULT_UA }).apply() }

    /** "ts" or "m3u8" */
    var liveFormat: String
        get() = sp.getString("live_fmt", "ts") ?: "ts"
        set(v) { sp.edit().putString("live_fmt", v).apply() }

    var autoLogin: Boolean
        get() = sp.getBoolean("auto_login", true)
        set(v) { sp.edit().putBoolean("auto_login", v).apply() }

    fun favorites(profileId: String): MutableSet<String> =
        HashSet(sp.getStringSet("fav_$profileId", emptySet()) ?: emptySet())

    fun toggleFavorite(profileId: String, key: String): Boolean {
        val set = favorites(profileId)
        val added = if (set.contains(key)) { set.remove(key); false } else { set.add(key); true }
        sp.edit().putStringSet("fav_$profileId", set).apply()
        return added
    }

    fun getPos(url: String): Long = sp.getLong("pos_" + url.hashCode(), 0L)
    fun setPos(url: String, pos: Long) {
        if (pos <= 0) sp.edit().remove("pos_" + url.hashCode()).apply()
        else sp.edit().putLong("pos_" + url.hashCode(), pos).apply()
    }

    const val DEFAULT_UA = "KarimSatIPTV/1.0 (Linux; Android)"
}
