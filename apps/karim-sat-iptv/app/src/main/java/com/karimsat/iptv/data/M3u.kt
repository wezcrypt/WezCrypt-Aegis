package com.karimsat.iptv.data

object M3u {
    private val attr = Regex("""([a-zA-Z0-9\-_]+)="([^"]*)"""")

    /** Parses an M3U/M3U8 playlist into playable items. Movies/series links go to Kind.MOVIE. */
    fun parse(text: String): List<Item> {
        val out = ArrayList<Item>()
        var name: String? = null
        var logo: String? = null
        var group = "Uncategorized"
        var tvgId: String? = null
        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            when {
                line.startsWith("#EXTINF", true) -> {
                    val attrs = attr.findAll(line).associate { it.groupValues[1].lowercase() to it.groupValues[2] }
                    logo = attrs["tvg-logo"]?.ifBlank { null }
                    group = attrs["group-title"]?.ifBlank { null } ?: "Uncategorized"
                    tvgId = attrs["tvg-id"]?.ifBlank { null }
                    // the display name is after the last comma that is outside quotes
                    var inQ = false; var idx = -1
                    line.forEachIndexed { i, c -> if (c == '"') inQ = !inQ else if (c == ',' && !inQ) idx = i }
                    name = if (idx >= 0) line.substring(idx + 1).trim() else attrs["tvg-name"]
                }
                line.startsWith("#EXTGRP:", true) -> group = line.substringAfter(':').trim()
                line.isNotEmpty() && !line.startsWith("#") -> {
                    val kind = if (line.contains("/movie/") || line.contains("/series/")) Kind.MOVIE else Kind.LIVE
                    out += Item(
                        id = out.size.toString(),
                        name = name ?: line.substringAfterLast('/'),
                        icon = logo, categoryId = group, kind = kind,
                        epgId = tvgId, directUrl = line,
                    )
                    name = null; logo = null; tvgId = null
                }
            }
        }
        return out
    }
}
