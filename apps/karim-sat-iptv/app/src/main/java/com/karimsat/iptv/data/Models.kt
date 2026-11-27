package com.karimsat.iptv.data

enum class Kind { LIVE, MOVIE, SERIES }

data class Category(val id: String, val name: String)

data class Item(
    val id: String,
    val name: String,
    val icon: String?,
    val categoryId: String,
    val kind: Kind,
    val ext: String = "",
    val epgId: String? = null,
    val directUrl: String? = null,
    val rating: String? = null,
    val plot: String? = null,
) {
    val favKey: String get() = "${kind.name}:$id"
}

data class Episode(
    val id: String,
    val title: String,
    val season: Int,
    val num: Int,
    val ext: String,
    val image: String?,
    val plot: String?,
)

data class SeriesInfo(
    val name: String,
    val cover: String?,
    val plot: String?,
    val seasons: Map<Int, List<Episode>>,
)

data class EpgEntry(val title: String, val start: Long, val end: Long)

data class PlayItem(
    val title: String,
    val url: String,
    val kind: Kind,
    val streamId: String? = null,
    val logo: String? = null,
)
