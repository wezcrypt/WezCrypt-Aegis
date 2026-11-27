package com.karimsat.iptv.ui

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import coil.load
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Episode
import com.karimsat.iptv.data.Kind
import com.karimsat.iptv.data.PlayItem
import com.karimsat.iptv.data.Session
import kotlinx.coroutines.launch

class SeriesActivity : AppCompatActivity() {

    private lateinit var state: StateView
    private lateinit var seasonAdapter: CategoryAdapter
    private lateinit var episodeAdapter: EpisodeAdapter
    private var seasons: List<Pair<Int, List<Episode>>> = emptyList()
    private var name = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val api = Session.api
        if (api == null) { finish(); return }
        setContentView(R.layout.activity_series)
        name = intent.getStringExtra(EXTRA_NAME) ?: ""
        findViewById<TextView>(R.id.name).text = name
        findViewById<TextView>(R.id.plot).text = intent.getStringExtra(EXTRA_PLOT) ?: ""
        findViewById<ImageView>(R.id.cover).load(intent.getStringExtra(EXTRA_COVER)) { crossfade(true) }

        seasonAdapter = CategoryAdapter { showSeason(it) }
        findViewById<RecyclerView>(R.id.seasons).apply {
            layoutManager = LinearLayoutManager(this@SeriesActivity, RecyclerView.HORIZONTAL, false)
            adapter = seasonAdapter
        }
        episodeAdapter = EpisodeAdapter { play(it) }
        findViewById<RecyclerView>(R.id.episodes).apply {
            layoutManager = LinearLayoutManager(this@SeriesActivity)
            adapter = episodeAdapter
        }
        state = StateView(this) { load() }
        load()
    }

    private fun load() {
        val id = intent.getStringExtra(EXTRA_ID) ?: return
        state.loading(getString(R.string.loading))
        lifecycleScope.launch {
            try {
                val info = Session.api!!.seriesInfo(id)
                if (!info.plot.isNullOrBlank()) findViewById<TextView>(R.id.plot).text = info.plot
                seasons = info.seasons.entries.map { it.key to it.value }
                if (seasons.isEmpty()) { state.empty(getString(R.string.empty)); return@launch }
                state.hide()
                seasonAdapter.labels = seasons.map { getString(R.string.season_n, it.first) }
                showSeason(0)
                findViewById<View>(R.id.seasons).post {
                    findViewById<RecyclerView>(R.id.seasons).getChildAt(0)?.requestFocus()
                }
            } catch (e: Exception) {
                state.error(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun showSeason(i: Int) {
        seasonAdapter.selected = i
        episodeAdapter.items = seasons.getOrNull(i)?.second ?: emptyList()
    }

    private fun play(pos: Int) {
        val api = Session.api ?: return
        val eps = episodeAdapter.items
        Session.queue = eps.map {
            PlayItem("$name - S${it.season}E${it.num} ${it.title}".trim(), api.episodeUrl(it.id, it.ext), Kind.SERIES)
        }
        startActivity(Intent(this, PlayerActivity::class.java).putExtra(PlayerActivity.EXTRA_INDEX, pos))
    }

    companion object {
        const val EXTRA_ID = "id"
        const val EXTRA_NAME = "name"
        const val EXTRA_COVER = "cover"
        const val EXTRA_PLOT = "plot"
    }
}
