package com.karimsat.iptv.ui

import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Category
import com.karimsat.iptv.data.Item
import com.karimsat.iptv.data.Kind
import com.karimsat.iptv.data.Prefs
import com.karimsat.iptv.data.Session
import kotlinx.coroutines.launch

class BrowseActivity : AppCompatActivity() {

    private lateinit var kind: Kind
    private lateinit var state: StateView
    private lateinit var catAdapter: CategoryAdapter
    private lateinit var mediaAdapter: MediaAdapter
    private lateinit var grid: RecyclerView
    private var categories: List<Category> = emptyList()
    private var allItems: List<Item> = emptyList()
    private var shown: List<Item> = emptyList()
    private var favs: MutableSet<String> = HashSet()
    private var query = ""
    private var selectedCat = 0 // 0 = all, 1 = favorites, n = categories[n-2]

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Session.profile == null) { finish(); return }
        kind = Kind.valueOf(intent.getStringExtra(EXTRA_KIND) ?: Kind.LIVE.name)
        setContentView(R.layout.activity_browse)
        findViewById<TextView>(R.id.title).setText(
            when (kind) { Kind.LIVE -> R.string.live_tv; Kind.MOVIE -> R.string.movies; Kind.SERIES -> R.string.series }
        )
        favs = Prefs.favorites(Session.profile!!.id)
        state = StateView(this) { load() }

        val land = resources.getBoolean(R.bool.is_land)
        val cats = findViewById<RecyclerView>(R.id.cats)
        catAdapter = CategoryAdapter { pos -> selectCategory(pos) }
        catAdapter.fullWidth = land
        cats.layoutManager = LinearLayoutManager(this, if (land) RecyclerView.VERTICAL else RecyclerView.HORIZONTAL, false)
        cats.adapter = catAdapter

        grid = findViewById(R.id.grid)
        val cellRes = if (kind == Kind.LIVE) R.dimen.cell_live else R.dimen.cell_poster
        val cell = resources.getDimensionPixelSize(cellRes)
        val imgH = if (kind == Kind.LIVE) (cell * 0.62f).toInt() else (cell * 1.4f).toInt()
        mediaAdapter = MediaAdapter(imgH, { favs.contains(it.favKey) }, ::open, ::toggleFav)
        val glm = GridLayoutManager(this, 3)
        grid.layoutManager = glm
        grid.adapter = mediaAdapter
        grid.setHasFixedSize(true)
        grid.addOnLayoutChangeListener { v, l, _, r, _, oldL, _, oldR, _ ->
            if (r - l != oldR - oldL) {
                glm.spanCount = maxOf(2, (r - l - v.paddingLeft - v.paddingRight) / (cell + dp(10)))
            }
        }

        findViewById<EditText>(R.id.search).addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) { query = s?.toString()?.trim() ?: ""; applyFilter() }
        })
        load()
    }

    override fun onResume() {
        super.onResume()
        if (::mediaAdapter.isInitialized && Session.profile != null) {
            favs = Prefs.favorites(Session.profile!!.id)
            mediaAdapter.notifyDataSetChanged()
        }
    }

    private fun load() {
        state.loading(getString(R.string.loading))
        lifecycleScope.launch {
            try {
                val (c, i) = Session.load(kind)
                categories = c
                allItems = i
                catAdapter.labels = listOf(getString(R.string.all), getString(R.string.favorites)) + c.map { it.name }
                selectCategory(selectedCat)
            } catch (e: Exception) {
                state.error(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun selectCategory(pos: Int) {
        selectedCat = pos
        catAdapter.selected = pos
        applyFilter()
    }

    private fun applyFilter() {
        var list: List<Item> = when (selectedCat) {
            0 -> allItems
            1 -> allItems.filter { favs.contains(it.favKey) }
            else -> categories.getOrNull(selectedCat - 2)?.let { c -> allItems.filter { it.categoryId == c.id } } ?: allItems
        }
        if (query.isNotEmpty()) list = list.filter { it.name.contains(query, ignoreCase = true) }
        shown = list
        mediaAdapter.items = list
        grid.scrollToPosition(0)
        if (list.isEmpty()) state.empty(getString(R.string.empty)) else state.hide()
    }

    private fun open(pos: Int) {
        val item = shown.getOrNull(pos) ?: return
        when (item.kind) {
            Kind.LIVE -> {
                Session.queue = shown.map { Session.playItem(it) }
                startActivity(Intent(this, PlayerActivity::class.java).putExtra(PlayerActivity.EXTRA_INDEX, pos))
            }
            Kind.MOVIE -> {
                Session.queue = listOf(Session.playItem(item))
                startActivity(Intent(this, PlayerActivity::class.java).putExtra(PlayerActivity.EXTRA_INDEX, 0))
            }
            Kind.SERIES -> startActivity(
                Intent(this, SeriesActivity::class.java)
                    .putExtra(SeriesActivity.EXTRA_ID, item.id)
                    .putExtra(SeriesActivity.EXTRA_NAME, item.name)
                    .putExtra(SeriesActivity.EXTRA_COVER, item.icon)
                    .putExtra(SeriesActivity.EXTRA_PLOT, item.plot)
            )
        }
    }

    private fun toggleFav(pos: Int) {
        val item = shown.getOrNull(pos) ?: return
        val added = Prefs.toggleFavorite(Session.profile!!.id, item.favKey)
        if (added) favs.add(item.favKey) else favs.remove(item.favKey)
        toast(getString(if (added) R.string.fav_added else R.string.fav_removed))
        if (selectedCat == 1) applyFilter() else mediaAdapter.notifyItemChanged(pos)
    }

    companion object { const val EXTRA_KIND = "kind" }
}
