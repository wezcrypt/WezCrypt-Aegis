package com.karimsat.iptv.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import coil.load
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Episode
import com.karimsat.iptv.data.Item

class CategoryAdapter(
    private val onClick: (Int) -> Unit,
) : RecyclerView.Adapter<CategoryAdapter.VH>() {
    var labels: List<String> = emptyList()
        set(v) { field = v; notifyDataSetChanged() }
    var selected = 0
        set(v) { val old = field; field = v; notifyItemChanged(old); notifyItemChanged(v) }
    var fullWidth = false

    class VH(val tv: TextView) : RecyclerView.ViewHolder(tv)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val tv = LayoutInflater.from(parent.context).inflate(R.layout.item_category, parent, false) as TextView
        if (fullWidth) tv.layoutParams = tv.layoutParams.apply { width = ViewGroup.LayoutParams.MATCH_PARENT }
        val vh = VH(tv)
        tv.setOnClickListener { val p = vh.bindingAdapterPosition; if (p >= 0) onClick(p) }
        return vh
    }

    override fun onBindViewHolder(h: VH, position: Int) {
        h.tv.text = labels[position]
        h.tv.isSelected = position == selected
    }

    override fun getItemCount() = labels.size
}

class MediaAdapter(
    private val imageHeight: Int,
    private val isFav: (Item) -> Boolean,
    private val onClick: (Int) -> Unit,
    private val onLong: (Int) -> Unit,
) : RecyclerView.Adapter<MediaAdapter.VH>() {
    var items: List<Item> = emptyList()
        set(v) { field = v; notifyDataSetChanged() }

    class VH(v: View) : RecyclerView.ViewHolder(v) {
        val img: ImageView = v.findViewById(R.id.img)
        val name: TextView = v.findViewById(R.id.name)
        val fav: View = v.findViewById(R.id.fav)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val v = LayoutInflater.from(parent.context).inflate(R.layout.item_media, parent, false)
        val vh = VH(v)
        vh.img.layoutParams = vh.img.layoutParams.apply { height = imageHeight }
        v.focusZoom()
        v.setOnClickListener { val p = vh.bindingAdapterPosition; if (p >= 0) onClick(p) }
        v.setOnLongClickListener { val p = vh.bindingAdapterPosition; if (p >= 0) onLong(p); true }
        return vh
    }

    override fun onBindViewHolder(h: VH, position: Int) {
        val item = items[position]
        h.name.text = item.name
        h.fav.visibility = if (isFav(item)) View.VISIBLE else View.GONE
        h.img.load(item.icon) {
            crossfade(true)
            placeholder(R.drawable.ic_placeholder)
            error(R.drawable.ic_placeholder)
        }
    }

    override fun getItemCount() = items.size
}

class EpisodeAdapter(private val onClick: (Int) -> Unit) : RecyclerView.Adapter<EpisodeAdapter.VH>() {
    var items: List<Episode> = emptyList()
        set(v) { field = v; notifyDataSetChanged() }

    class VH(v: View) : RecyclerView.ViewHolder(v) {
        val img: ImageView = v.findViewById(R.id.img)
        val name: TextView = v.findViewById(R.id.name)
        val plot: TextView = v.findViewById(R.id.plot)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val v = LayoutInflater.from(parent.context).inflate(R.layout.item_episode, parent, false)
        val vh = VH(v)
        v.focusZoom(1.02f)
        v.setOnClickListener { val p = vh.bindingAdapterPosition; if (p >= 0) onClick(p) }
        return vh
    }

    override fun onBindViewHolder(h: VH, position: Int) {
        val e = items[position]
        h.name.text = h.itemView.context.getString(R.string.episode_n, e.num, e.title)
        h.plot.text = e.plot ?: ""
        h.plot.visibility = if (e.plot.isNullOrBlank()) View.GONE else View.VISIBLE
        h.img.load(e.image) { crossfade(true); placeholder(R.drawable.ic_placeholder); error(R.drawable.ic_placeholder) }
    }

    override fun getItemCount() = items.size
}
